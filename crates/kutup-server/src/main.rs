//! kutup backend API — Rust rewrite of `backend/` (Axum + sqlx).
//!
//! Mirrors `backend/main.go`. This is the Phase-3 build: config, the Postgres pool +
//! migrations, the shared error/DTO layer, OpenAPI (utoipa) + swagger-ui, and the
//! cross-cutting middleware (CORS, tracing, panic recovery, 10 GB body limit). Route
//! groups (auth, files, collab, federation, …) are added in `build_router` as each
//! handler slice lands.

mod account_closing;
mod account_data;
mod account_devices;
mod account_heads;
mod account_ids;
mod account_names;
mod account_roots;
mod albums;
mod audit_log;
mod auth_check;
mod blob_purge;
mod calendar_alarms;
mod calendar_busy;
mod calendar_reminders;
mod calls;
mod change_feed;
mod chat_calls;
mod chat_federation;
mod chat_group_send;
mod chat_groups;
mod chat_hub;
mod chat_media_federation;
mod client_family;
mod client_version;
mod collab_federation;
mod config;
mod content_range;
mod db;
mod destruction_events;
mod drive_blob;
mod drive_federation;
mod drive_federation_albums;
mod drive_federation_files;
mod drive_federation_ranges;
mod drive_names;
mod drive_profile_keys;
mod drive_writes;
mod entitlements;
mod error;
mod federation;
mod federation_outbox;
mod federation_stream_control;
mod federation_switch;
mod file_content;
mod grants;
mod handlers;
mod hub;
mod instance;
mod job_health;
mod jobs;
mod jwt;
mod legal;
mod link_password;
mod live_locations;
mod mail;
mod maps;
mod middleware;
mod models;
mod opaque_setup;
mod openapi;
mod organizations;
mod outbound;
mod photos;
mod public_fetch;
mod public_sharing;
mod ratelimit;
mod readiness;
mod registration;
mod remote_manifests;
mod remote_renames;
mod revisions;
mod sealed_sender_provision;
mod sealed_sender_service;
mod security_events;
mod security_keys;
mod server_keys;
mod sessions;
mod site_settings;
mod ssrf;
mod storage;
mod storage_check;
mod storage_pool;
mod storage_probe;
mod telemetry;
mod tls;
mod totp;
mod two_factor;
mod ui_preferences;
mod version_retention;
mod web_push;
mod web_push_payload;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::from_fn;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router, ServiceExt};
use sqlx::PgPool;
use tower::Layer;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::NormalizePathLayer;
use tower_http::trace::TraceLayer;
use utoipa::OpenApi;

use config::Config;
use error::AppError;
use models::HealthResponse;

/// Default request-body cap. Handlers that buffer (JSON, `Bytes`) hold the
/// whole body in memory, so the default is small; the upload routes that
/// need more raise it on their own route (and stream to disk).
const BODY_LIMIT_BYTES: usize = 4 * 1024 * 1024;
/// One tus PATCH is one encryption chunk (5 MiB plus overhead); room to spare.
const TUS_PATCH_LIMIT_BYTES: usize = 64 * 1024 * 1024;
const FED_CHAT_BODY_LIMIT_BYTES: usize = 16 * 1024 * 1024;

/// Shared application state.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub storage: storage::StorageService,
    /// In-memory collab-room registry (one room per fileId) — mirrors the Go `Hub`.
    pub hub: Arc<hub::Hub>,
    /// Live chat WebSocket connections, keyed by (user, chat device).
    pub chat_hub: chat_hub::ChatHub,
    /// One shared v2 federation identity, resolver, trust store, policy engine,
    /// replay store, and signed transport for every feature protocol.
    pub(crate) federation: Option<Arc<federation::FederationStack>>,
    /// Active root-signed online sealed-sender issuer. `None` keeps the
    /// capability unadvertised and all issuance routes closed.
    pub(crate) sealed_sender: Option<Arc<sealed_sender_service::SealedSenderService>>,
    /// Live SeaweedFS capacity probe for the admin dashboard; `None` disables it (the admin
    /// stats then fall back to `config.storage_total_bytes`).
    pub storage_probe: Option<Arc<storage_probe::StorageProbe>>,
    /// Web Push wake-ups for closed browsers; `None` when `CHAT_WEB_PUSH=false`.
    pub(crate) web_push: Option<Arc<web_push::WebPush>>,
    /// Map providers, people's choices and the tile relay (docs/plans/maps.md).
    pub(crate) maps: Arc<maps::MapService>,
    /// Live editing across servers (docs/plans/collab-federation.md).
    pub(crate) collab_federation: Arc<collab_federation::CollabFederation>,
    /// The OPAQUE setups (docs/plans/opaque.md §5), opened at startup.
    pub(crate) opaque: Arc<opaque_setup::OpaqueServer>,
    /// The group send endorsement keys
    /// (docs/plans/group-send-endorsements.md §4); `None` without groups.
    pub(crate) group_send: Option<Arc<chat_group_send::GroupSendKeys>>,
    /// One sealed-federation flush per destination at a time
    /// (docs/chat-protocol.md §7).
    pub(crate) sealed_flush: Arc<chat_federation::SealedFlushLocks>,
    /// The WebAuthn relying party for security keys
    /// (docs/plans/security-keys.md); `None` where the account app's origin
    /// can't use WebAuthn (plain http off localhost), so keys are off.
    pub(crate) webauthn: Option<Arc<kutup_crypto::webauthn::RelyingParty>>,
    /// The lowest client version per type (docs/plans/api-surface.md §1.3).
    pub(crate) client_minimums: client_version::ClientMinimums,
    /// This database's instance id (docs/plans/api-surface.md §5).
    pub(crate) instance_id: Arc<str>,
}

const USAGE: &str = "usage: kutup-server [serve]
       kutup-server check-config
       kutup-server storage-check
       kutup-server orphan-sweep [--delete] [--age-floor=<dur>] [--page-sleep=<dur>] [--prefix=<p>]
       kutup-server federation-identity rotate
       kutup-server chat-zk-keys rotate
       kutup-server feature-policy rotate sealed-sender
       kutup-server reset-instance-id";

/// Whether `rest` (the arguments after the program name) is a command this
/// build has. `orphan-sweep` checks its own flags.
fn known_command(rest: &[String]) -> bool {
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    matches!(
        rest.as_slice(),
        [] | ["serve"]
            | ["check-config"]
            | ["storage-check"]
            | ["orphan-sweep", ..]
            | ["federation-identity", "rotate"]
            | ["chat-zk-keys", "rotate"]
            | ["feature-policy", "rotate", "sealed-sender"]
            | ["reset-instance-id"]
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tls::install_crypto_provider();
    let _telemetry = telemetry::init()?;

    let args: Vec<String> = std::env::args().collect();
    // Only a known command runs; anything else (a typo, a subcommand this
    // build does not have) stops here, before the configuration or the
    // database is touched, so it can never start a second server.
    if !known_command(&args[1.min(args.len())..]) {
        eprintln!("{USAGE}");
        std::process::exit(2);
    }
    let config = Config::load();
    // Production must be able to offer security keys: the account app on
    // https, its domain a valid relying party id.
    if config.app_env == "production" {
        if let Err(reason) = security_keys::relying_party(&config) {
            eprintln!("kutup-server: security keys can't work here: {reason}");
            std::process::exit(2);
        }
    }
    // `check-config`: read and check every setting, touch nothing (no
    // database, no migrations). Exit 0, or 2 with every problem listed (from
    // `Config::load`); deploys run it against the new image first.
    if args.get(1..).is_some_and(|rest| rest == ["check-config"]) {
        if config.database_owner_url.is_none() {
            eprintln!("kutup-server: warning: {SINGLE_ROLE_WARNING}");
        }
        println!("kutup-server: the configuration is valid");
        return Ok(());
    }
    let pool = db::connect(&config.database_url).await?;
    // With an owner role, migrations and the app role's grants run as it, and
    // the security and admin logs are append-only for the server
    // (docs/plans/server-personal-data.md, A8).
    let owner_pool = match &config.database_owner_url {
        Some(url) => Some(db::connect(url).await?),
        None => None,
    };
    db::migrate(owner_pool.as_ref().unwrap_or(&pool)).await?;
    // A fork's own tables, after the core's, in their own schema
    // (`ENTERPRISE_MIGRATIONS`; the core runs none).
    if let Some(dir) = &config.enterprise_migrations {
        db::migrate_enterprise(owner_pool.as_ref().unwrap_or(&pool), dir).await?;
        tracing::info!(dir = %dir.display(), "enterprise migrations applied");
    }
    tracing::info!("migrations applied");
    match &owner_pool {
        Some(owner) => db::grant_app_role(owner, &config.database_url).await?,
        None => tracing::warn!("{SINGLE_ROLE_WARNING}"),
    }
    // The retention job: the only deletions the logs see, as the owner when
    // there is one (A8).
    {
        let pool = owner_pool.clone().unwrap_or_else(|| pool.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60 * 60));
            loop {
                tick.tick().await;
                if let Err(error) = prune_logs(&pool).await {
                    tracing::warn!("log retention: {}", error.message);
                }
            }
        });
    }
    if args
        .get(1)
        .is_some_and(|value| value == "federation-identity")
    {
        if args.get(2).is_some_and(|value| value == "rotate") && args.len() == 3 {
            run_federation_identity_rotation(&pool, &config).await?;
            return Ok(());
        }
        anyhow::bail!("usage: kutup-server federation-identity rotate");
    }
    if args
        .get(1..)
        .is_some_and(|rest| rest == ["chat-zk-keys", "rotate"])
    {
        let key_id = chat_group_send::rotate(&pool, &config.opaque_setup_keys).await?;
        println!(
            "kutup-server: group send endorsement key {key_id} issues from now on; \
             the previous one verifies until its last endorsement expires"
        );
        return Ok(());
    }
    // A new instance id on purpose, on an empty server only
    // (docs/plans/api-surface.md §5): every client drops what it keeps.
    if args
        .get(1..)
        .is_some_and(|rest| rest == ["reset-instance-id"])
    {
        let id = instance::reset(&pool).await?;
        println!(
            "kutup-server: the instance id is now {id}; a server already running keeps answering with the old one until it is restarted"
        );
        return Ok(());
    }
    let rotate_sealed_sender_policy = args
        .get(1..)
        .is_some_and(|args| args == ["feature-policy", "rotate", "sealed-sender"]);
    if args.get(1).is_some_and(|value| value == "feature-policy") && !rotate_sealed_sender_policy {
        anyhow::bail!("usage: kutup-server feature-policy rotate sealed-sender");
    }
    let federation = federation::FederationStack::from_config(
        pool.clone(),
        &config,
        time::OffsetDateTime::now_utc(),
    )
    .await?
    .map(Arc::new);
    if let Some(federation) = &federation {
        tracing::info!(
            domain = federation.server_name(),
            sequence = federation.local_identity().document().sequence,
            fingerprint = federation.local_identity().fingerprint(),
            "loaded unified federation identity"
        );
    }
    let sealed_sender = sealed_sender_service::SealedSenderService::load(
        &pool,
        &config,
        federation.as_deref(),
        if rotate_sealed_sender_policy {
            federation::PolicyRotation::Operator
        } else {
            federation::PolicyRotation::Refuse
        },
        time::OffsetDateTime::now_utc(),
    )
    .await?;
    if let (Some(federation), Some(service)) = (federation.as_deref(), sealed_sender.as_ref()) {
        let envelope = federation
            .feature_policies()
            .ensure_local(
                federation,
                kutup_federation_proto::FederatedFeaturePolicyTypeV1::SealedSenderService,
                &service
                    .policy()
                    .canonical_bytes()
                    .map_err(anyhow::Error::msg)?,
                if rotate_sealed_sender_policy {
                    federation::PolicyRotation::Operator
                } else {
                    federation::PolicyRotation::Refuse
                },
                time::OffsetDateTime::now_utc(),
            )
            .await?;
        tracing::info!(
            sequence = envelope.sequence,
            policy_hash = envelope.policy_hash()?,
            "loaded authenticated sealed sender service policy"
        );
        telemetry::policy_event(
            "sealed_sender",
            if rotate_sealed_sender_policy {
                "rotated"
            } else {
                "loaded"
            },
        );
        if rotate_sealed_sender_policy {
            println!(
                "sealed sender policy rotated: domain={} sequence={} hash={}",
                envelope.domain,
                envelope.sequence,
                envelope.policy_hash()?
            );
            return Ok(());
        }
    } else if rotate_sealed_sender_policy {
        anyhow::bail!(
            "sealed sender policy rotation requires federation, policy JSON, and an online signer"
        );
    }
    // The S3-compatible object store (bundled SeaweedFS, or any other: docs/self-hosting.md).
    let storage = storage::StorageService::new(
        &config.s3_endpoint,
        &config.s3_access_key,
        &config.s3_secret_key,
        &config.s3_bucket,
        &config.s3_region,
        config.s3_timeouts,
    )
    // Deletes wait out storage_deleted_blob_retention_seconds before they
    // reach the store (blob_purge.rs), the orphan sweep's included.
    .with_deferred_deletes(pool.clone());

    // Subcommand dispatch — admin tooling that reuses the DB pool + storage without starting
    // the HTTP server. Mirrors the `os.Args[1]` switch in main.go (orphan-sweep). Runs to
    // completion and exits.
    if args.len() > 1 && args[1] == "storage-check" {
        std::process::exit(storage_check::run(&storage.immediate()).await);
    }
    if args.len() > 1 && args[1] == "orphan-sweep" {
        let code = run_orphan_sweep_cmd(&pool, &storage, &args[2..]).await;
        std::process::exit(code);
    }

    // A new database takes its registration mode from REGISTRATION_MODE; after
    // that only administrators change it. A failure leaves registration closed.
    if let Err(error) = registration::seed_mode(&pool, config.registration_mode).await {
        tracing::error!(%error, "could not seed the registration mode; registration stays closed");
    }

    // Seed the break-glass admin account from ADMIN_ACCOUNT — mirrors main.bootstrapAdmin.
    // The OPAQUE setups: a wrong OPAQUE_SETUP_KEYS stops here, before any
    // sign-in could fail for everyone.
    let opaque = Arc::new(
        opaque_setup::OpaqueServer::load(&pool, &config.opaque_setup_keys)
            .await
            .map_err(anyhow::Error::msg)?,
    );
    // Every server key list entry still wrapping an account data key must be
    // there (docs/plans/server-personal-data.md, A2); keys under an older
    // entry move to the current one in batches.
    account_data::install(&config.opaque_setup_keys, &pool);
    account_data::check_cascade(&pool)
        .await
        .map_err(anyhow::Error::msg)?;
    account_data::check_entries(&pool, &config.opaque_setup_keys)
        .await
        .map_err(anyhow::Error::msg)?;
    // A restore: the accounts the destruction log destroyed after the dump
    // lose their data keys before anything is served, and close at once
    // (A2, A7).
    destruction_events::check_entries(&pool, &config.opaque_setup_keys)
        .await
        .map_err(anyhow::Error::msg)?;
    let replayed = destruction_events::replay(&pool, &config.opaque_setup_keys)
        .await
        .map_err(|error| anyhow::anyhow!("replay the destruction log: {}", error.message))?;
    if replayed > 0 {
        tracing::warn!(
            replayed,
            "restored accounts the destruction log had destroyed: their data keys are gone, \
             and they are deleted again"
        );
    }
    {
        let (pool, keys) = (pool.clone(), config.opaque_setup_keys.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            // One batch a minute, in account order, starting over at the end.
            let mut after = account_data::REWRAP_START;
            loop {
                tick.tick().await;
                match account_data::rewrap_some(&pool, &keys, after).await {
                    Ok((_, next)) => after = next.unwrap_or(account_data::REWRAP_START),
                    Err(error) => tracing::warn!("account data key rewrap: {}", error.message),
                }
            }
        });
    }
    bootstrap_admin(
        &pool,
        &opaque,
        &config.admin_account,
        &config.chat_server_name,
    )
    .await;

    // Periodic pruning of the rate-limit + TOTP-block maps (replaces the Go init goroutines).
    ratelimit::spawn_cleanup();
    // The rate limits administrators set, over the first values, and their
    // reload every 30 seconds (docs/plans/admin-rate-limits.md §3).
    ratelimit::reload(&pool).await?;
    ratelimit::spawn_reload(pool.clone());

    // BACKGROUND_JOBS=false (a restore drill's first start): none of the
    // periodic jobs below runs, so nothing deletes, purges or sends until an
    // operator has checked the restored data and restarts with them on.
    let background_jobs = config.background_jobs;
    // OUTBOUND_DELIVERY=false (a restore drill, always): nothing is sent to
    // another host under this server's identity (outbound.rs), and the
    // workers that send do not start, so their queues stay as they are.
    let outbound_delivery = config.outbound_delivery;
    outbound::set_enabled(outbound_delivery);
    if !outbound_delivery {
        tracing::warn!(
            "OUTBOUND_DELIVERY is off: no federation request, sent mail or push notification leaves this server"
        );
    }
    if !background_jobs {
        tracing::warn!(
            "BACKGROUND_JOBS is off: no purges, sweeps, retention or outbox deliveries run"
        );
    }
    // Background maintenance jobs (version cleanup / quota reconcile / uploads sweeper /
    // trash retention).
    let chat_hub = chat_hub::ChatHub::default();
    if background_jobs {
        jobs::spawn_all(
            pool.clone(),
            storage.clone(),
            jobs::ChatMaintenancePolicy {
                mailbox_retention_days: config.chat_mailbox_retention_days,
                media_delivery_retention_days: config.chat_media_delivery_retention_days,
                device_expiry_days: config.chat_device_expiry_days,
            },
            chat_hub.clone(),
        );
        // Deleted blobs past their wait leave the store.
        blob_purge::spawn(pool.clone(), storage.immediate());
        // Calendars from a URL fetched again (docs/plans/calendar.md, E5a).
        handlers::calendar_feeds::spawn(pool.clone(), config.federation_server_name.clone());
    }

    // Live SeaweedFS capacity probe (admin dashboard) — None when SEAWEEDFS_MASTER_URL is empty.
    let storage_probe =
        storage_probe::StorageProbe::new(&config.seaweedfs_master_url).map(Arc::new);
    let web_push = if config.chat_web_push {
        let subject = if config.chat_web_push_subject.is_empty() {
            if config.server_url.starts_with("https://") {
                config.server_url.clone()
            } else {
                format!("mailto:postmaster@{}", config.chat_server_name)
            }
        } else {
            config.chat_web_push_subject.clone()
        };
        Some(
            web_push::WebPush::start(
                pool.clone(),
                chat_hub.clone(),
                &config.chat_web_push_hosts,
                subject,
            )
            .await?,
        )
    } else {
        None
    };
    if background_jobs {
        live_locations::spawn_sweeper(pool.clone());
        chat_calls::call_link_waiting::spawn_sweeper(pool.clone());
    }
    let maps = Arc::new(
        maps::MapService::start(
            &pool,
            &config.maps_cache_dir,
            &config.server_url,
            config.map_direct_origins.clone(),
        )
        .await?,
    );
    // Group send endorsement keys: made on first start, and every stored one
    // opened now, so a wrong OPAQUE_SETUP_KEYS stops here.
    let group_send = if config.chat_groups && federation.is_some() {
        let keys =
            chat_group_send::GroupSendKeys::new(pool.clone(), config.opaque_setup_keys.clone());
        keys.ensure().await?;
        Some(Arc::new(keys))
    } else {
        None
    };
    // Security keys (docs/plans/security-keys.md): the account app's origin
    // and the configured RP id. Off, with a warning, where they can't work.
    let webauthn = match security_keys::relying_party(&config) {
        Ok(rp) => Some(Arc::new(rp)),
        Err(reason) => {
            tracing::warn!(%reason, "security keys are off");
            None
        }
    };
    let client_minimums = client_version::ClientMinimums::load(&pool).await?;
    let instance_id: Arc<str> = instance::load_or_mint(&mut *pool.acquire().await?)
        .await?
        .into();
    let state = AppState {
        client_minimums,
        instance_id,
        opaque,
        group_send,
        webauthn,
        sealed_flush: Arc::new(chat_federation::SealedFlushLocks::new(
            &pool,
            config.sealed_flush_lock_connections,
        )),
        pool,
        config: Arc::new(config),
        storage,
        hub: Arc::new(hub::Hub::new()),
        collab_federation: Arc::new(collab_federation::CollabFederation::default()),
        chat_hub,
        federation,
        sealed_sender,
        storage_probe,
        web_push,
        maps,
    };
    if let (true, Some(federation)) = (background_jobs, state.federation.as_ref()) {
        federation.spawn_maintenance();
        if let Some(sealed_sender) = state.sealed_sender.as_ref() {
            sealed_sender.spawn_maintenance(state.pool.clone(), Arc::clone(federation));
        }
    }
    if background_jobs {
        // Old addresses past their receiving, names past their hold.
        account_names::spawn_sweep(state.pool.clone(), state.config.name_sweep_seconds);
        // Closing accounts past their wait (it deletes, so a restore drill's
        // first start leaves it off like the other purges).
        account_closing::spawn(state.clone());
    }
    if background_jobs && outbound_delivery {
        federation_outbox::spawn_worker(state.clone());
        drive_federation::spawn_digest_backfill(state.clone());
    }
    mail::groups::ensure_system_groups(&state.pool, &state.config.chat_server_name).await?;
    site_settings::seed_mail_outside_sending(&state.pool, state.config.mail_outside_sending)
        .await?;
    site_settings::seed_chat_group_max_members(&state.pool, state.config.chat_group_max_members)
        .await?;
    mail::spawn_receiver(state.clone()).await?;
    mail::domains::set_time_scale(state.config.mail_domains_time_scale);
    if background_jobs {
        // Auto-delete of old Trash and Spam, for accounts that turned it on.
        mail::retention::spawn(state.clone());
        handlers::account_records::spawn(state.clone());
        mail::snooze::spawn(state.clone());
        mail::expiry::spawn(state.clone());
        calendar_alarms::spawn(state.clone());
    }
    if background_jobs && outbound_delivery {
        // Held and scheduled sends, forwarding, and the custom domains' DNS checks.
        mail::outbox::spawn(state.clone());
        mail::forwarding::spawn(state.clone());
        mail::domains::sweep::spawn(state.clone());
    }

    // Trailing-slash normalization wraps the whole Router from the *outside* (a
    // `Router::layer` only runs for already-matched paths, so it can't rescue an unmatched
    // `/api/v1/drive/collections/`). This mirrors Fiber's default `StrictRouting = false`, which the
    // Go CLI relies on (it calls e.g. `/collections/` with a trailing slash).
    let app = NormalizePathLayer::trim_trailing_slash().layer(build_router(state));
    // PORT (default 3000): e.g. a second local server for federation testing.
    let port: u16 = match std::env::var("PORT") {
        Ok(value) if !value.is_empty() => value
            .parse()
            .map_err(|_| anyhow::anyhow!("PORT must be a port number"))?,
        _ => 3000,
    };
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    tracing::info!("listening on :{port}");
    // into_make_service_with_connect_info exposes the peer address so the rate-limit
    // layers can key on the client IP (Fiber's c.IP()). `ServiceExt` provides it for the
    // NormalizePath-wrapped service (not just a bare Router).
    axum::serve(
        listener,
        ServiceExt::<axum::extract::Request>::into_make_service_with_connect_info::<SocketAddr>(
            app,
        ),
    )
    .await?;
    Ok(())
}

async fn run_federation_identity_rotation(pool: &PgPool, config: &Config) -> anyhow::Result<()> {
    let runtime = federation::FederationRuntimeConfig::from_server_config(config)?
        .ok_or_else(|| anyhow::anyhow!("unified federation is not configured"))?;
    let previous_fingerprint = runtime.signing_key.verifying_key().to_array::<32>();
    let previous_fingerprint = kutup_federation_proto::federation_key_id(&previous_fingerprint);
    let result =
        federation::rotate_local_identity(pool, &runtime, time::OffsetDateTime::now_utc()).await?;
    let status = if result.already_rotated {
        "already rotated"
    } else {
        "rotated"
    };
    println!(
        "federation identity {status}: domain={} sequence={} old={} new={}",
        runtime.server_name,
        result.document.sequence,
        kutup_federation_proto::grouped_fingerprint(&previous_fingerprint)?,
        kutup_federation_proto::grouped_fingerprint(&result.document.key.key_id)?,
    );
    Ok(())
}

/// Seeds the single break-glass admin account from `ADMIN_ACCOUNT` (`username:password`).
/// This account is the protected break-glass admin (never demotable/disableable/deletable; see
/// the guards in `handlers/admin.rs`); other admins are promoted in-app. The admin must complete
/// first-login setup to establish their E2EE key material — mirrors `main.bootstrapAdmin`.
async fn bootstrap_admin(
    pool: &PgPool,
    opaque: &Arc<opaque_setup::OpaqueServer>,
    account_env: &str,
    server_name: &str,
) {
    if account_env.is_empty() {
        return;
    }
    let Some((username, password)) = crate::config::parse_admin_account(account_env) else {
        tracing::error!(
            "bootstrapAdmin: ADMIN_ACCOUNT is not username:password (a username of 3 to 32 lowercase letters, digits, _ or -; the old email:username:password form is no longer read) — no admin account is seeded"
        );
        return;
    };
    let (username, password) = (username.as_str(), password.as_str());

    // A failed check is not "no admin yet": nothing is created on an error.
    // Any name in that folded form counts, held ones too (the break-glass
    // account cannot be renamed; a held spelling is never re-created).
    let exists: Option<i64> = match sqlx::query_scalar(
        "SELECT COUNT(*) FROM account_names WHERE folded = kutup_fold($1)",
    )
    .bind(username)
    .fetch_optional(pool)
    .await
    {
        Ok(exists) => exists,
        Err(error) => {
            tracing::error!(%error, "bootstrapAdmin: could not check for the account; not creating it");
            return;
        }
    };
    if exists.unwrap_or(0) > 0 {
        return;
    }

    // Registered as any temporary password is, by both halves of OPAQUE here
    // (the one place the server holds a password: it was given this one),
    // under a key binding drawn now. Only when the account does not exist:
    // never again on a later start, which would end its sign-ins.
    let key_binding = uuid::Uuid::new_v4().to_string();
    let registered = {
        let opaque = opaque.clone();
        let (password, key_binding) = (password.to_string(), key_binding.clone());
        tokio::task::spawn_blocking(move || -> anyhow::Result<(Vec<u8>, u16)> {
            let (key_id, secrets) = opaque.current();
            let (registering, request) =
                kutup_crypto::opaque::client_registration_start(&password)?;
            let response = kutup_crypto::opaque::server_registration_response(
                secrets,
                &request,
                &key_binding,
            )?;
            let upload = registering.finish(&response)?.record;
            Ok((
                kutup_crypto::opaque::server_registration_record(&upload)?,
                key_id,
            ))
        })
        .await
    };
    let (opaque_record, opaque_server_key_id) = match registered {
        Ok(Ok(registered)) => registered,
        Ok(Err(e)) => {
            tracing::warn!("bootstrapAdmin: registering the password failed: {e}");
            return;
        }
        Err(e) => {
            tracing::warn!("bootstrapAdmin: registering the password failed: {e}");
            return;
        }
    };

    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!("bootstrapAdmin: {e}");
            return;
        }
    };
    let res: Result<uuid::Uuid, sqlx::Error> = sqlx::query_scalar(
        r#"INSERT INTO accounts (
            username, key_binding, opaque_record, opaque_suite, opaque_server_key_id,
            identity_suite, role, drive_key_binding_epoch, master_key_generation
        ) VALUES ($1,$2::uuid,$3,$4,$5,2,$6,1,1)
        RETURNING id"#,
    )
    .bind(username)
    .bind(&key_binding)
    .bind(&opaque_record)
    .bind(kutup_crypto::opaque::SUITE as i16)
    .bind(opaque_server_key_id as i16)
    .bind(crate::models::AccountRole::BreakGlassAdmin.as_str())
    .fetch_one(&mut *tx)
    .await;
    let created = match res {
        Ok(id) => match crate::account_names::claim(&mut tx, username, id, None).await {
            Ok(()) => {
                crate::handlers::mail_keys::create_own_address(&mut tx, server_name, id, username)
                    .await
            }
            Err(e) => {
                tracing::warn!("bootstrapAdmin: the name @{username} is taken: {e:?}");
                return;
            }
        },
        Err(e) => {
            tracing::warn!("bootstrapAdmin: insert error for @{username}: {e}");
            return;
        }
    };
    match created {
        Ok(true) => match tx.commit().await {
            Ok(()) => {
                tracing::info!("bootstrapAdmin: created break-glass admin account @{username}")
            }
            Err(e) => tracing::warn!("bootstrapAdmin: commit error for @{username}: {e}"),
        },
        // The account to get back in with must exist: stop, loudly.
        Ok(false) => {
            tracing::error!(
                "bootstrapAdmin: break-glass admin NOT created: the address of @{username} is taken (a group or another account); choose another ADMIN_ACCOUNT username"
            );
            eprintln!("kutup-server: ADMIN_ACCOUNT's username @{username} is taken by a group or another account's address");
            std::process::exit(2);
        }
        Err(e) => tracing::warn!(
            "bootstrapAdmin: address error for @{username}: {}",
            e.message
        ),
    }
}

/// Builds the application router. Route groups are added here as handlers land.
fn build_router(state: AppState) -> Router {
    let cors = build_cors(&state.config.allowed_origins);

    use handlers::{
        admin, auth, chat, chat_link_preview, chat_media, collab, collections, drive_move,
        feedback, file_assets, file_shares, file_thumbnails, file_versions, files, folder_access,
        identity, link_reports, revision_commit, sessions as session_routes, shares, trash, tus,
    };

    Router::new()
        // OpenAPI spec as JSON. The Go server served an interactive Swagger UI at
        // `/swagger/*`; the UI bundle is deferred (offline-build constraint, see
        // docs/roadmap.md) — the machine-readable spec lives here meanwhile.
        .route("/api/v1/openapi.json", get(openapi_json))
        .route("/api/health", get(health))
        .route("/api/health/ready", get(readiness::ready))
        .route(
            "/.well-known/kutup/federation.json",
            get(crate::federation::public_discovery)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/.well-known/kutup/federation/identity/:sequence",
            get(crate::federation::public_identity_document)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        // Web Key Directory for name@<server name>: the direct method.
        .route(
            "/.well-known/openpgpkey/hu/:hash",
            get(handlers::mail_keys::wkd_key)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/.well-known/openpgpkey/policy",
            get(handlers::mail_keys::wkd_policy),
        )
        // RFC 9116: vulnerability reports go to the security@ role group.
        .route(
            "/.well-known/security.txt",
            get(handlers::mail_groups::security_txt),
        )
        // The advanced method, on openpgpkey.<server name>.
        .route(
            "/.well-known/openpgpkey/:domain/hu/:hash",
            get(handlers::mail_keys::wkd_advanced_key)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/.well-known/openpgpkey/:domain/policy",
            get(handlers::mail_keys::wkd_advanced_policy),
        )
        // Stalwart's RCPT hook (docs/plans/mail.md); nginx does not route
        // /internal, and the hook authenticates with a bearer token.
        .route("/internal/mail/rcpt", post(crate::mail::rcpt_hook))
        .route(
            "/api/v1/federation/policies/:feature",
            get(crate::federation::get_local_feature_policy),
        )
        // --- Auth routes (anonymous; rate-limited per the Go middleware chain) ---
        .route("/api/v1/auth/settings", get(auth::get_public_settings))
        .route("/api/v1/legal/documents", get(legal::get_documents))
        .route(
            "/api/v1/auth/register",
            post(auth::register).route_layer(from_fn(middleware::rate_limit_register)),
        )
        .route(
            "/api/v1/auth/registration-code/check",
            post(auth::check_registration_code)
                .route_layer(from_fn(middleware::rate_limit_registration_code_check)),
        )
        // OPAQUE sign-in (docs/plans/opaque.md): every start is one attempt.
        .route(
            "/api/v1/auth/login/start",
            post(handlers::opaque::login_start)
                .route_layer(from_fn(middleware::rate_limit_login))
                .route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/auth/login/finish",
            post(handlers::opaque::login_finish).route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/auth/login/abort",
            post(handlers::opaque::login_abort).route_layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/v1/auth/login/2fa",
            post(auth::login_two_fa).route_layer(from_fn(middleware::rate_limit_login)),
        )
        // Security keys at sign-in (docs/plans/security-keys.md §4); the
        // answer is a few KiB of JSON.
        .route(
            "/api/v1/auth/login/security-key/start",
            post(handlers::security_keys::login_start)
                .route_layer(from_fn(middleware::rate_limit_login)),
        )
        .route(
            "/api/v1/auth/login/security-key/finish",
            post(handlers::security_keys::login_finish)
                .route_layer(from_fn(middleware::rate_limit_login))
                .route_layer(DefaultBodyLimit::max(64 * 1024)),
        )
        // Keeping a closing account: one try per grant, limited as a sign-in.
        .route(
            "/api/v1/auth/keep",
            post(handlers::closing::keep).route_layer(from_fn(middleware::rate_limit_login)),
        )
        .route(
            "/api/v1/auth/recover/preflight",
            get(auth::get_recovery_preflight).route_layer(from_fn(middleware::rate_limit_recovery)),
        )
        .route(
            "/api/v1/auth/recover/grant",
            post(auth::recover_grant).route_layer(from_fn(middleware::rate_limit_recovery)),
        )
        // OPAQUE registration: each start is one query of an OPRF key, so it
        // is limited as a sign-in attempt is.
        .route(
            "/api/v1/auth/opaque/register/start",
            post(handlers::opaque::register_start)
                .route_layer(from_fn(middleware::rate_limit_login))
                .route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/auth/opaque/register/finish",
            post(handlers::opaque::register_finish).route_layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/api/v1/auth/refresh", post(auth::refresh))
        .route("/api/v1/auth/complete-setup", post(auth::complete_setup))
        // --- Sessions: sign-out, the session list, forks, web local keys ---
        .route("/api/v1/auth/logout", post(session_routes::logout))
        .route(
            "/api/v1/auth/sessions",
            get(session_routes::list_sessions).delete(session_routes::revoke_other_sessions),
        )
        .route(
            "/api/v1/auth/sessions/:id",
            delete(session_routes::revoke_session),
        )
        .route(
            "/api/v1/auth/sessions/current/local-key",
            get(session_routes::get_local_key).put(session_routes::put_local_key),
        )
        .route("/api/v1/auth/forks", post(session_routes::create_fork))
        .route(
            "/api/v1/auth/forks/consume",
            post(session_routes::consume_fork).route_layer(from_fn(middleware::rate_limit_fork)),
        )
        // --- User routes (authenticated via the AuthAccount extractor) ---
        .route("/api/v1/account", get(auth::get_me).patch(auth::update_me))
        .route(
            "/api/v1/admin/names/:name/close",
            post(handlers::renames::admin_close),
        )
        .route(
            "/api/v1/admin/names/:name/free",
            post(handlers::renames::admin_free),
        )
        .route(
            "/api/v1/accounts/by-address/:address/renames",
            get(handlers::renames::chains).route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/account/rename/check",
            get(handlers::renames::check),
        )
        .route("/api/v1/account/rename", post(handlers::renames::rename))
        .route("/api/v1/account/close", post(handlers::closing::close))
        .route("/api/v1/account/legal/pending", get(legal::get_pending))
        .route(
            "/api/v1/account/legal/acknowledge",
            post(legal::post_acknowledge),
        )
        .route(
            "/api/v1/account/consents",
            get(legal::get_consents).put(legal::put_consent),
        )
        .route(
            "/api/v1/account/federation",
            put(federation_switch::put_federation),
        )
        .route("/api/v1/account/names", get(handlers::renames::names))
        .route(
            "/api/v1/account/names/:name",
            axum::routing::delete(handlers::renames::drop_name),
        )
        .route(
            "/api/v1/account/head",
            get(handlers::account_heads::head).post(handlers::account_heads::start),
        )
        .route("/api/v1/account/heads", get(handlers::account_heads::heads))
        .route("/api/v1/account/roots", get(account_roots::get))
        .route(
            "/api/v1/account/master-key/rotate",
            post(handlers::master_key::rotate).route_layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/api/v1/account/index/:scope",
            get(handlers::account_heads::index),
        )
        // The account-records store (docs/plans/account-records.md).
        .route(
            "/api/v1/account/records",
            post(handlers::account_records::batch).route_layer(DefaultBodyLimit::max(
                handlers::account_records::MAX_BATCH_BODY_BYTES,
            )),
        )
        .route(
            "/api/v1/account/records/:scope",
            get(handlers::account_records::feed),
        )
        .route(
            "/api/v1/account/records/:scope/:id",
            get(handlers::account_records::get_one),
        )
        .route(
            "/api/v1/account/security-events",
            get(handlers::security_events::list),
        )
        .route(
            "/api/v1/feedback",
            post(feedback::send_feedback)
                // A message of 5000 characters and a few details.
                .route_layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/api/v1/chat/group-send/endorsement",
            get(chat_group_send::endorsement),
        )
        .route(
            "/api/v1/chat/group-send/params",
            get(chat_group_send::params),
        )
        .route(
            "/api/v1/pass/vault-states",
            get(handlers::pass::vault_states),
        )
        .route(
            "/api/v1/pass/settings",
            get(handlers::pass_icons::get_settings)
                .put(handlers::pass_icons::put_settings)
                .route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/pass/icon",
            post(handlers::pass_icons::icon).route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/account/pin",
            get(handlers::account_pin::pin_status),
        )
        .route(
            "/api/v1/account/pin",
            put(handlers::account_pin::set_pin)
                .delete(handlers::account_pin::remove_pin)
                .route_layer(from_fn(middleware::rate_limit_login))
                .route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/account/pin/verify",
            // Bounded by the account's three tries, not the sign-in limit.
            post(handlers::account_pin::verify_pin).route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route("/api/v1/account/storage", get(handlers::storage::usage))
        .route(
            "/api/v1/mail/addresses",
            get(handlers::mail_keys::list_addresses),
        )
        .route(
            "/api/v1/mail/search-index",
            get(handlers::mail::search_index),
        )
        .route(
            "/api/v1/mail/search-index/changes",
            get(handlers::mail::search_index_changes),
        )
        .route(
            "/api/v1/mail/notifications",
            get(handlers::mail_notifications::new_mail),
        )
        .route(
            "/api/v1/mail/search-addresses",
            get(handlers::mail::search_addresses),
        )
        .route(
            "/api/v1/mail/messages",
            get(handlers::mail::list_messages).patch(handlers::mail::update_messages),
        )
        .route(
            "/api/v1/mail/messages/delete",
            post(handlers::mail::delete_messages),
        )
        .route(
            "/api/v1/mail/messages/snooze",
            post(handlers::mail::snooze_messages),
        )
        .route(
            "/api/v1/mail/messages/batch",
            post(handlers::mail::batch_messages),
        )
        .route("/api/v1/mail/counts", get(handlers::mail::counts))
        .route("/api/v1/mail/places", get(handlers::mail_folders::places))
        .route(
            "/api/v1/mail/folders",
            post(handlers::mail_folders::create_folder),
        )
        .route(
            "/api/v1/mail/folders/:id",
            patch(handlers::mail_folders::update_folder)
                .delete(handlers::mail_folders::delete_folder),
        )
        .route(
            "/api/v1/mail/auto-reply",
            get(handlers::mail_auto_reply::get).put(handlers::mail_auto_reply::put),
        )
        .route(
            "/api/v1/mail/identity",
            get(handlers::mail_identity::get).patch(handlers::mail_identity::update),
        )
        .route(
            "/api/v1/mail/settings",
            get(handlers::mail_settings::get).patch(handlers::mail_settings::update),
        )
        .route(
            "/api/v1/mail/messages/empty",
            post(handlers::mail_settings::empty),
        )
        .route(
            "/api/v1/mail/outbox/:id",
            get(handlers::mail_outbox::status),
        )
        .route(
            "/api/v1/mail/outbox/:id/cancel",
            post(handlers::mail_outbox::cancel),
        )
        .route(
            "/api/v1/mail/image-senders",
            get(handlers::mail_image_senders::list).post(handlers::mail_image_senders::add),
        )
        .route("/api/v1/mail/images", post(handlers::mail_images::fetch))
        .route(
            "/api/v1/mail/image-senders/delete",
            post(handlers::mail_image_senders::delete),
        )
        .route(
            "/api/v1/mail/sender-rules",
            get(handlers::mail_sender_rules::list).post(handlers::mail_sender_rules::set),
        )
        .route(
            "/api/v1/mail/sender-rules/delete",
            post(handlers::mail_sender_rules::delete),
        )
        .route(
            "/api/v1/mail/sender-rules/:id",
            patch(handlers::mail_sender_rules::update),
        )
        .route(
            "/api/v1/mail/filters",
            get(handlers::mail_filters::list).post(handlers::mail_filters::create),
        )
        .route(
            "/api/v1/mail/filters/order",
            put(handlers::mail_filters::order),
        )
        .route(
            "/api/v1/mail/filters/apply",
            post(handlers::mail_filters::apply),
        )
        .route(
            "/api/v1/mail/filters/runs/:id",
            get(handlers::mail_filters::run_status),
        )
        .route(
            "/api/v1/mail/filters/:id",
            patch(handlers::mail_filters::update).delete(handlers::mail_filters::delete),
        )
        .route(
            "/api/v1/mail/domains",
            get(handlers::mail_domains::list).post(handlers::mail_domains::add),
        )
        .route(
            "/api/v1/mail/domains/addresses",
            post(handlers::mail_domains::create_address),
        )
        .route(
            "/api/v1/mail/domains/:id",
            get(handlers::mail_domains::get).delete(handlers::mail_domains::delete),
        )
        .route(
            "/api/v1/mail/domains/:id/catch-all",
            put(handlers::mail_domains::catch_all),
        )
        .route(
            "/api/v1/mail/forwardings",
            get(handlers::mail_forwardings::list).post(handlers::mail_forwardings::create),
        )
        .route(
            "/api/v1/mail/forwardings/:id",
            put(handlers::mail_forwardings::renew).delete(handlers::mail_forwardings::delete),
        )
        .route(
            "/api/v1/mail/forwardings/external",
            post(handlers::mail_forwardings::external),
        )
        .route(
            "/api/v1/mail/forwardings/:id/code",
            post(handlers::mail_forwardings::send_code),
        )
        .route(
            "/api/v1/mail/forwardings/:id/verify",
            post(handlers::mail_forwardings::verify),
        )
        .route(
            "/api/v1/mail/forwardings/external/decline",
            post(handlers::mail_forwardings::external_decline),
        )
        .route(
            "/api/v1/mail/forwardings/:id/reinvite",
            put(handlers::mail_forwardings::reinvite),
        )
        .route(
            "/api/v1/mail/forwardings/:id/pause",
            put(handlers::mail_forwardings::pause),
        )
        .route(
            "/api/v1/mail/forwardings/:id/resume",
            put(handlers::mail_forwardings::resume),
        )
        .route(
            "/api/v1/mail/forwardings/:id/conditions",
            put(handlers::mail_forwardings::conditions),
        )
        .route(
            "/api/v1/mail/forwardings/:id/activation",
            get(handlers::mail_forwardings::activation),
        )
        .route(
            "/api/v1/mail/forwardings/:id/accept",
            post(handlers::mail_forwardings::accept),
        )
        .route(
            "/api/v1/mail/forwardings/:id/decline",
            post(handlers::mail_forwardings::decline),
        )
        .route(
            "/api/v1/mail/addresses/:address/forwarding-keys/:key",
            delete(handlers::mail_forwardings::delete_key),
        )
        .route(
            "/api/v1/mail/labels",
            post(handlers::mail_folders::create_label),
        )
        .route(
            "/api/v1/mail/labels/:id",
            patch(handlers::mail_folders::update_label)
                .delete(handlers::mail_folders::delete_label),
        )
        .route(
            "/api/v1/mail/sending",
            get(handlers::mail_sending::own_status),
        )
        .route("/api/v1/mail/threads/:id", get(handlers::mail::thread))
        .route(
            "/api/v1/mail/drafts",
            post(handlers::mail_send::create_draft)
                .route_layer(DefaultBodyLimit::max(5 * 1024 * 1024)),
        )
        .route(
            "/api/v1/mail/drafts/:id",
            put(handlers::mail_send::update_draft)
                .route_layer(DefaultBodyLimit::max(5 * 1024 * 1024)),
        )
        .route(
            "/api/v1/mail/drafts/:id/attachments",
            get(handlers::mail_send::list_draft_attachments)
                .post(handlers::mail_send::add_draft_attachment)
                .route_layer(DefaultBodyLimit::max(
                    handlers::mail_send::MAX_MESSAGE_BYTES + 2 * 1024 * 1024,
                )),
        )
        .route(
            "/api/v1/mail/drafts/:id/attachments/:attachment",
            get(handlers::mail_send::draft_attachment_content)
                .delete(handlers::mail_send::delete_draft_attachment),
        )
        .route(
            "/api/v1/mail/send",
            post(handlers::mail_send::send)
                .route_layer(DefaultBodyLimit::max(handlers::mail_send::SEND_BODY_LIMIT)),
        )
        .route(
            "/api/v1/mail/messages/:id/content",
            get(handlers::mail::message_content),
        )
        .route(
            "/api/v1/mail/messages/:id/receipt",
            post(handlers::mail::receipt_sent),
        )
        .route(
            "/api/v1/mail/messages/:id/unsubscribe",
            post(handlers::mail::unsubscribe)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/contacts",
            get(handlers::contacts::list).post(handlers::contacts::create),
        )
        .route(
            "/api/v1/calendar/calendars",
            get(handlers::calendar::list).post(handlers::calendar::create),
        )
        .route(
            "/api/v1/calendar/calendars/:id",
            put(handlers::calendar::update).delete(handlers::calendar::delete),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events",
            get(handlers::calendar::events),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events/by-uid",
            get(handlers::calendar::events_by_uid),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events/all",
            get(handlers::calendar::all_events),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events/revisions",
            get(handlers::calendar::event_revisions),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events/sync",
            post(handlers::calendar::sync),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events/adopt",
            post(handlers::calendar_invitations::adopt),
        )
        .route(
            "/api/v1/calendar/shared-events/:id/attendees/:token",
            put(handlers::calendar_invitations::answer),
        )
        .route(
            "/api/v1/calendar/invitations/events",
            get(handlers::calendar_invitations::invitations),
        )
        .route(
            "/api/v1/calendar/invitations/events/:id",
            delete(handlers::calendar_invitations::leave),
        )
        .route(
            "/api/v1/calendar/holidays",
            get(handlers::calendar_holidays::holidays),
        )
        .route(
            "/api/v1/calendar/feed-key",
            get(handlers::calendar_feeds::get_feed_key),
        )
        .route(
            "/api/v1/calendar/settings/invitations",
            get(handlers::calendar_invitations::settings)
                .put(handlers::calendar_invitations::update_settings),
        )
        .route(
            "/api/v1/calendar/alarms",
            get(handlers::calendar_reminders::alarms),
        )
        .route(
            "/api/v1/calendar/settings",
            get(handlers::calendar_reminders::settings)
                .put(handlers::calendar_reminders::put_settings),
        )
        .route(
            "/api/v1/calendar/push-subscription",
            put(handlers::calendar_reminders::put_push_subscription)
                .delete(handlers::calendar_reminders::delete_push_subscription),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events/:eventId",
            get(handlers::calendar::event),
        )
        .route(
            "/api/v1/calendar/calendars/:id/keys",
            get(handlers::calendar_sharing::keys),
        )
        .route(
            "/api/v1/calendar/calendars/:id/keys/rotate",
            post(handlers::calendar_sharing::rotate),
        )
        .route(
            "/api/v1/calendar/calendars/:id/keys/prune",
            post(handlers::calendar_sharing::prune),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events/stale",
            get(handlers::calendar_sharing::stale_events),
        )
        .route(
            "/api/v1/calendar/calendars/:id/events/rewrap",
            post(handlers::calendar_sharing::rewrap),
        )
        .route(
            "/api/v1/calendar/calendars/:id/members",
            get(handlers::calendar_sharing::members),
        )
        .route(
            "/api/v1/calendar/calendars/:id/members/:accountId",
            patch(handlers::calendar_sharing::change_member)
                .delete(handlers::calendar_sharing::leave),
        )
        .route(
            "/api/v1/calendar/calendars/:id/invitations",
            post(handlers::calendar_sharing::invite),
        )
        .route(
            "/api/v1/calendar/calendars/:id/invitations/:invitationId",
            delete(handlers::calendar_sharing::revoke),
        )
        .route(
            "/api/v1/calendar/calendars/:id/links",
            get(handlers::calendar_sharing::links).post(handlers::calendar_sharing::create_link),
        )
        .route(
            "/api/v1/calendar/calendars/:id/links/:linkId",
            delete(handlers::calendar_sharing::delete_link),
        )
        .route(
            "/api/v1/calendar/invitations",
            get(handlers::calendar_sharing::invitations),
        )
        .route(
            "/api/v1/calendar/invitations/:id/accept",
            post(handlers::calendar_sharing::accept),
        )
        .route(
            "/api/v1/calendar/invitations/:id/decline",
            post(handlers::calendar_sharing::decline),
        )
        .route(
            "/api/v1/calendar/tombstones",
            get(handlers::calendar_sharing::tombstones),
        )
        .route(
            "/api/v1/calendar/tombstones/:calendarId",
            delete(handlers::calendar_sharing::delete_tombstone),
        )
        .route(
            "/api/v1/calendar/busy",
            get(handlers::calendar_sharing::busy),
        )
        .route(
            "/api/v1/calendar/links/:id",
            get(handlers::calendar_links::link),
        )
        .route(
            "/api/v1/calendar/links/:id/events",
            get(handlers::calendar_links::events),
        )
        .route(
            "/api/v1/calendar/links/:id/busy",
            get(handlers::calendar_links::busy),
        )
        .route(
            "/api/v1/calendar/links/:id/calendar.ics",
            get(handlers::calendar_links::feed),
        )
        .route(
            "/api/v1/contacts/delete",
            post(handlers::contacts::delete_many),
        )
        .route("/api/v1/contacts/import", post(handlers::contacts::import))
        .route("/api/v1/contacts/emails", get(handlers::contacts::emails))
        .route(
            "/api/v1/contacts/:id",
            put(handlers::contacts::update).delete(handlers::contacts::delete),
        )
        .route(
            "/api/v1/mail/addresses/:id/keys",
            post(handlers::mail_keys::add_key),
        )
        .route(
            "/api/v1/mail/addresses/:id/key-list",
            put(handlers::mail_keys::update_key_list),
        )
        .route(
            "/api/v1/mail/addresses/order",
            put(handlers::mail_addresses::order),
        )
        .route(
            "/api/v1/mail/addresses/:id/disable",
            put(handlers::mail_addresses::disable),
        )
        .route(
            "/api/v1/mail/addresses/:id/enable",
            put(handlers::mail_addresses::enable),
        )
        .route(
            "/api/v1/mail/addresses/:id/delete",
            put(handlers::mail_addresses::delete),
        )
        .route(
            "/api/v1/account/storage/versions",
            get(handlers::storage::version_ages),
        )
        .route(
            "/api/v1/account/storage/versions/prune",
            post(handlers::storage::prune_versions),
        )
        .route("/api/v1/account/2fa/setup", post(auth::setup_totp))
        .route("/api/v1/account/2fa/verify", post(auth::verify_totp))
        .route("/api/v1/account/2fa", delete(auth::disable_totp))
        .route(
            "/api/v1/account/2fa/recovery-codes",
            get(auth::recovery_codes_left).post(auth::renew_recovery_codes),
        )
        .route(
            "/api/v1/auth/security-keys",
            get(handlers::security_keys::list),
        )
        .route(
            "/api/v1/auth/security-keys/register/start",
            post(handlers::security_keys::register_start),
        )
        .route(
            "/api/v1/auth/security-keys/register/finish",
            post(handlers::security_keys::register_finish)
                .route_layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/api/v1/auth/security-keys/proof/start",
            post(handlers::security_keys::proof_start),
        )
        .route(
            "/api/v1/auth/security-keys/require-uv",
            put(handlers::security_keys::set_require_uv),
        )
        .route(
            "/api/v1/auth/security-keys/:id",
            patch(handlers::security_keys::rename).delete(handlers::security_keys::remove),
        )
        .route(
            "/api/v1/accounts/by-address/:address",
            get(auth::get_user_by_address).route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/accounts/:accountId",
            get(handlers::accounts::by_id).route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/drive/identities",
            post(identity::drive_identities)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/mail/keys",
            get(handlers::mail_keys::lookup_keys)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/mail/keys/outside",
            get(handlers::mail_keys::outside_keys)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route("/api/v1/mail/groups", get(handlers::mail_groups::my_groups))
        .route(
            "/api/v1/mail/accounts",
            get(handlers::mail_groups::resolve_account)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/mail/groups/directory",
            get(handlers::mail_groups::directory)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/mail/groups/recipients",
            get(handlers::mail_groups::recipients)
                .route_layer(from_fn(middleware::rate_limit_user_lookup)),
        )
        .route(
            "/api/v1/mail/groups/:id",
            get(handlers::mail_groups::group_detail).patch(handlers::mail_groups::update_group),
        )
        .route(
            "/api/v1/mail/groups/:id/members",
            put(handlers::mail_groups::set_members),
        )
        .route(
            "/api/v1/mail/groups/:id/keys",
            get(handlers::mail_groups::group_keys).post(handlers::mail_groups::rotate_group_key),
        )
        // --- Collections (authenticated). ---
        .route(
            "/api/v1/drive/collections",
            get(collections::list_collections).post(collections::create_collection),
        )
        .route(
            "/api/v1/drive/collections/:id",
            get(collections::get_collection)
                .put(collections::update_collection)
                .delete(collections::delete_collection),
        )
        .route(
            "/api/v1/drive/collections/:id/color",
            patch(collections::update_collection_color),
        )
        .route(
            "/api/v1/drive/collections/:id/share",
            post(collections::share_collection),
        )
        .route(
            "/api/v1/drive/profile-keys",
            put(drive_profile_keys::put_profile_key),
        )
        .route("/api/v1/drive/people", get(drive_profile_keys::list_people))
        // --- Maps (docs/plans/maps.md). ---
        .route("/api/v1/maps", get(maps::get_config))
        .route(
            "/api/v1/account/ui-preferences",
            get(ui_preferences::get_ui_preferences).put(ui_preferences::put_ui_preferences),
        )
        .route("/api/v1/maps/preferences", put(maps::put_preferences))
        .route("/api/v1/maps/proxy/:provider/*path", get(maps::proxy))
        // --- Photos (docs/plans/photos.md). ---
        .route(
            "/api/v1/photos/preferences",
            get(photos::get_preferences).put(photos::put_preferences),
        )
        .route(
            "/api/v1/photos/albums",
            get(albums::list).post(albums::create),
        )
        .route("/api/v1/photos/albums/:id", delete(albums::delete))
        .route(
            "/api/v1/photos/albums/:id/items",
            get(albums::items).post(albums::add_items),
        )
        .route(
            "/api/v1/photos/albums/:id/items/remove",
            post(albums::remove_items),
        )
        .route("/api/v1/photos/albums/:id/keys", get(albums::keys))
        .route("/api/v1/photos/albums/:id/record", put(albums::put_record))
        .route(
            "/api/v1/photos/albums/:id/membership",
            delete(albums::leave),
        )
        // --- Live-location streams (docs/plans/maps.md). ---
        .route(
            "/api/v1/chat/live-locations",
            post(live_locations::create).route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/chat/live-locations/:streamId",
            get(live_locations::read)
                .put(live_locations::write)
                .delete(live_locations::delete)
                .route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/drive/collections/:id/federated-shares",
            post(drive_federation::create_federated_share),
        )
        .route(
            "/api/v1/drive/collections/:id/files",
            get(files::list_files),
        )
        .route("/api/v1/drive/files", get(files::list_all_files))
        // --- Folder access: key history, who has access, rotation. ---
        .route(
            "/api/v1/drive/collections/:id/epochs",
            get(folder_access::epochs),
        )
        .route(
            "/api/v1/drive/collections/:id/access",
            get(folder_access::access),
        )
        .route(
            "/api/v1/drive/collections/:id/rotate",
            post(folder_access::rotate).route_layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/api/v1/drive/files/:id/rekey", post(folder_access::rekey))
        // --- Sharing a single file (docs/plans/drive-file-sharing.md). ---
        .route(
            "/api/v1/drive/files/:id/share",
            post(file_shares::share_file),
        )
        .route(
            "/api/v1/drive/files/:id/access",
            get(file_shares::file_access),
        )
        .route("/api/v1/drive/files/:id/shares", put(file_shares::reseal))
        .route(
            "/api/v1/drive/files/:id/sharing",
            put(file_shares::set_sharing),
        )
        .route("/api/v1/drive/files/:id/rotate", post(file_shares::rotate))
        .route(
            "/api/v1/drive/shared-with-me",
            get(file_shares::shared_with_me),
        )
        .route(
            "/api/v1/drive/shared-with-me/pending",
            get(file_shares::pending),
        )
        .route("/api/v1/drive/shared-by-me", get(file_shares::shared_by_me))
        // --- Moving files and folders (docs/plans/drive-move.md). ---
        .route("/api/v1/drive/files/:id/move", post(drive_move::move_file))
        .route(
            "/api/v1/drive/files/:id/content-hash",
            put(handlers::name_hashes::set_content_hash),
        )
        .route(
            "/api/v1/drive/collections/:id/available-hashes",
            post(handlers::name_hashes::available_hashes),
        )
        .route(
            "/api/v1/drive/top-level-available-hashes",
            post(handlers::name_hashes::top_level_available_hashes),
        )
        .route(
            "/api/v1/drive/collections/:id/move",
            post(drive_move::move_collection),
        )
        // --- Devices (authenticated) ---
        .route(
            "/api/v1/account/devices",
            post(account_devices::register_device).get(account_devices::list_devices),
        )
        .route(
            "/api/v1/account/devices/tickets",
            post(account_devices::create_device_ticket),
        )
        // --- Chat (E2EE messaging; authenticated via AuthAccount except the WS, which
        // validates its token pre-upgrade like the collab WS) ---
        .route(
            "/api/v1/chat/devices",
            post(chat::register_device).get(chat::list_devices),
        )
        .route(
            "/api/v1/chat/devices/:deviceId",
            patch(chat::rename_device).delete(chat::revoke_device),
        )
        .route(
            "/api/v1/chat/backup",
            post(handlers::chat_backup::provision)
                .get(handlers::chat_backup::status)
                .route_layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/v1/chat/backup/segments",
            post(handlers::chat_backup::append_segment)
                .get(handlers::chat_backup::list_segments)
                .route_layer(DefaultBodyLimit::max(400 * 1024)),
        )
        .route(
            "/api/v1/chat/backup/bases",
            post(handlers::chat_backup::stage_base)
                .route_layer(DefaultBodyLimit::max(129 * 1024 * 1024)),
        )
        .route(
            "/api/v1/chat/backup/bases/:objectId",
            get(handlers::chat_backup::download_base),
        )
        .route(
            "/api/v1/chat/backup/manifest",
            put(handlers::chat_backup::commit_manifest)
                .route_layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/v1/chat/backup/media/copy",
            post(handlers::chat_backup::copy_media).route_layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/v1/chat/backup/media",
            post(handlers::chat_backup::upload_media)
                .route_layer(DefaultBodyLimit::max(2 * 1024 * 1024 * 1024 + 1024 * 1024)),
        )
        .route(
            "/api/v1/chat/backup/media/reconciliation",
            post(handlers::chat_backup::reconcile_media)
                .route_layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/api/v1/chat/backup/media/:mediaId",
            get(handlers::chat_backup::download_media),
        )
        .route(
            "/api/v1/account/devices/session",
            get(account_devices::get_device_session),
        )
        .route("/api/v1/chat/manifest", post(chat::publish_manifest))
        .route(
            "/api/v1/chat/profile",
            get(chat::get_own_profile)
                .put(chat::put_profile)
                .route_layer(DefaultBodyLimit::max(1024 * 1024)),
        )
        .route(
            "/api/v1/chat/sealed-sender/certificate",
            post(sealed_sender_service::issue_sender_certificate)
                .route_layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/api/v1/chat/sealed-sender/servers/:domain/policy",
            get(sealed_sender_service::get_domain_policy),
        )
        .route(
            "/api/v1/chat/accounts/:accountId/profile/:version",
            get(chat::get_user_profile),
        )
        .route(
            "/api/v1/chat/accounts/:accountId/manifest",
            get(chat::get_user_manifest),
        )
        .route(
            "/api/v1/chat/accounts/:accountId/manifest-history",
            get(chat::get_manifest_history).route_layer(from_fn(middleware::rate_limit_chat_keys)),
        )
        .route("/api/v1/chat/keys", put(chat::replenish_keys))
        .route("/api/v1/chat/keys/count", get(chat::prekey_count))
        .route(
            "/api/v1/chat/link-tokens",
            post(handlers::chat_provisioning::create_link_token),
        )
        .route(
            "/api/v1/chat/provisioning/ticket",
            post(handlers::chat_provisioning::create_ticket)
                .route_layer(from_fn(middleware::rate_limit_chat_provisioning)),
        )
        .route(
            "/api/v1/chat/provisioning",
            get(handlers::chat_provisioning::socket),
        )
        .route(
            "/api/v1/chat/provisioning/:address",
            // Above `chatProvisionBodyBytes`' largest (64 KiB), base64; the
            // handler holds a body to the setting.
            put(handlers::chat_provisioning::relay).route_layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/v1/chat/account-identity",
            // The ceiling the settings' maxima allow: ten devices' syncs at
            // `chatDistributionMessageBytes`' largest, base64, plus their keys.
            put(handlers::chat_identity::distribute_identity)
                .route_layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route(
            "/api/v1/chat/keys/check",
            post(handlers::chat_identity::check_keys).route_layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/v1/chat/accounts/:accountId/keys",
            get(chat::get_user_bundles).route_layer(from_fn(middleware::rate_limit_chat_keys)),
        )
        .route(
            "/api/v1/chat/anonymous/accounts/:accountId/keys",
            post(chat::get_anonymous_bundles)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_chat_anonymous)),
        )
        .route(
            "/api/v1/chat/anonymous/messages/multi",
            post(handlers::chat_multi::send_multi)
                // The largest payload the format takes, base64, and the rest.
                .route_layer(DefaultBodyLimit::max(handlers::chat_multi::MAX_BODY))
                .route_layer(from_fn(middleware::rate_limit_chat_anonymous)),
        )
        .route(
            "/api/v1/chat/anonymous/messages/batch",
            post(chat::send_sealed_batch)
                .route_layer(DefaultBodyLimit::max(
                    kutup_chat_proto::MAX_SEALED_BATCH_BYTES + 64 * 1024,
                ))
                .route_layer(from_fn(middleware::rate_limit_chat_anonymous)),
        )
        .route(
            "/api/v1/chat/anonymous/accounts/:accountId/messages",
            post(chat::send_sealed_messages)
                .route_layer(DefaultBodyLimit::max(1024 * 1024))
                .route_layer(from_fn(middleware::rate_limit_chat_anonymous)),
        )
        .route(
            "/api/v1/chat/accounts/:accountId/messages",
            post(chat::send_messages).route_layer(DefaultBodyLimit::max(FED_CHAT_BODY_LIMIT_BYTES)),
        )
        .route(
            "/api/v1/chat/sync/messages",
            post(chat::sync_messages).route_layer(DefaultBodyLimit::max(FED_CHAT_BODY_LIMIT_BYTES)),
        )
        .route("/api/v1/chat/messages", get(chat::drain_mailbox))
        .route("/api/v1/chat/messages/ack", post(chat::ack_messages))
        .route("/api/v1/chat/link-preview", post(chat_link_preview::fetch))
        .route("/api/v1/chat/call-servers", get(calls::call_servers))
        .route(
            "/api/v1/chat/group-calls/token",
            post(chat_calls::group_call_token).route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/chat/groups/gateway-key",
            get(chat_groups::routes::gateway_key),
        )
        .route(
            "/api/v1/chat/groups/relay/:server",
            post(chat_groups::routes::relay)
                .route_layer(DefaultBodyLimit::max(chat_groups::routes::MAX_SEALED)),
        )
        .route(
            "/api/v1/chat/call-links",
            post(chat_calls::call_links::create)
                .get(chat_calls::call_links::list)
                .route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/chat/call-links/token",
            post(chat_calls::call_links::token)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link)),
        )
        .route(
            "/api/v1/chat/call-links/info",
            post(chat_calls::call_links::info)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link)),
        )
        .route(
            "/api/v1/chat/call-links/knock",
            post(chat_calls::call_link_waiting::knock)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link)),
        )
        .route(
            "/api/v1/chat/call-links/knock/status",
            post(chat_calls::call_link_waiting::knock_status)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/knock/leave",
            post(chat_calls::call_link_waiting::leave_knock)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/knocks",
            post(chat_calls::call_link_waiting::knocks)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/knocks/decide",
            post(chat_calls::call_link_waiting::decide)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/roles",
            post(chat_calls::call_link_moderation::roles)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/co-hosts",
            post(chat_calls::call_link_moderation::set_co_host)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/participants/remove",
            post(chat_calls::call_link_moderation::remove_participant)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/participants/mute",
            post(chat_calls::call_link_moderation::mute)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/participants/screen",
            post(chat_calls::call_link_moderation::set_screen_share)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/lock",
            post(chat_calls::call_link_moderation::lock)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/end",
            post(chat_calls::call_link_moderation::end)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_call_link_poll)),
        )
        .route(
            "/api/v1/chat/call-links/:roomId",
            delete(chat_calls::call_links::delete),
        )
        .route(
            "/api/v1/chat/call-links/:roomId/waiting-room",
            put(chat_calls::call_link_waiting::set_waiting_room)
                .route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/chat/call-links/:roomId/info",
            put(chat_calls::call_links::update_info).route_layer(DefaultBodyLimit::max(4 * 1024)),
        )
        .route(
            "/api/v1/chat/push-subscription",
            put(web_push::put_subscription)
                .delete(web_push::delete_subscription)
                .route_layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route("/api/v1/chat/ws", get(chat::ws))
        // Chat-media uses the same storage client and tus multipart semantics,
        // but a separate typed object namespace and quota reference model.
        .route(
            "/api/v1/chat/media/uploads",
            post(chat_media::create_upload),
        )
        .route(
            "/api/v1/chat/media/uploads/:id",
            patch(chat_media::patch_upload)
                .head(chat_media::head_upload)
                .delete(chat_media::delete_upload)
                .route_layer(DefaultBodyLimit::max(6 * 1024 * 1024)),
        )
        .route(
            "/api/v1/chat/media/objects/:attachmentId",
            get(chat_media::download_object).delete(chat_media::discard_origin_object),
        )
        .route(
            "/api/v1/chat/media/references/:attachmentId",
            get(chat_media::reference_info).delete(chat_media::clear_reference),
        )
        .route(
            "/api/v1/chat/media/deliveries",
            post(chat_media::deliver_local).route_layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/v1/chat/media/storage",
            get(chat_media::storage_summary),
        )
        // --- tus.io resumable uploads. The OPTIONS discovery is served by the
        // `tus_options_passthrough` layer (mirroring Fiber, which lets non-preflight
        // OPTIONS reach the handler); the rest authenticate via the AuthAccount extractor
        // inside each handler. ---
        .route("/api/v1/drive/uploads", post(tus::create))
        .route(
            "/api/v1/drive/uploads/:id",
            patch(tus::patch)
                .head(tus::head)
                .delete(tus::delete)
                .route_layer(DefaultBodyLimit::max(TUS_PATCH_LIMIT_BYTES)),
        )
        // --- Files (authenticated) ---
        .route(
            "/api/v1/drive/files",
            // The upload limit is a site setting the handler counts against
            // as the body arrives (driveUploadMaxBytes).
            post(files::upload).route_layer(DefaultBodyLimit::disable()),
        )
        .route("/api/v1/drive/limits", get(files::limits))
        .route("/api/v1/drive/files/:id/download", get(files::download))
        .route(
            "/api/v1/drive/files/:id/original",
            get(files::download_original),
        )
        .route(
            "/api/v1/drive/files/:id",
            put(files::update_metadata).delete(files::delete),
        )
        .route(
            "/api/v1/drive/files/:fileId/claim-seed",
            post(files::claim_seed),
        )
        .route(
            "/api/v1/drive/files/:id/revisions/:revisionId/commit",
            post(revision_commit::commit),
        )
        // --- Trash (authenticated; owner-scoped soft-delete + 30-day retention) ---
        .route("/api/v1/drive/trash", get(trash::list).delete(trash::empty))
        .route("/api/v1/drive/trash/:id", delete(trash::destroy))
        .route("/api/v1/drive/trash/:id/restore", post(trash::restore))
        .route(
            "/api/v1/drive/files/:fileId/versions",
            get(file_versions::list)
                .post(file_versions::create)
                // Counted by the handler (driveVersionMaxBytes).
                .route_layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/v1/drive/files/:fileId/versions/:vid/download",
            get(file_versions::download),
        )
        .route(
            "/api/v1/drive/files/:fileId/versions/:vid",
            patch(file_versions::patch).delete(file_versions::delete),
        )
        .route(
            "/api/v1/drive/files/:fileId/assets/:assetId",
            put(file_assets::upload)
                .get(file_assets::download)
                // One asset envelope plus the multipart framing.
                .route_layer(DefaultBodyLimit::max(
                    kutup_crypto::drive_envelope::MAX_WHITEBOARD_ASSET_ENVELOPE_BYTES + 64 * 1024,
                )),
        )
        .route(
            "/api/v1/drive/files/:fileId/thumbnails/:variant",
            put(file_thumbnails::upload)
                .get(file_thumbnails::download)
                // A large thumbnail envelope, whole, and no more.
                .route_layer(DefaultBodyLimit::max(1100 * 1024)),
        )
        .route(
            "/api/v1/drive/files/:fileId/thumbnails",
            delete(file_thumbnails::delete),
        )
        // --- Collab-edit WebSocket. Auth (token + file access + device) happens inside the
        // handler before the upgrade (mirrors Go's PreUpgrade — browsers can't set headers
        // on `new WebSocket`, so the token may arrive via ?token=). ---
        .route("/api/v1/drive/files/:fileId/collab/ws", get(collab::ws))
        // The log over HTTP, for a peer without a socket (the CLI).
        .route(
            "/api/v1/drive/files/:fileId/collab/frames",
            get(collab::get_frames)
                .post(collab::post_frame)
                // One sealed frame at most.
                .route_layer(DefaultBodyLimit::max(
                    kutup_crypto::envelope::MAX_PLAINTEXT_BYTES
                        + kutup_crypto::envelope::MIN_PACKED,
                )),
        )
        // --- Public shares. Create is authenticated; the read/download endpoints are
        // anonymous (the token is the capability). ---
        .route(
            "/api/v1/drive/public-links",
            post(shares::create_public_share),
        )
        .route(
            "/api/v1/drive/public-links/:token",
            get(shares::get_public_share).route_layer(from_fn(middleware::no_store)),
        )
        // A link's password: its salt and cost for anyone with the link, set
        // by its owner (docs/plans/drive-link-password.md).
        .route(
            "/api/v1/drive/public-links/:token/password",
            get(handlers::link_settings::password_params)
                .put(handlers::link_settings::set_password)
                .route_layer(from_fn(middleware::no_store)),
        )
        .route(
            "/api/v1/drive/public-links/:token/expiry",
            put(handlers::link_settings::set_expiry),
        )
        .route(
            "/api/v1/drive/public-links/:token/files",
            get(shares::list_public_share_files).route_layer(from_fn(middleware::no_store)),
        )
        .route(
            "/api/v1/drive/public-links/:token/epochs",
            get(shares::public_share_epochs).route_layer(from_fn(middleware::no_store)),
        )
        .route(
            "/api/v1/drive/public-links/:token/album",
            get(shares::public_album_items).route_layer(from_fn(middleware::no_store)),
        )
        .route(
            "/api/v1/drive/public-links/:token/files/:fileId/thumbnails/:variant",
            get(shares::public_thumbnail).route_layer(from_fn(middleware::no_store)),
        )
        .route(
            "/api/v1/drive/public-links/:token/files/:fileId/state",
            get(shares::public_share_state).route_layer(from_fn(middleware::no_store)),
        )
        // Content-Security-Policy violation reports from the web apps: anyone,
        // a small body, a per-address limit (docs/content-security-policy.md).
        .route(
            "/api/csp-report",
            post(handlers::csp_reports::csp_report)
                .route_layer(DefaultBodyLimit::max(handlers::csp_reports::BODY_LIMIT))
                .route_layer(from_fn(middleware::rate_limit_csp_reports)),
        )
        .route(
            "/api/v1/drive/public-links/:token/report",
            post(link_reports::report_public_link)
                .route_layer(from_fn(middleware::rate_limit_report)),
        )
        .route(
            "/api/v1/drive/public-links/:token/files/:fileId/assets/:assetId",
            get(shares::public_share_asset).route_layer(from_fn(middleware::no_store)),
        )
        .route(
            "/api/v1/drive/public-links/:token/files/:fileId/download",
            get(shares::download_public_share_file).route_layer(from_fn(middleware::no_store)),
        )
        // --- Server-to-server endpoints. Every feature uses the shared v2
        // identity, discovery, policy, pinning, replay, and signed transport. ---
        .route(
            "/api/fed/v2/chat/accounts/:accountId/keys",
            get(chat_federation::get_user_bundles)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/sealed/accounts/:accountId/keys",
            post(chat_federation::get_sealed_user_bundles)
                .route_layer(DefaultBodyLimit::max(8 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/sealed/multi",
            post(handlers::chat_multi::deliver_federated)
                .route_layer(DefaultBodyLimit::max(handlers::chat_multi::MAX_BODY))
                .route_layer(from_fn(middleware::rate_limit_fed_multi)),
        )
        .route(
            "/api/fed/v2/chat/sealed/batch",
            post(chat_federation::deliver_sealed_batch)
                .route_layer(DefaultBodyLimit::max(
                    kutup_chat_proto::MAX_SEALED_BATCH_BYTES,
                ))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/sealed/messages",
            post(chat_federation::deliver_sealed_messages)
                .route_layer(DefaultBodyLimit::max(1024 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/groups/gateway",
            post(chat_groups::routes::fed_gateway)
                .route_layer(DefaultBodyLimit::max(chat_groups::routes::MAX_SEALED))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/groups/gateway-key",
            get(chat_groups::routes::fed_gateway_key)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/group-calls/token",
            post(chat_calls::federated_group_call_token)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/policies/:feature",
            get(crate::federation::get_federated_feature_policy)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/accounts/:accountId/profile/:version",
            get(chat_federation::get_user_profile)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/accounts/:accountId/manifest-history",
            get(chat_federation::get_manifest_history)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/accounts/:accountId/manifest",
            get(chat_federation::get_manifest)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            federation_stream_control::PATH,
            post(federation_stream_control::receive)
                .route_layer(DefaultBodyLimit::max(4 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/messages",
            post(chat_federation::deliver_messages)
                .route_layer(DefaultBodyLimit::max(FED_CHAT_BODY_LIMIT_BYTES))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/media/offers",
            post(chat_media_federation::receive_offer)
                .route_layer(DefaultBodyLimit::max(64 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/media/objects",
            post(chat_media_federation::serve_object)
                .route_layer(DefaultBodyLimit::max(64 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        // The account namespace, for Chat's and Drive's requests alike (the
        // signed request's feature says which; docs/plans/api-surface.md
        // §3): the one lookup by name, and rename announces.
        .route(
            "/api/fed/v2/accounts/lookup",
            get(remote_renames::fed_lookup).route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/accounts/renames",
            post(remote_renames::announce).route_layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route(
            "/api/fed/v2/drive/accounts/:accountId",
            get(handlers::accounts::fed_by_id)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/chat/live-locations/:streamId",
            get(live_locations::federated_read)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/profile-keys",
            put(drive_profile_keys::receive_profile_key)
                .route_layer(DefaultBodyLimit::max(16 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/invite",
            get(drive_federation::get_invite)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/files",
            get(drive_federation::list_files)
                .post(drive_federation::upload_file)
                // Spooled against the upload limit, a site setting.
                .route_layer(DefaultBodyLimit::disable())
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/epochs",
            get(drive_federation::list_epochs)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/files/:fileId/content",
            get(drive_federation::download_file)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/subscribe",
            post(collab_federation::subscribe)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/unsubscribe",
            post(collab_federation::unsubscribe)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/frames",
            post(collab_federation::frames)
                .route_layer(DefaultBodyLimit::max(8 * 1024 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/log",
            post(collab_federation::log).route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/versions/list",
            post(collab_federation::versions_list)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/versions/create",
            post(collab_federation::versions_create)
                .route_layer(DefaultBodyLimit::max(collab_federation::VERSION_BODY_LIMIT))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/versions/patch",
            post(collab_federation::versions_patch)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/claim-seed",
            post(collab_federation::claim_seed)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/push",
            post(collab_federation::receive_push)
                .route_layer(DefaultBodyLimit::max(8 * 1024 * 1024))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/assets/create",
            post(collab_federation::assets_create)
                .route_layer(DefaultBodyLimit::max(collab_federation::ASSET_BODY_LIMIT))
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/files/:fileId/assets/:assetId",
            get(collab_federation::asset_content)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/collab/files/:fileId/versions/:vid",
            get(collab_federation::version_content)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/file-shares/invite",
            get(drive_federation_files::get_file_invite)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/file-shares/content",
            get(drive_federation_files::get_file_content)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/files/:fileId/state",
            get(drive_federation_files::get_folder_file_state)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/album",
            get(drive_federation_albums::album_items)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/album-record",
            get(drive_federation_albums::album_record)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/files/:fileId/thumbnails/:variant",
            get(drive_federation_albums::thumbnail)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/file-shares/state",
            get(drive_federation_files::get_file_state)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        .route(
            "/api/fed/v2/drive/folder-shares/files/:fileId",
            delete(drive_federation::delete_file)
                .route_layer(from_fn(middleware::rate_limit_fed_users)),
        )
        // --- Authenticated local Drive adapter. The browser never receives a
        // stored remote capability after invite acceptance. ---
        .route(
            "/api/v1/drive/federation/folder-shares",
            post(drive_federation::accept_incoming_share)
                .get(drive_federation::list_incoming_shares),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId",
            delete(drive_federation::remove_incoming_share),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/state",
            get(drive_federation_files::proxy_folder_file_state),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/album",
            get(drive_federation_albums::proxy_album_items),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/album-record",
            get(drive_federation_albums::proxy_album_record),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/thumbnails/:variant",
            get(drive_federation_albums::proxy_thumbnail),
        )
        // Live editing of files on other servers, relayed through this one:
        // the same suffixes as `/api/v1/drive/files/:id/…`.
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/collab/ws",
            get(collab_federation::ws_folder_file),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id/collab/ws",
            get(collab_federation::ws_shared_file),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/versions",
            get(collab_federation::folder_versions)
                .post(collab_federation::folder_version_create)
                .route_layer(DefaultBodyLimit::max(collab_federation::VERSION_BODY_LIMIT)),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id/versions",
            get(collab_federation::file_versions)
                .post(collab_federation::file_version_create)
                .route_layer(DefaultBodyLimit::max(collab_federation::VERSION_BODY_LIMIT)),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/versions/:vid/download",
            get(collab_federation::folder_version_download),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id/versions/:vid/download",
            get(collab_federation::file_version_download),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/versions/:vid",
            patch(collab_federation::folder_version_patch),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id/versions/:vid",
            patch(collab_federation::file_version_patch),
        )
        // Pictures in notes and on whiteboards of files on other servers.
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/assets/:assetId",
            get(collab_federation::folder_asset_download)
                .put(collab_federation::folder_asset_upload)
                .route_layer(DefaultBodyLimit::max(
                    kutup_crypto::drive_envelope::MAX_WHITEBOARD_ASSET_ENVELOPE_BYTES + 64 * 1024,
                )),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id/assets/:assetId",
            get(collab_federation::file_asset_download)
                .put(collab_federation::file_asset_upload)
                .route_layer(DefaultBodyLimit::max(
                    kutup_crypto::drive_envelope::MAX_WHITEBOARD_ASSET_ENVELOPE_BYTES + 64 * 1024,
                )),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/claim-seed",
            post(collab_federation::folder_claim_seed),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id/claim-seed",
            post(collab_federation::file_claim_seed),
        )
        .route(
            "/api/v1/drive/federation/file-shares",
            post(drive_federation_files::accept_file_share)
                .get(drive_federation_files::list_file_shares),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id",
            get(drive_federation_files::get_file_share)
                .delete(drive_federation_files::remove_file_share),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id/content",
            get(drive_federation_files::proxy_file_content),
        )
        .route(
            "/api/v1/drive/federation/file-shares/:id/state",
            get(drive_federation_files::proxy_file_state),
        )
        .route(
            "/api/v1/drive/files/:id/federated-shares",
            post(drive_federation_files::create_federated_file_share),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files",
            get(drive_federation::proxy_list_files)
                .post(drive_federation::proxy_upload)
                // Spooled against the upload limit, a site setting.
                .route_layer(DefaultBodyLimit::disable()),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/refresh",
            post(drive_federation::refresh_incoming_share),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/epochs",
            get(drive_federation::proxy_list_epochs),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId/content",
            get(drive_federation::proxy_download),
        )
        .route(
            "/api/v1/drive/federation/folder-shares/:shareId/files/:fileId",
            delete(drive_federation::proxy_delete),
        )
        // --- Admin (authenticated + isAdmin via the AdminAccount extractor; a stricter
        //     per-IP rate limit fronts every admin route). ---
        .merge(
            Router::new()
                .route(
                    "/api/v1/admin/accounts",
                    get(admin::list_users).post(admin::create_user),
                )
                .route(
                    "/api/v1/admin/accounts/:id",
                    put(admin::update_user).delete(admin::delete_user),
                )
                .route(
                    "/api/v1/admin/accounts/:id/2fa",
                    delete(admin::force_disable_2fa),
                )
                .route(
                    "/api/v1/admin/accounts/:id/rotate-temp-password",
                    post(admin::rotate_temp_password),
                )
                .route(
                    "/api/v1/admin/accounts/:id/reset-keys",
                    post(admin::wipe_user),
                )
                .route("/api/v1/admin/accounts/:id/close", post(admin::close_user))
                .route(
                    "/api/v1/admin/accounts/:id/legal-hold",
                    put(admin::set_legal_hold).delete(admin::clear_legal_hold),
                )
                .route(
                    "/api/v1/admin/accounts/:id/reset-grant",
                    post(admin::reset_grant),
                )
                .route("/api/v1/admin/reports", get(link_reports::list_reports))
                .route(
                    "/api/v1/admin/reports/:id/dismiss",
                    post(link_reports::dismiss_report),
                )
                .route(
                    "/api/v1/admin/reports/:id/remove-link",
                    post(link_reports::remove_reported_link),
                )
                .route(
                    "/api/v1/admin/legal/documents",
                    get(legal::admin_documents).post(legal::publish),
                )
                .route(
                    "/api/v1/admin/public-links/:id/block",
                    post(link_reports::block_link).delete(link_reports::unblock_link),
                )
                .route("/api/v1/admin/feedback", get(feedback::list_feedback))
                .route(
                    "/api/v1/admin/feedback/:id/resolve",
                    post(feedback::resolve_feedback),
                )
                .route(
                    "/api/v1/admin/feedback/:id",
                    delete(feedback::delete_feedback),
                )
                .route("/api/v1/admin/stats", get(admin::get_stats))
                .route(
                    "/api/v1/admin/mail/senders",
                    get(handlers::mail_sending::senders),
                )
                .route(
                    "/api/v1/admin/mail/domains",
                    get(handlers::mail_domains_admin::list),
                )
                .route(
                    "/api/v1/admin/mail/domains/settings",
                    put(handlers::mail_domains_admin::set_settings),
                )
                .route(
                    "/api/v1/admin/mail/domains/:id/approve",
                    post(handlers::mail_domains_admin::approve),
                )
                .route(
                    "/api/v1/admin/mail/domains/:id/deactivate",
                    post(handlers::mail_domains_admin::deactivate),
                )
                .route(
                    "/api/v1/admin/mail/domains/blocks",
                    get(handlers::mail_domains_admin::blocks),
                )
                .route(
                    "/api/v1/admin/mail/domains/blocks/:name",
                    delete(handlers::mail_domains_admin::unblock),
                )
                .route(
                    "/api/v1/admin/accounts/:id/mail-domains",
                    get(handlers::mail_domains_admin::overrides)
                        .put(handlers::mail_domains_admin::set_overrides),
                )
                .route(
                    "/api/v1/admin/calendar/holidays",
                    get(handlers::calendar_holidays::admin_holidays)
                        .put(handlers::calendar_holidays::set_holidays),
                )
                .route(
                    "/api/v1/admin/client-versions",
                    get(handlers::client_versions::get_client_versions)
                        .put(handlers::client_versions::set_client_version),
                )
                .route(
                    "/api/v1/admin/mail/outside-sending",
                    get(handlers::mail_sending::outside_sending)
                        .put(handlers::mail_sending::set_outside_sending),
                )
                .route(
                    "/api/v1/admin/mail/groups",
                    get(handlers::mail_groups::admin_list)
                        .post(handlers::mail_groups::admin_create),
                )
                .route(
                    "/api/v1/admin/mail/groups/:id",
                    patch(handlers::mail_groups::admin_update)
                        .delete(handlers::mail_groups::admin_delete),
                )
                .route(
                    "/api/v1/admin/accounts/:id/mail-sending",
                    get(handlers::mail_sending::one).put(handlers::mail_sending::update),
                )
                .route("/api/v1/admin/activity", get(admin::activity))
                .route("/api/v1/admin/activity/export", get(admin::activity_export))
                .route("/api/v1/admin/activity/verify", get(admin::activity_verify))
                .route(
                    "/api/v1/admin/settings",
                    get(admin::get_settings).put(admin::update_settings),
                )
                .route(
                    "/api/v1/admin/rate-limits",
                    get(handlers::rate_limits::list),
                )
                .route(
                    "/api/v1/admin/rate-limits/:key",
                    put(handlers::rate_limits::update),
                )
                .route(
                    "/api/v1/admin/settings/registry",
                    get(handlers::account_limits::registry),
                )
                .route(
                    "/api/v1/admin/accounts/:id/entitlements",
                    get(handlers::account_limits::list),
                )
                .route(
                    "/api/v1/admin/accounts/:id/entitlements/:key",
                    put(handlers::account_limits::update),
                )
                .route(
                    "/api/v1/admin/registration-codes",
                    get(handlers::registration_codes::list)
                        .post(handlers::registration_codes::create),
                )
                .route(
                    "/api/v1/admin/registration-codes/:id/revoke",
                    post(handlers::registration_codes::revoke),
                )
                .route(
                    "/api/v1/admin/registration-codes/:id/uses",
                    get(handlers::registration_codes::uses),
                )
                .route(
                    "/api/v1/admin/accounts/:id/registration-code",
                    get(handlers::registration_codes::user_code),
                )
                .route(
                    "/api/v1/admin/maps",
                    get(maps::admin_get).put(maps::admin_put),
                )
                .route(
                    "/api/v1/admin/federation",
                    get(admin::get_federation_control_plane).put(admin::update_federation_policy),
                )
                .route(
                    "/api/v1/admin/federation/rules/:feature/:domain",
                    put(admin::upsert_federation_domain_rule)
                        .delete(admin::delete_federation_domain_rule),
                )
                .route(
                    "/api/v1/admin/federation/peers/retry",
                    post(admin::bulk_retry_federation_peers),
                )
                .route(
                    "/api/v1/admin/federation/peers/:domain/evidence",
                    get(admin::get_federation_peer_evidence),
                )
                .route(
                    "/api/v1/admin/federation/peers/:domain/verify",
                    post(admin::verify_federation_peer),
                )
                .route(
                    "/api/v1/admin/federation/peers/:domain/retry",
                    post(admin::retry_federation_peer),
                )
                .route(
                    "/api/v1/admin/federation/peers/:domain/repin",
                    post(admin::repin_federation_peer),
                )
                .route_layer(from_fn(middleware::rate_limit_admin)),
        )
        // Layer order: with chained `.layer()` the *last* added is the outermost. The tus
        // OPTIONS passthrough is outermost here so it can answer tus discovery before CORS
        // swallows the OPTIONS (tower-http's CorsLayer, unlike Fiber, intercepts every
        // OPTIONS). Inner of it: CORS + body limit gate inputs; tracing logs each request;
        // panic recovery turns a handler panic into a 500 (mirrors Fiber's `recover.New()`).
        // NOTE: trailing-slash normalization is applied *outside* the Router in `main` (a
        // `Router::layer` runs only for matched paths, so it can't rescue `/collections/`).
        // Paths no route has: an unknown API version, a client from before
        // versions, or a plain 404 (docs/plans/api-surface.md §1.3).
        .fallback(client_version::api_fallback)
        .layer(from_fn(middleware::session_version_header))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            client_version::client_version_gate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            instance::instance_header,
        ))
        .layer(CatchPanicLayer::new())
        // Outside the handlers and panic recovery, inside CORS: every /api/
        // answer, errors included, carries the API policy.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::api_response_policy,
        ))
        // The request's span names its path, never a calendar feed's key
        // (docs/plans/calendar-e3.md §3: a query link's secret is in it).
        .layer(TraceLayer::new_for_http().make_span_with(
            |request: &axum::http::Request<axum::body::Body>| {
                tracing::debug_span!(
                    "request",
                    method = %request.method(),
                    uri = %redact_uri(request.uri()),
                    version = ?request.version(),
                )
            },
        ))
        .layer(cors)
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .layer(from_fn(tus_options_passthrough))
        .with_state(state)
}

/// A request's URI as logs may show it: a public calendar link's query
/// (which may carry its key) left out, everything else as it came.
fn redact_uri(uri: &axum::http::Uri) -> String {
    let path = uri.path();
    if path.starts_with("/api/v1/calendar/links/") && uri.query().is_some() {
        format!("{path}?[redacted]")
    } else {
        uri.to_string()
    }
}

/// Serves the tus discovery response for non-preflight `OPTIONS` on the upload endpoints,
/// mirroring Fiber's CORS behaviour: a request with both `Origin` and
/// `Access-Control-Request-Method` is a real browser preflight and falls through to the
/// CORS layer; everything else (CLI/curl/tus discovery) reaches `tus::Options`. tower-http's
/// `CorsLayer`, unlike Fiber, intercepts *all* OPTIONS, so this layer sits outside it.
async fn tus_options_passthrough(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if req.method() == Method::OPTIONS {
        let path = req.uri().path();
        let is_uploads = path == "/api/v1/drive/uploads"
            || path
                .strip_prefix("/api/v1/drive/uploads/")
                .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'));
        let is_preflight = req.headers().contains_key(axum::http::header::ORIGIN)
            && req
                .headers()
                .contains_key(axum::http::header::ACCESS_CONTROL_REQUEST_METHOD);
        if is_uploads && !is_preflight {
            return handlers::tus::options().await;
        }
    }
    next.run(req).await
}

/// Parses + runs the `orphan-sweep` subcommand — mirrors `cmd.RunOrphanSweep`. Dry-run by
/// default; `--delete` actually removes orphans. Returns the process exit code.
async fn run_orphan_sweep_cmd(
    pool: &PgPool,
    storage: &storage::StorageService,
    args: &[String],
) -> i32 {
    let mut delete = false;
    let mut age_floor = std::time::Duration::from_secs(24 * 3600);
    let mut page_sleep = std::time::Duration::from_millis(200);
    // The whole bucket: the sweep recognises Drive's key shapes itself.
    let mut prefix = String::new();
    for a in args {
        if a == "--delete" {
            delete = true;
        } else if let Some(v) = a.strip_prefix("--age-floor=") {
            match parse_go_duration(v) {
                Some(d) => age_floor = d,
                None => {
                    eprintln!("orphan-sweep: bad --age-floor: {v}");
                    return 1;
                }
            }
        } else if let Some(v) = a.strip_prefix("--page-sleep=") {
            match parse_go_duration(v) {
                Some(d) => page_sleep = d,
                None => {
                    eprintln!("orphan-sweep: bad --page-sleep: {v}");
                    return 1;
                }
            }
        } else if let Some(v) = a.strip_prefix("--prefix=") {
            prefix = v.to_string();
        } else {
            eprintln!("orphan-sweep: unknown arg: {a}");
            return 1;
        }
    }
    let mode = if delete { "DELETE" } else { "DRY-RUN" };
    tracing::info!(
        "orphan-sweep: starting mode={mode} age-floor={age_floor:?} page-sleep={page_sleep:?} prefix={prefix}"
    );
    match jobs::run_orphan_sweep(pool, storage, &prefix, age_floor, page_sleep, delete).await {
        Ok(r) => {
            tracing::info!(
                "orphan-sweep summary: pages={} keys={} orphans={} skipped-age={} skipped-shape={} deleted={} bytes-reclaimed={} mode={}",
                r.pages_scanned, r.keys_scanned, r.orphans_found, r.skipped_age,
                r.skipped_shape, r.deleted, r.bytes_reclaimed, mode
            );
            0
        }
        Err(e) => {
            eprintln!("orphan-sweep: failed: {e}");
            1
        }
    }
}

/// Parses the subset of Go `time.Duration` strings the sweep flags use (`24h`, `1h`, `30m`,
/// `200ms`, `0`). Returns `None` on anything unrecognised.
fn parse_go_duration(s: &str) -> Option<std::time::Duration> {
    if s == "0" {
        return Some(std::time::Duration::ZERO);
    }
    if let Some(n) = s.strip_suffix("ms") {
        return n.parse::<u64>().ok().map(std::time::Duration::from_millis);
    }
    if let Some(n) = s.strip_suffix('h') {
        return n
            .parse::<u64>()
            .ok()
            .map(|h| std::time::Duration::from_secs(h * 3600));
    }
    if let Some(n) = s.strip_suffix('m') {
        return n
            .parse::<u64>()
            .ok()
            .map(|m| std::time::Duration::from_secs(m * 60));
    }
    if let Some(n) = s.strip_suffix('s') {
        return n.parse::<u64>().ok().map(std::time::Duration::from_secs);
    }
    None
}

/// Serves the generated OpenAPI document as JSON (utoipa replaces `swaggo/swag`).
async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(openapi::ApiDoc::openapi())
}

/// Liveness / identity probe — mirrors `handlers/health.go` `Get`. Anonymous,
/// idempotent, no DB hit; returns `{name, version, tusVersions}`.
#[utoipa::path(
    get,
    path = "/api/health",
    tag = "health",
    responses((status = 200, description = "Server name, build version, tus versions", body = HealthResponse))
)]
async fn health(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> Result<Json<HealthResponse>, AppError> {
    Ok(Json(HealthResponse {
        name: "kutup",
        version: client_version::RELEASE.to_string(),
        tus_versions: vec!["1.0.0"],
        api_versions: client_version::API_VERSIONS.to_vec(),
        minimum_clients: state.client_minimums.snapshot(),
        instance_id: state.instance_id.to_string(),
    }))
}

/// CORS allowlist (env-driven, never `*` with credentials) — mirrors the Fiber CORS
/// config in `main.go`. `withCredentials` (refresh cookie) is incompatible with a
/// wildcard, so origins are explicit. Header/method lists match the Go config.
fn build_cors(allowed_origins: &str) -> CorsLayer {
    let origins: Vec<HeaderValue> = allowed_origins
        .split(',')
        .filter_map(|o| o.trim().parse().ok())
        .collect();

    CorsLayer::new()
        .allow_origin(origins)
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
            Method::HEAD,
        ])
        .allow_headers([
            axum::http::header::ORIGIN,
            axum::http::header::CONTENT_TYPE,
            axum::http::header::ACCEPT,
            axum::http::header::AUTHORIZATION,
            // tus.io resumable-upload headers (mirrors the Go AllowHeaders list).
            HeaderName::from_static("tus-resumable"),
            HeaderName::from_static("upload-length"),
            HeaderName::from_static("upload-offset"),
            HeaderName::from_static("upload-metadata"),
            HeaderName::from_static("upload-defer-length"),
            HeaderName::from_static("upload-concat"),
        ])
        .expose_headers([
            HeaderName::from_static("tus-resumable"),
            HeaderName::from_static("upload-offset"),
            HeaderName::from_static("upload-length"),
            HeaderName::from_static("x-kutup-key-generation"),
            HeaderName::from_static("x-kutup-version"),
            HeaderName::from_static(file_content::REVISION_HEADER),
            HeaderName::from_static(file_content::REVISION_CONTENT_HEADER),
            HeaderName::from_static(middleware::SESSION_VERSION_HEADER),
            HeaderName::from_static(client_version::MIN_CLIENT_HEADER),
            HeaderName::from_static(instance::INSTANCE_HEADER),
            axum::http::header::LOCATION,
        ])
}

/// What the server, `check-config` and the admin console say while one role
/// does everything.
const SINGLE_ROLE_WARNING: &str = "DATABASE_OWNER_URL is not set: the server runs as the \
    database's owner, so the security and admin logs are NOT append-only (it could change \
    or delete them). Set up the two roles (docs/self-hosting.md, \"Database roles\").";

/// Deletes the security events, admin-log rows and ended sessions past their
/// Privacy and retention settings.
async fn prune_logs(pool: &sqlx::PgPool) -> error::AppResult<()> {
    use destruction_events::{record_bulk, Category};
    let days = site_settings::SECURITY_EVENT_RETENTION_DAYS
        .load(pool)
        .await?;
    let kept_per_kind = site_settings::SECURITY_EVENTS_KEPT_PER_KIND
        .load(pool)
        .await?;
    let events = security_events::prune(pool, days, kept_per_kind).await?;
    record_bulk(pool, Category::SecurityEvents, events, "retention").await?;
    let days = site_settings::ADMIN_AUDIT_RETENTION_DAYS.load(pool).await?;
    let audit = audit_log::prune(pool, days).await?;
    record_bulk(pool, Category::AdminAudit, audit, "retention").await?;
    let days = site_settings::SESSION_RECORD_GRACE_DAYS.load(pool).await?;
    let sessions = sessions::prune_ended(pool, days).await?;
    record_bulk(pool, Category::Sessions, sessions, "retention").await?;
    let days = site_settings::DESTRUCTION_EVENT_RETENTION_DAYS
        .load(pool)
        .await?;
    let destructions = destruction_events::prune(pool, days).await?;
    if events + audit + sessions + destructions > 0 {
        tracing::info!(
            events,
            audit,
            sessions,
            destructions,
            "retention: rows past their period deleted"
        );
    }
    Ok(())
}

#[cfg(test)]
mod command_tests {
    use super::known_command;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn only_known_commands_start_anything() {
        for ok in [
            &[][..],
            &["serve"],
            &["check-config"],
            &["storage-check"],
            &["orphan-sweep"],
            &["orphan-sweep", "--delete"],
            &["federation-identity", "rotate"],
            &["feature-policy", "rotate", "sealed-sender"],
            &["reset-instance-id"],
        ] {
            assert!(known_command(&args(ok)), "{ok:?}");
        }
        // A typo, a subcommand an older or newer build has, extra words:
        // never the server.
        for refused in [
            &["check-confg"][..],
            &["serve", "now"],
            &["check-config", "--verbose"],
            &["storage-check", "x"],
            &["federation-identity"],
            &["feature-policy", "rotate", "drive"],
            &["--help"],
        ] {
            assert!(!known_command(&args(refused)), "{refused:?}");
        }
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::redact_uri;

    #[test]
    fn a_calendar_feeds_key_never_reaches_the_log() {
        let uri: axum::http::Uri =
            "/api/v1/calendar/links/0d5a1d3e-3b7f-4c1e-9d2a-1f2e3d4c5b6a/calendar.ics?key=c2VjcmV0"
                .parse()
                .unwrap();
        let logged = redact_uri(&uri);
        assert!(!logged.contains("c2VjcmV0"), "{logged}");
        assert!(logged.ends_with("/calendar.ics?[redacted]"));
        let other: axum::http::Uri = "/api/v1/drive/files?parent=x".parse().unwrap();
        assert_eq!(redact_uri(&other), "/api/v1/drive/files?parent=x");
    }

    /// nginx logs the path of a calendar link without its query
    /// (`log_format kutup`), every access log uses that format, and the
    /// error log (which prints whole request lines) is off for those paths.
    #[test]
    fn nginx_logs_calendar_links_without_their_query() {
        let conf = include_str!("../../../nginx/nginx.conf");
        assert!(conf.contains("~^/api/v1/calendar/links/ $uri;"));
        assert!(conf.contains("log_format kutup"));
        assert!(conf.contains("access_log /var/log/nginx/access.log kutup;"));
        assert!(
            !conf.contains("$request "),
            "the raw request line carries the query"
        );
        // The error log prints the request line: off for these paths.
        let links = conf
            .split("location ^~ /api/v1/calendar/links/ {")
            .nth(1)
            .and_then(|rest| rest.split('}').next())
            .expect("a location of its own for calendar links");
        assert!(links.contains("error_log /dev/null;"));
        assert!(links.contains("limit_req_log_level info;"));
    }
}
