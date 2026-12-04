//! Auth + user handlers — mirrors `backend/handlers/auth.go`.
//!
//! Registration, login (+ preflight, 2FA), recovery (+ preflight), token refresh,
//! first-login setup, the `/user/*` profile + TOTP endpoints, and the lookup by address.
//! Wire formats, status codes, and SQL match the Go handler exactly; the refresh token
//! is set as the same HttpOnly cookie scoped to `/api/v1/auth/refresh`.

use axum::extract::rejection::JsonRejection;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE, USER_AGENT};
use axum::http::HeaderMap;
use axum::response::{AppendHeaders, IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::middleware::AuthAccount;
use crate::models::{
    AccountResponse, MessageResponse, OkResponse, PreflightRecoverResponse, RefreshResponse,
    SettingsResponse, TotpSetupResponse,
};
use crate::sessions::{self, ClientType};
use crate::{jwt, ratelimit, totp, AppState};

/// bcrypt cost — matches Go's `bcrypt.DefaultCost` (10).
use crate::auth_check::{self, BCRYPT_COST, FAKE_BCRYPT_HASH};

// --- request / response bodies local to auth.go ---
//
// All request bodies use container-level `#[serde(default)]` so a missing JSON field
// deserializes to its zero value — Go's `c.BodyParser` (encoding/json) never errors on
// absent fields, only on malformed JSON.

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct RegisterRequest {
    username: String,
    /// A referral code (docs/plans/registration-codes.md): required when the
    /// registration mode is `code`, optional (and recorded) when it is `on`.
    registration_code: Option<String>,
    /// The account's key binding, drawn by the browser (a UUID v4): what its
    /// envelopes are bound to, for good (docs/plans/account-identity.md).
    key_binding: String,
    /// The OPAQUE record for the password, under the key binding
    /// (docs/plans/opaque.md §6).
    #[serde(flatten)]
    record: crate::handlers::opaque::RecordUpload,
    master_key_envelope: String,
    recovery_key_envelope: String,
    /// The account's root records (docs/plans/identity-root.md): one of
    /// each, the identity and Drive roots at generation 1, sealed under the
    /// master key for the key binding.
    account_roots: Vec<String>,
    /// The account's Drive key (X-Wing).
    drive_xwing_public_key: String,
    account_authority_public_key: String,
    account_authority_key_id: String,
    account_incarnation_id: String,
    drive_signing_public_key: String,
    #[serde(default)]
    recovery_proof: String,
    /// The account authority's signature over the Drive keys
    /// (`kutup_crypto::drive_key_binding`), for the account as
    /// (server name, account id).
    drive_key_binding: String,
    /// A sign-up's account id and its proof, as `register/start` minted them
    /// (an account an administrator made has its id already).
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    account_id_proof: Option<String>,
    /// The documents shown and confirmed at sign-up (`GET /api/v1/legal/documents`,
    /// those `requiredAtSignup`): the current version of each required kind
    /// (docs/plans/server-personal-data.md, A3).
    #[serde(default)]
    acknowledgements: Vec<Uuid>,
}

/// Mirrors `auth.LoginResponse`. Non-omitempty fields are always present (empty/zero on
/// the setup/2FA branches); the four omitempty fields are skipped at their defaults.
// No Debug: it carries a one-time grant (or tokens).
#[derive(Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LoginResponse {
    access_token: String,
    /// The server-side session this sign-in created (empty on the 2FA/setup branches).
    #[serde(skip_serializing_if = "String::is_empty")]
    session_id: String,
    /// Only for non-web clients (the CLI); web clients get an HttpOnly cookie.
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    account_id: String,
    username: String,
    master_key_envelope: String,
    /// The account's root records (`GET /api/v1/account/roots`), with the
    /// session only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    account_roots: Vec<String>,
    /// The account's authority public key: its newest identity root must
    /// derive it. With the session only.
    #[serde(skip_serializing_if = "String::is_empty")]
    account_authority_public_key: String,
    /// The master key's current generation (what `masterKeyEnvelope` holds),
    /// with the session only; 0 (left out) otherwise.
    #[serde(skip_serializing_if = "is_zero")]
    master_key_generation: u32,
    /// Every previous master key's keyring record, newest first
    /// (docs/plans/mk-rotation-exercise.md); with the session only, and
    /// empty before a first rotation.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    master_keyring: Vec<String>,
    /// The account's Drive key (X-Wing); empty on the setup/2FA branches.
    #[serde(skip_serializing_if = "String::is_empty")]
    drive_xwing_public_key: String,
    /// `member`, `admin` or `breakGlassAdmin`; left out on the setup/2FA
    /// branches.
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<crate::models::AccountRole>,
    storage_quota_bytes: i64,
    storage_used_bytes: i64,
    color: String,
    /// The account's key binding, what its envelopes carry; given only with
    /// the session.
    #[serde(skip_serializing_if = "String::is_empty", rename = "keyBinding")]
    envelope_binding: String,
    /// The account's OPAQUE record is under a retired setup: the client
    /// re-registers the password it just used, silently, with `grant`
    /// (purpose `rotate`, this session, two minutes).
    #[serde(skip_serializing_if = "is_false")]
    rotate: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant: Option<String>,
    /// A second step is needed (named for the authenticator app, which was
    /// once the only one): `secondFactors` says which the account has.
    #[serde(skip_serializing_if = "is_false")]
    requires_totp: bool,
    /// The second steps this sign-in may take, a security key first:
    /// `securityKey`, `totp`, `recoveryCode`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    second_factors: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pre_auth_token: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    requires_setup: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_token: Option<String>,
    /// The account is closing: no session, but `grant` (purpose `keep`, no
    /// session, minutes) keeps it at `POST /api/v1/auth/keep`.
    #[serde(skip_serializing_if = "Option::is_none")]
    closing: Option<Closing>,
}

/// A closing account's sign-in answer (docs/plans/server-personal-data.md, A5).
/// No Debug: it carries a one-time grant.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Closing {
    /// When the account is deleted.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String)]
    closes_at: time::OffsetDateTime,
    grant: String,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct TwoFALoginRequest {
    pre_auth_token: String,
    code: String,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct RecoverRequest {
    /// As at sign-in.
    name: String,
    /// The proof the recovery phrase gives (never the phrase).
    recovery_proof: String,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct RefreshRequest {
    refresh_token: String,
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateMeRequest {
    /// Hex color like `#ef4444`; empty string clears it; absent leaves it unchanged.
    color: Option<String>,
    /// How long file versions are kept: 7, 30, 90, 180, 365 or 3650 days.
    version_retention_days: Option<i32>,
}

// No Debug: it carries a one-time grant (or tokens).
#[derive(Default, Deserialize, ToSchema)]
#[serde(default)]
pub struct CodeRequest {
    code: String,
    /// Turning two-step sign-in on or off: a `totp` grant from a reauth of
    /// this session (the password proved again).
    grant: String,
    /// Instead of `code`, where the second factor is proved again: a
    /// security key's answer (`PublicKeyCredential.toJSON()`) to
    /// `POST /api/v1/auth/security-keys/proof/start`.
    #[serde(rename = "securityKey")]
    #[schema(value_type = Option<Object>)]
    pub(crate) security_key: Option<serde_json::Value>,
    /// Turning the authenticator app on beside security keys, where `code`
    /// is the app's new code: a recovery code proving the factor the
    /// account has (or `securityKey`).
    #[serde(rename = "recoveryCode")]
    pub(crate) recovery_code: String,
}

impl CodeRequest {
    pub(crate) fn grant(&self) -> &str {
        &self.grant
    }

    pub(crate) fn code(&self) -> &str {
        &self.code
    }
}

/// `?name=` query for the preflight endpoints.
#[derive(Debug, Deserialize)]
pub struct NameQuery {
    #[serde(default)]
    name: Option<String>,
}

impl NameQuery {
    fn name(self) -> AppResult<String> {
        self.name
            .map(|n| n.trim().to_ascii_lowercase())
            .filter(|n| !n.is_empty())
            .ok_or_else(|| AppError::bad_request("name required"))
    }
}

/// The account a person names at sign-in (docs/plans/account-identity.md):
/// its username, or its Kutup address on this server.
pub(crate) async fn account_by_name(state: &AppState, name: &str) -> AppResult<Option<Uuid>> {
    let name = name.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > 320 {
        return Ok(None);
    }
    let local = match name.split_once('@') {
        Some((local, domain)) if domain == state.config.chat_server_name.to_ascii_lowercase() => {
            local
        }
        Some(_) => return Ok(None),
        None => name.as_str(),
    };
    // A current name in any spelling; a held one is no account here.
    crate::account_names::current(&state.pool, local).await
}

/// A name as one account would answer to it: trimmed, lowercased, and an
/// address on this server reduced to its username, so `ada` and
/// `ada@<this server>` get the same fake answers and lockout as a real
/// account's do.
pub(crate) fn canonical_name(state: &AppState, name: &str) -> String {
    let name = name.trim().to_ascii_lowercase();
    let server = state.config.chat_server_name.to_ascii_lowercase();
    match name.rsplit_once('@') {
        Some((local, domain)) if domain == server && !local.is_empty() => {
            kutup_crypto::names::fold(local)
        }
        // Another server's address: never an account here.
        Some(_) => name,
        None => kutup_crypto::names::fold(&name),
    }
}

static FAKE_ACCOUNTS_KEY: tokio::sync::OnceCell<[u8; 32]> = tokio::sync::OnceCell::const_new();

/// The server's own key for fake answers (stored once, as its other keys).
pub(crate) async fn fake_accounts_key(state: &AppState) -> AppResult<[u8; 32]> {
    FAKE_ACCOUNTS_KEY
        .get_or_try_init(|| async {
            crate::server_keys::load_or_create(
                &state.pool,
                crate::server_keys::GeneratedKey::FakeAccounts,
            )
            .await
        })
        .await
        .copied()
        .map_err(|_| AppError::internal("fake account key"))
}

/// A fake binding for a name that is not an account, the same each time,
/// shaped as a real one (a key binding), so preflight tells nothing.
fn fake_binding(secret: &[u8], name: &str) -> String {
    let bytes = STANDARD
        .decode(deterministic_fake_bytes(
            secret,
            name,
            "envelope-binding",
            16,
        ))
        .unwrap_or_else(|_| vec![0; 16]);
    let mut b = [0u8; 16];
    b.copy_from_slice(&bytes[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid::from_bytes(b).to_string()
}

/// Mirrors the `fiber.Map` returned by `CompleteSetup`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CompleteSetupResponse {
    access_token: String,
    session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    account_id: String,
    username: String,
    /// `member`, `admin` or `breakGlassAdmin`.
    role: crate::models::AccountRole,
    storage_quota_bytes: i64,
    storage_used_bytes: i64,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

pub(crate) fn decode_canonical_base64_exact(
    value: &str,
    expected_len: usize,
    field: &str,
) -> AppResult<Vec<u8>> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| AppError::bad_request(format!("invalid {field} encoding")))?;
    if decoded.len() != expected_len || STANDARD.encode(&decoded) != value {
        return Err(AppError::bad_request(format!(
            "{field} must be canonical base64 for {expected_len} bytes"
        )));
    }
    Ok(decoded)
}

/// A key binding as drawn: a UUID v4, lowercase and hyphenated.
pub(crate) fn is_key_binding(value: &str) -> bool {
    Uuid::parse_str(value)
        .is_ok_and(|id| id.get_version_num() == 4 && id.hyphenated().to_string() == value)
}

pub(crate) fn validate_account_record(
    value: &str,
    purpose: kutup_crypto::account_record::AccountRecordPurpose,
    binding: &str,
    field: &str,
) -> AppResult<()> {
    let envelope = kutup_crypto::account_record::decode_record_b64(value, purpose)
        .map_err(|_| AppError::bad_request(format!("invalid {field} encoding")))?;
    kutup_crypto::account_record::validate_for(&envelope, purpose, binding, &[])
        .map(drop)
        .map_err(|_| AppError::bad_request(format!("invalid {field} binding")))
}

/// The Drive key binding, required, checked against the keys and `account`.
fn checked_drive_key_binding(
    req: &RegisterRequest,
    account: &kutup_crypto::account_ref::AccountRef,
) -> AppResult<String> {
    if req.drive_key_binding.is_empty() {
        return Err(AppError::bad_request("driveKeyBinding is required"));
    }
    // A new account's first binding is epoch 1.
    verify_drive_key_binding(
        account,
        &req.account_authority_public_key,
        1,
        &req.drive_xwing_public_key,
        &req.drive_signing_public_key,
        &req.drive_key_binding,
    )?;
    Ok(req.drive_key_binding.clone())
}

/// Checks that the authority vouches for these Drive keys of `account` at
/// `epoch`: the X-Wing key of identity suite 2.
pub(crate) fn verify_drive_key_binding(
    account: &kutup_crypto::account_ref::AccountRef,
    authority: &str,
    epoch: u32,
    hpke: &str,
    signing: &str,
    binding: &str,
) -> AppResult<()> {
    let key = |value: &str, field: &str| -> AppResult<[u8; 32]> {
        Ok(decode_canonical_base64_exact(value, 32, field)?
            .try_into()
            .expect("validated length"))
    };
    let hpke: [u8; kutup_crypto::hpke_xwing::PUBLIC_KEY_LEN] =
        decode_canonical_base64_exact(hpke, kutup_crypto::hpke_xwing::PUBLIC_KEY_LEN, "publicKey")?
            .try_into()
            .expect("validated length");
    let signature = decode_canonical_base64_exact(binding, 64, "driveKeyBinding")?;
    kutup_crypto::drive_key_binding::verify(
        account,
        &key(authority, "accountAuthorityPublicKey")?,
        epoch,
        &hpke,
        &key(signing, "driveSigningPublicKey")?,
        &signature,
    )
    .map_err(|_| AppError::bad_request("driveKeyBinding does not match the account's keys"))
}

fn validate_account_identity(req: &RegisterRequest) -> AppResult<()> {
    let authority = decode_canonical_base64_exact(
        &req.account_authority_public_key,
        32,
        "accountAuthorityPublicKey",
    )?;
    let authority: [u8; 32] = authority.try_into().expect("validated length");
    // The Drive key is X-Wing (identity suite 2, docs/plans/pq-shares.md).
    decode_canonical_base64_exact(
        &req.drive_xwing_public_key,
        kutup_crypto::hpke_xwing::PUBLIC_KEY_LEN,
        "driveXwingPublicKey",
    )?;
    decode_canonical_base64_exact(&req.drive_signing_public_key, 32, "driveSigningPublicKey")?;
    if req.account_authority_key_id
        != kutup_crypto::identity::authority_key_id_from_public(&authority)
        || req.account_incarnation_id
            != kutup_crypto::identity::incarnation_id_from_authority_public(&authority)
    {
        return Err(AppError::bad_request(
            "account identity identifiers do not match the authority key",
        ));
    }
    Ok(())
}

pub(crate) fn hash_recovery_proof(proof: &str) -> AppResult<String> {
    if proof.is_empty() {
        return Err(AppError::bad_request("recoveryProof is required"));
    }
    let proof = decode_canonical_base64_exact(proof, 32, "recoveryProof")?;
    bcrypt::hash(proof, BCRYPT_COST).map_err(|_| AppError::internal("bcrypt"))
}

// --- handlers ---

/// Whether a sign-up may go ahead under the registration mode, and the hash
/// of the referral code it brings (to use up with the account). The code is
/// checked here, cheaply and before any other work, and taken in the
/// account's transaction. One answer for every code that admits no one.
async fn admitted(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    code: Option<&str>,
) -> AppResult<Option<[u8; 32]>> {
    use crate::registration::RegistrationMode;
    let mode = crate::registration::mode(state).await?;
    let code = code.map(str::trim).filter(|code| !code.is_empty());
    match (mode, code) {
        (RegistrationMode::Off, _) => {
            return Err(AppError::forbidden("registration is closed")
                .with_details(serde_json::json!({ "code": "registrationClosed" })))
        }
        (RegistrationMode::Code, None) => {
            return Err(AppError::forbidden("a referral code is required")
                .with_details(serde_json::json!({ "code": "registrationCodeRequired" })))
        }
        (RegistrationMode::On, None) => return Ok(None),
        (_, Some(_)) => {}
    }
    let code = code.expect("matched above");
    let client =
        crate::middleware::client_key(crate::middleware::client_ip_from_headers(headers), peer);
    Ok(Some(check_code(state, &client, code).await?))
}

/// The hash of `code` if it can admit a sign-up now; counts a code that
/// cannot against `client` (sign-ups and checks together).
async fn check_code(state: &AppState, client: &str, code: &str) -> AppResult<[u8; 32]> {
    crate::registration::attempt(client)?;
    let key = crate::registration::codes_key(&state.pool).await?;
    // Something that is not shaped like a code is refused without a lookup,
    // with the same answer as an unknown code (and counted the same way).
    let Some(canonical) = crate::registration::canonical(code) else {
        return Err(crate::registration::invalid());
    };
    let hash = crate::registration::hash(&key, &canonical);
    if !crate::registration::redeemable(&state.pool, &hash).await? {
        return Err(crate::registration::invalid());
    }
    crate::registration::attempt_succeeded(client);
    Ok(hash)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationCodeCheck {
    pub code: String,
}

/// `POST /api/v1/auth/registration-code/check` — whether a referral code can
/// admit a sign-up now, before the sign-up page derives the account's keys.
/// It uses nothing up; the same answer for every code that cannot.
#[utoipa::path(
    post,
    path = "/api/v1/auth/registration-code/check",
    tag = "auth",
    request_body = RegistrationCodeCheck,
    responses(
        (status = 204, description = "The code can admit a sign-up now"),
        (status = 403, description = "It cannot (registrationCodeInvalid), or registration is closed (registrationClosed)"),
        (status = 429, description = "Too many checks or wrong codes from this address (rateLimited)")
    )
)]
pub async fn check_registration_code(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegistrationCodeCheck>,
) -> AppResult<Response> {
    if crate::registration::mode(&state).await? == crate::registration::RegistrationMode::Off {
        return Err(AppError::forbidden("registration is closed")
            .with_details(serde_json::json!({ "code": "registrationClosed" })));
    }
    let client =
        crate::middleware::client_key(crate::middleware::client_ip_from_headers(&headers), peer);
    check_code(&state, &client, &req.code).await?;
    Ok(axum::http::StatusCode::NO_CONTENT.into_response())
}

/// `GET /api/v1/auth/settings` — mirrors `GetPublicSettings`.
#[utoipa::path(
    get,
    path = "/api/v1/auth/settings",
    tag = "auth",
    responses((status = 200, description = "Public registration settings", body = SettingsResponse))
)]
pub async fn get_public_settings(
    State(state): State<AppState>,
    user: Option<AuthAccount>,
) -> AppResult<Response> {
    let registration_mode = crate::registration::mode(&state).await?;
    let federation_enabled = match state.federation.as_ref() {
        Some(federation) => {
            federation
                .policy()
                .feature_is_publicly_enabled(crate::federation::FederationPolicyFeature::Chat)
                .await?
        }
        None => false,
    };
    // Sealed delivery between two accounts of this server needs only the
    // server's identity and its sealed-sender service. The federation policy
    // decides whether other servers can be reached, not whether this one
    // offers sealed delivery: closing federation must not switch off media in
    // direct chats on the server itself.
    let sealed_sender_policy = if state.sealed_sender.is_some() {
        let federation = state
            .federation
            .as_ref()
            .expect("sealed sender requires federation");
        federation
            .feature_policies()
            .local_history(
                federation.server_name(),
                kutup_federation_proto::FederatedFeaturePolicyTypeV1::SealedSenderService,
            )
            .await?
    } else {
        None
    };
    // Chat has no storage of its own: its backup and media count against the
    // account's one pool (crate::storage_pool), whose default this advertises.
    let account_default_quota_bytes = crate::storage_pool::default_quota(&state.pool).await? as u64;
    let chat_mailbox_retention_days = crate::site_settings::chat_delivery_retention_days(
        &state.pool,
        crate::site_settings::CHAT_MAILBOX_RETENTION_DAYS,
        state.config.chat_mailbox_retention_days,
    )
    .await? as u32;
    let chat_media_delivery_retention_days = crate::site_settings::chat_delivery_retention_days(
        &state.pool,
        crate::site_settings::CHAT_MEDIA_DELIVERY_RETENTION_DAYS,
        state.config.chat_media_delivery_retention_days,
    )
    .await? as u32;
    let chat = kutup_chat_proto::ChatCapabilities {
        mailbox_retention_days: chat_mailbox_retention_days,
        device_expiry_days: state
            .config
            .chat_device_expiry_days
            .try_into()
            .unwrap_or(u32::MAX),
        // A signed-in caller's own limit (docs/plans/settings-registry.md),
        // else the site's.
        maximum_active_devices: match user.as_ref().map(|user| parse_uuid(&user.account_id)) {
            Some(Ok(account)) => {
                crate::site_settings::CHAT_MAX_ACTIVE_DEVICES
                    .load_for(&state.pool, account)
                    .await?
            }
            _ => {
                crate::site_settings::CHAT_MAX_ACTIVE_DEVICES
                    .load_site(&state.pool)
                    .await?
            }
        } as u32,
        server_name: Some(state.config.chat_server_name.clone()),
        federation: federation_enabled,
        sealed_sender: sealed_sender_policy.is_some(),
        pairwise_groups: state.config.chat_groups
            && state.federation.is_some()
            && sealed_sender_policy.is_some(),
        link_previews: state.config.chat_link_previews,
        web_push_public_key: state
            .web_push
            .as_ref()
            .map(|push| push.public_key().to_owned()),
        // Pairwise groups' calls are not built yet (pairwise-groups.md §6).
        group_calls: false,
        call_links: crate::chat_calls::hosts_group_calls(&state),
        media: Some(
            kutup_chat_proto::ChatMediaCapabilitiesV1::v1(
                state.config.chat_media_max_plaintext_bytes,
            )
            .map_err(AppError::internal)?,
        ),
        // Never longer than the origin keeps a settled offer's answer
        // (`federationRecordDays`): a repeat after that would meet no record
        // of its operation.
        attachment_send_lifetime_seconds: Some(
            crate::site_settings::CHAT_ATTACHMENT_SEND_LIFETIME_SECONDS
                .load(&state.pool)
                .await?
                .min(
                    crate::site_settings::FEDERATION_RECORD_DAYS
                        .load(&state.pool)
                        .await?
                        .saturating_mul(86_400),
                ) as u32,
        ),
        backup: Some(
            kutup_chat_proto::ChatBackupCapabilitiesV1::v1(
                account_default_quota_bytes,
                chat_media_delivery_retention_days,
            )
            .map_err(AppError::internal)?,
        ),
        sealed_sender_policy,
        ..Default::default()
    };
    let (name_hold_days, old_address_receive_days) =
        crate::site_settings::name_holds(&state.pool, &state.config).await?;
    let mut response = Json(SettingsResponse {
        registration_mode,
        chat,
        apps: state.config.apps.clone(),
        feedback: crate::models::FeedbackSettings {
            github_repository: state.config.feedback_github_repository.clone(),
        },
        name_hold_days,
        old_address_receive_days,
        pass_vault_max_bytes: crate::site_settings::pass_vault_max_bytes(&state.pool).await?,
        pass_kdf_minimums: crate::models::PassKdfMinimums {
            argon2_memory_mib: crate::site_settings::PASS_ARGON2_MIN_MEMORY_MIB
                .load(&state.pool)
                .await?,
            argon2_iterations: crate::site_settings::PASS_ARGON2_MIN_ITERATIONS
                .load(&state.pool)
                .await?,
            aes_kdf_rounds: crate::site_settings::PASS_AES_KDF_MIN_ROUNDS
                .load(&state.pool)
                .await?,
        },
        public_sharing: crate::public_sharing::site(&state.pool).await?,
        calendar: calendar_settings(&state.pool, &user).await?,
        photos: crate::models::PhotosPublicSettings {
            hidden_unlock_seconds: match user
                .as_ref()
                .and_then(|user| uuid::Uuid::parse_str(&user.account_id).ok())
            {
                Some(account) => {
                    crate::site_settings::PHOTOS_HIDDEN_UNLOCK_SECONDS
                        .load_for(&state.pool, account)
                        .await?
                }
                None => {
                    crate::site_settings::PHOTOS_HIDDEN_UNLOCK_SECONDS
                        .load_site(&state.pool)
                        .await?
                }
            },
        },
    })
    .into_response();
    // A signed-in caller's answer holds its own limits: no shared cache.
    if user.is_some() {
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("private, no-store"),
        );
        response.headers_mut().insert(
            axum::http::header::VARY,
            axum::http::HeaderValue::from_static("Authorization"),
        );
    }
    Ok(response)
}

/// Calendar sharing's settings as `/auth/settings` publishes them: the
/// caller's own limits when signed in, else the site's.
async fn calendar_settings(
    pool: &sqlx::PgPool,
    user: &Option<AuthAccount>,
) -> AppResult<crate::models::CalendarPublicSettings> {
    use crate::site_settings::{
        CALENDAR_BUSY_WINDOW_DAYS, CALENDAR_IMPORT_MAX_BYTES, CALENDAR_IMPORT_MAX_EVENTS,
        CALENDAR_LINKS_PER_CALENDAR, CALENDAR_MAX_COUNT, CALENDAR_MEMBERS_PER_CALENDAR,
        CALENDAR_QUERY_LINKS_ALLOWED, CALENDAR_REMINDERS_PER_EVENT, CALENDAR_SYNC_BATCH,
    };
    let account = user
        .as_ref()
        .and_then(|user| uuid::Uuid::parse_str(&user.account_id).ok());
    let (members, links, import_bytes, import_events) = match account {
        Some(account) => (
            CALENDAR_MEMBERS_PER_CALENDAR
                .load_for(pool, account)
                .await?,
            CALENDAR_LINKS_PER_CALENDAR.load_for(pool, account).await?,
            CALENDAR_IMPORT_MAX_BYTES.load_for(pool, account).await?,
            CALENDAR_IMPORT_MAX_EVENTS.load_for(pool, account).await?,
        ),
        None => (
            CALENDAR_MEMBERS_PER_CALENDAR.load_site(pool).await?,
            CALENDAR_LINKS_PER_CALENDAR.load_site(pool).await?,
            CALENDAR_IMPORT_MAX_BYTES.load_site(pool).await?,
            CALENDAR_IMPORT_MAX_EVENTS.load_site(pool).await?,
        ),
    };
    Ok(crate::models::CalendarPublicSettings {
        query_links_allowed: CALENDAR_QUERY_LINKS_ALLOWED.load(pool).await? == 1,
        members_per_calendar: members,
        links_per_calendar: links,
        busy_window_days: CALENDAR_BUSY_WINDOW_DAYS.load(pool).await?,
        key_generations: crate::site_settings::CALENDAR_KEY_GENERATIONS
            .load(pool)
            .await?,
        import_max_bytes: import_bytes,
        import_max_events: import_events,
        sync_batch: CALENDAR_SYNC_BATCH.load(pool).await?,
        max_count: CALENDAR_MAX_COUNT.load(pool).await?,
        reminders_per_event: CALENDAR_REMINDERS_PER_EVENT.load(pool).await?,
        attendees_per_event: crate::site_settings::CALENDAR_ATTENDEES_PER_EVENT
            .load(pool)
            .await?,
        invitation_count_max: crate::site_settings::CALENDAR_INVITATION_COUNT_MAX
            .load(pool)
            .await?,
        busy_shown_max: crate::site_settings::CALENDAR_BUSY_SHOWN_MAX
            .load(pool)
            .await?,
        invitation_ics_max_bytes: crate::site_settings::CALENDAR_INVITATION_ICS_MAX_BYTES
            .load(pool)
            .await?,
    })
}

/// `POST /api/v1/auth/register` — mirrors `Register`.
#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    tag = "auth",
    request_body = RegisterRequest,
    responses((status = 201, description = "Account created", body = MessageResponse))
)]
pub async fn register(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Result<Json<RegisterRequest>, JsonRejection>,
) -> AppResult<Response> {
    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;
    // Who may register, before anything costly or visible
    // (docs/plans/registration-codes.md).
    let code_hash = admitted(&state, peer, &headers, req.registration_code.as_deref()).await?;
    // Sign-up answers the session, as a sign-in would.
    let client = direct_sign_in_client(&headers)?;

    if !is_key_binding(&req.key_binding) {
        return Err(AppError::bad_request("keyBinding is a lowercase UUID v4"));
    }
    if !is_valid_username(&req.username) {
        return Err(AppError::bad_request(
            "invalid username: must be 3-32 chars, lowercase letters, numbers, _ and -",
        ));
    }
    let (opaque_record, opaque_server_key_id) = req.record.checked(&state)?;
    use kutup_crypto::account_record::AccountRecordPurpose;
    validate_account_record(
        &req.master_key_envelope,
        AccountRecordPurpose::PasswordMasterKey,
        &req.key_binding,
        "masterKeyEnvelope",
    )?;
    validate_account_record(
        &req.recovery_key_envelope,
        AccountRecordPurpose::RecoveryMasterKey,
        &req.key_binding,
        "recoveryKeyEnvelope",
    )?;
    validate_account_identity(&req)?;
    let roots = crate::account_roots::checked_first(&req.account_roots, &req.key_binding)?;

    // This is an HKDF-derived authorization proof, never the recovery entropy
    // that opens recoveryKeyEnvelope.
    let recovery_verifier = hash_recovery_proof(&req.recovery_proof)?;
    let federation_default = crate::federation_switch::new_account_state(&state.pool).await?;
    let mut tx = state.pool.begin().await?;
    // The account id this server minted for the sign-up (register/start),
    // never one in use or ever used.
    let (Some(account_id), Some(proof)) = (&req.account_id, &req.account_id_proof) else {
        return Err(AppError::bad_request("a sign-up gives back its accountId")
            .with_details(serde_json::json!({ "code": "accountIdInvalid" })));
    };
    let account_id =
        crate::account_ids::redeem(&state, &mut tx, &req.key_binding, account_id, proof).await?;
    let drive_key_binding = checked_drive_key_binding(
        &req,
        &crate::account_ids::local(&state.config.chat_server_name, account_id)?,
    )?;
    // One account per folded name, against every name in use or held and
    // every address (docs/plans/username-renames.md, "Folded names").
    if let Err(unavailable) = crate::account_names::available(
        &mut tx,
        &state.config.chat_server_name,
        &state.config.break_glass_admin_username,
        &req.username,
        None,
    )
    .await?
    {
        return Err(unavailable.error());
    }
    let res: Result<Uuid, sqlx::Error> = sqlx::query_scalar(
        r#"INSERT INTO accounts (
            username, master_key_envelope, recovery_key_envelope,
            drive_xwing_public_key, account_authority_public_key, account_authority_key_id,
            account_incarnation_id, drive_signing_public_key,
            opaque_record, opaque_suite, opaque_server_key_id,
            recovery_key_verifier, drive_key_binding,
            key_binding, id, identity_suite, drive_key_binding_epoch, master_key_generation,
            keys_set_up_at
        ) VALUES ($2,kutup_unb64($3),kutup_unb64($4),kutup_unb64($5),kutup_unb64($6),
                  decode($7, 'hex'),decode($8, 'hex'),kutup_unb64($9),$10,$11,$12,$13,
                  kutup_unb64($14),$1::uuid,$15,2,1,1,now())
        RETURNING id"#,
    )
    .bind(&req.key_binding)
    .bind(&req.username)
    .bind(&req.master_key_envelope)
    .bind(&req.recovery_key_envelope)
    .bind(&req.drive_xwing_public_key)
    .bind(&req.account_authority_public_key)
    .bind(&req.account_authority_key_id)
    .bind(&req.account_incarnation_id)
    .bind(&req.drive_signing_public_key)
    .bind(&opaque_record)
    .bind(kutup_crypto::opaque::SUITE as i16)
    .bind(opaque_server_key_id)
    .bind(&recovery_verifier)
    .bind(&drive_key_binding)
    .bind(account_id)
    .fetch_one(&mut *tx)
    .await;

    let user_id = match res {
        Ok(id) => id,
        Err(err) => return Err(map_insert_conflict(err)),
    };
    crate::account_roots::store(&mut tx, user_id, &roots).await?;
    crate::account_names::claim(
        &mut tx,
        &req.username,
        user_id,
        Some(&req.account_incarnation_id),
    )
    .await?;
    // The code is used up with the account (a failure below rolls both back):
    // checked above, taken here, where the row's lock orders concurrent
    // sign-ups, so a code with N uses admits N accounts.
    if let Some(hash) = &code_hash {
        let code_id = crate::registration::redeem(&mut tx, hash)
            .await?
            .ok_or_else(crate::registration::invalid)?;
        crate::registration::record_use(&mut tx, code_id, user_id).await?;
    }
    // The notices it was shown, recorded with the account: no account lacks
    // the record of what it confirmed.
    crate::legal::acknowledge(&mut tx, user_id, &req.acknowledgements, "signup").await?;
    // Whether it talks to other servers starts as the site says.
    crate::federation_switch::start_account(&mut tx, user_id, federation_default).await?;
    // The account's mail address comes with it (a GET never makes one).
    if !crate::handlers::mail_keys::create_own_address(
        &mut tx,
        &state.config.chat_server_name,
        user_id,
        &req.username,
    )
    .await?
    {
        return Err(AppError::conflict("username already taken"));
    }
    tx.commit().await?;
    // The client made the keys and holds the export key: no second OPAQUE
    // run, the session comes now (docs/plans/opaque.md, "every flow").
    let epoch = auth_check::credential_epoch(&opaque_record);
    signed_in_answer(&state, &headers, client, user_id, &epoch).await
}

/// What a sign-in whose password was right answers (docs/plans/opaque.md,
/// "every flow"): first-login setup, the second factor, or the session with
/// the account's envelopes. Said only to someone who proved the password.
pub(crate) async fn signed_in_answer(
    state: &AppState,
    headers: &HeaderMap,
    client: ClientType,
    user_id: Uuid,
    epoch: &[u8],
) -> AppResult<Response> {
    type Row = (
        String,
        String,
        bool,
        String,
        i64,
        bool,
        bool,
        String,
        String,
        String,
        bool,
    );
    let row: Option<Row> = sqlx::query_as(
        r#"SELECT COALESCE(kutup_b64(master_key_envelope), ''),
                  COALESCE(kutup_b64(drive_xwing_public_key), ''),
                  totp_secret_sealed IS NOT NULL, role, storage_used_bytes,
                  (state = 'active' OR (state = 'closing' AND suspended_before_close IS NULL)),
                  keys_set_up_at IS NULL,
                  COALESCE(username, ''), COALESCE(color, ''), COALESCE(key_binding::text, ''),
                  COALESCE(substring(sha256(opaque_record) from 1 for 16) = $2, false)
           FROM accounts WHERE id = $1"#,
    )
    .bind(user_id)
    .bind(epoch)
    .fetch_optional(&state.pool)
    .await?;
    let Some((
        master_key_envelope,
        pub_key,
        totp_enabled,
        role,
        used_bytes,
        is_active,
        is_first_login,
        username,
        color,
        envelope_binding,
        same_credential,
    )) = row
    else {
        return Err(AppError::invalid_credentials());
    };
    // The password was proved against a record the account no longer holds
    // (changed or recovered since the sign-in started).
    if !same_credential {
        return Err(AppError::invalid_credentials());
    }
    if !is_active {
        return Err(AppError::unauthorized("account disabled"));
    }
    let user_id = user_id.to_string();

    // First-login account — no key material yet. Its account id comes along:
    // the new keys' Drive key binding names the account by it (with this
    // server's name), never by its username (docs/plans/account-ids.md).
    if is_first_login {
        let setup_token = jwt::generate_setup_token(&user_id, epoch, &state.config.jwt_secret)
            .map_err(|_| AppError::internal("token"))?;
        return Ok(Json(LoginResponse {
            requires_setup: true,
            setup_token: Some(setup_token),
            account_id: user_id,
            username,
            ..Default::default()
        })
        .into_response());
    }

    // A second factor on (the authenticator app, a security key) — return a
    // pre-auth token instead of a full session, and the steps it may take.
    let factors = if totp_enabled {
        crate::two_factor::Factors {
            totp: true,
            ..crate::two_factor::factors(&state.pool, parse_uuid(&user_id)?).await?
        }
    } else {
        crate::two_factor::factors(&state.pool, parse_uuid(&user_id)?).await?
    };
    if factors.on() {
        let pre_auth = jwt::generate_pre_auth_token(&user_id, epoch, &state.config.jwt_secret)
            .map_err(|_| AppError::internal("token"))?;
        return Ok(Json(LoginResponse {
            requires_totp: true,
            second_factors: factors.names(),
            pre_auth_token: Some(pre_auth),
            ..Default::default()
        })
        .into_response());
    }

    let quota_bytes = crate::storage_pool::quota(&state.pool, parse_uuid(&user_id)?).await?;
    issue_tokens_and_respond(
        state,
        headers,
        client,
        &user_id,
        &username,
        &master_key_envelope,
        &pub_key,
        crate::models::AccountRole::stored(&role),
        quota_bytes,
        used_bytes,
        &color,
        &envelope_binding,
        epoch,
        AppError::invalid_credentials,
    )
    .await
}

/// `POST /api/v1/auth/login/2fa` — mirrors `LoginTwoFA`.
#[utoipa::path(
    post,
    path = "/api/v1/auth/login/2fa",
    tag = "auth",
    request_body = TwoFALoginRequest,
    responses((status = 200, description = "Full session after TOTP", body = LoginResponse))
)]
pub async fn login_two_fa(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<TwoFALoginRequest>, JsonRejection>,
) -> AppResult<Response> {
    let client = direct_sign_in_client(&headers)?;
    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;

    if ratelimit::is_totp_blocked(&req.pre_auth_token) {
        return Err(AppError::too_many_requests(
            "too many failed attempts, please log in again",
        ));
    }

    let (user_id, epoch) =
        jwt::validate_pre_auth_token(&req.pre_auth_token, &state.config.jwt_secret)
            .map_err(|_| pre_auth_invalid())?;

    // The authenticator app's secret, only once it is turned on: a secret
    // still being set up never signs anyone in.
    let row: Option<(Option<Vec<u8>>, bool)> = sqlx::query_as(
        "SELECT totp_secret_sealed, (state = 'active' OR (state = 'closing' AND suspended_before_close IS NULL))
         FROM accounts WHERE id = $1",
    )
    .bind(Uuid::parse_str(&user_id).map_err(|_| AppError::unauthorized("unauthorized"))?)
    .fetch_optional(&state.pool)
    .await?;
    let Some((totp_secret, is_active)) = row else {
        return Err(AppError::unauthorized("unauthorized"));
    };
    if !is_active {
        return Err(AppError::unauthorized("account disabled"));
    }

    let account = Uuid::parse_str(&user_id).map_err(|_| AppError::unauthorized("unauthorized"))?;
    let had_secret = totp_secret.is_some();
    let opened = match &totp_secret {
        Some(sealed) => open_totp_secret(&state, account, sealed).await?,
        None => None,
    };
    // A secret the account has but nobody can read: only a recovery code (or
    // a security key) signs in.
    let lost = had_secret && opened.is_none();
    // The code's step, recorded (committed) before the session is issued:
    // one code signs in once (RFC 6238 §5.2), and a reused one is answered
    // as a wrong one. Recorded first, then the password checked still the
    // one proved, in one transaction: the step's row lock makes a second
    // request with the code wait and then find it recorded, and a changed
    // password rolls the step back (the code isn't spent). A session that
    // fails to issue after the commit leaves the code spent; the next step's
    // code signs in.
    let valid = match (opened.as_deref(), totp_secret.as_deref()) {
        (Some(secret), Some(sealed)) => {
            let skew = totp::skew_for(&state.pool, account).await?;
            match totp::matched_step(secret, &req.code, skew) {
                Some(step) => {
                    let mut tx = state.pool.begin().await?;
                    let recorded = totp::record_step(&mut *tx, account, sealed, step).await?;
                    if recorded && credential_held(&mut tx, account, &epoch).await?.is_none() {
                        return Err(pre_auth_invalid());
                    }
                    tx.commit().await?;
                    recorded
                }
                None => false,
            }
        }
        _ => false,
    };
    // A recovery code takes the second factor's place once
    // (docs/plans/security-keys.md, D2); spent with the sign-in it allows.
    let valid = valid || {
        let mut tx = state.pool.begin().await?;
        // Still the password that was proved, before a code is spent: a
        // sign-in that fails on a changed password keeps its code.
        if credential_held(&mut tx, account, &epoch).await?.is_none() {
            return Err(pre_auth_invalid());
        }
        let spent = crate::two_factor::spend(&mut tx, &state.pool, account, &req.code).await?;
        if spent {
            crate::security_events::record(
                &mut tx,
                account,
                crate::security_events::Kind::RecoveryCodeUsed,
                None,
                None,
            )
            .await?;
            tx.commit().await?;
        }
        spent
    };
    if !valid {
        // Counted first: a log that can't be written never spares an attempt.
        let counted = ratelimit::record_totp_attempt(&req.pre_auth_token, false);
        if let Err(error) = crate::security_events::record_folded(
            &state.pool,
            account,
            crate::security_events::Kind::SignInFailed2fa,
        )
        .await
        {
            tracing::warn!("security log: {}", error.message);
        }
        if !counted {
            return Err(AppError::too_many_requests(
                "too many failed attempts, please log in again",
            ));
        }
        // The app's secret is gone: say so, so the person uses a recovery
        // code (the token still holds).
        if lost {
            return Err(authenticator_lost());
        }
        // A wrong code: try the code again (the token still holds).
        return Err(AppError::unauthorized("invalid TOTP code")
            .with_details(serde_json::json!({ "code": "invalidCredentials" })));
    }
    ratelimit::record_totp_attempt(&req.pre_auth_token, true);
    issue_after_second_step(&state, &headers, client, &user_id, &epoch).await
}

/// A sign-in's second step passed (a code, a recovery code or a security
/// key): the session, as a sign-in without one gets it.
pub(crate) async fn issue_after_second_step(
    state: &AppState,
    headers: &HeaderMap,
    client: ClientType,
    user_id: &str,
    epoch: &[u8],
) -> AppResult<Response> {
    type Row = (String, String, String, i64, String, bool, String, String);
    let row: Option<Row> = sqlx::query_as(
        r#"SELECT COALESCE(kutup_b64(master_key_envelope), ''),
                  COALESCE(kutup_b64(drive_xwing_public_key), ''),
                  role, storage_used_bytes,
                  COALESCE(username, ''), (state = 'active' OR (state = 'closing' AND suspended_before_close IS NULL)), COALESCE(color, ''),
                  COALESCE(key_binding::text, '')
           FROM accounts WHERE id = $1"#,
    )
    .bind(Uuid::parse_str(user_id).map_err(|_| AppError::unauthorized("unauthorized"))?)
    .fetch_optional(&state.pool)
    .await?;
    let Some((
        master_key_envelope,
        pub_key,
        role,
        used_bytes,
        username,
        is_active,
        color,
        envelope_binding,
    )) = row
    else {
        return Err(AppError::unauthorized("unauthorized"));
    };
    if !is_active {
        return Err(AppError::unauthorized("account disabled"));
    }
    let quota_bytes = crate::storage_pool::quota(
        &state.pool,
        Uuid::parse_str(user_id).map_err(|_| AppError::unauthorized("unauthorized"))?,
    )
    .await?;
    issue_tokens_and_respond(
        state,
        headers,
        client,
        user_id,
        &username,
        &master_key_envelope,
        &pub_key,
        crate::models::AccountRole::stored(&role),
        quota_bytes,
        used_bytes,
        &color,
        &envelope_binding,
        epoch,
        pre_auth_invalid,
    )
    .await
}

/// `GET /api/v1/auth/recover/preflight` — mirrors `GetRecoveryPreflight`.
#[utoipa::path(
    get,
    path = "/api/v1/auth/recover/preflight",
    tag = "auth",
    params(("name" = String, Query, description = "The username or the Kutup address")),
    responses((status = 200, description = "The binding a recovery proof is derived with", body = PreflightRecoverResponse))
)]
pub async fn get_recovery_preflight(
    State(state): State<AppState>,
    Query(q): Query<NameQuery>,
) -> AppResult<Response> {
    let name = q.name()?;
    let row: Option<String> =
        match account_by_name(&state, &name).await? {
            Some(id) => sqlx::query_scalar(
                "SELECT key_binding::text FROM accounts WHERE id = $1 AND key_binding IS NOT NULL",
            )
            .bind(id)
            .fetch_optional(&state.pool)
            .await?,
            None => None,
        };

    let resp = match row {
        Some(envelope_binding) => PreflightRecoverResponse { envelope_binding },
        None => {
            let secret = fake_accounts_key(&state).await?;
            PreflightRecoverResponse {
                envelope_binding: fake_binding(&secret, &canonical_name(&state, &name)),
            }
        }
    };
    Ok(Json(resp).into_response())
}

/// `POST /api/v1/auth/recover/grant` — the recovery phrase's proof, for a
/// `recovery` grant (no session) and the recovery envelope (the master key
/// under the phrase): with them the client opens the master key and
/// registers a new password (register/start, register/finish), which ends
/// every sign-in of the account. An unknown name, an account without a
/// verifier and a wrong phrase are the same `401`, checked at full cost.
#[utoipa::path(
    post,
    path = "/api/v1/auth/recover/grant",
    tag = "auth",
    request_body = RecoverRequest,
    responses(
        (status = 200, description = "A recovery grant and the recovery envelope", body = RecoverGrantResponse),
        (status = 401, description = "invalid recovery proof")
    )
)]
pub async fn recover_grant(
    State(state): State<AppState>,
    body: Result<Json<RecoverRequest>, JsonRejection>,
) -> AppResult<Response> {
    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;
    // The proof is read before the name is looked up, and checked first, at
    // full cost.
    let proof = decode_canonical_base64_exact(&req.recovery_proof, 32, "recoveryProof")?;
    let account = account_by_name(&state, &req.name).await?;
    // No verifier (a first sign-in, or after a reset) recovers nothing.
    let stored: Option<String> = match account {
        Some(id) => {
            sqlx::query_scalar::<_, Option<String>>(
                // A closing account recovers too, to keep it at the sign-in after.
                &format!(
                    "SELECT recovery_key_verifier FROM accounts WHERE id = $1 AND {}",
                    crate::account_closing::SIGNS_IN
                ),
            )
            .bind(id)
            .fetch_optional(&state.pool)
            .await?
            .flatten()
        }
        None => None,
    };
    let (Some(user_id), Some(stored_verifier)) = (account, stored) else {
        let _ = bcrypt::verify(&proof, &FAKE_BCRYPT_HASH);
        return Err(AppError::unauthorized("invalid recovery proof"));
    };
    if !auth_check::verify_hash(&proof, &stored_verifier) {
        return Err(AppError::unauthorized("invalid recovery proof"));
    }
    // Only while the phrase checked is still the account's: a wipe (or a new
    // setup) in between replaces the verifier, and leaves no grant behind.
    let mut tx = state.pool.begin().await?;
    let still: Option<String> = sqlx::query_scalar(&format!(
        "SELECT kutup_b64(recovery_key_envelope) FROM accounts
         WHERE id = $1 AND {} AND recovery_key_verifier = $2
         FOR SHARE",
        crate::account_closing::SIGNS_IN
    ))
    .bind(user_id)
    .bind(&stored_verifier)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(recovery_key_envelope) = still else {
        return Err(AppError::unauthorized("invalid recovery proof"));
    };
    let grant = crate::grants::issue(
        &mut *tx,
        crate::grants::Purpose::Recovery,
        user_id,
        None,
        None,
        crate::grants::GRANT_MINUTES,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RecoverGrantResponse {
        grant: crate::handlers::opaque::GrantResponse::new(grant),
        recovery_key_envelope,
    })
    .into_response())
}

/// A recovery grant, and the master key under the recovery phrase (only
/// after the phrase's proof).
// No Debug: it carries a one-time grant.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoverGrantResponse {
    #[serde(flatten)]
    grant: crate::handlers::opaque::GrantResponse,
    /// The master key sealed under the recovery phrase (`RecoveryMasterKey`,
    /// its header naming the master key's generation).
    recovery_key_envelope: String,
}

/// `POST /api/v1/auth/refresh` — rotates the session's refresh token. Web clients present
/// it in the HttpOnly cookie on their own origin and receive the next one the same way;
/// the CLI presents and receives it in the JSON body.
#[utoipa::path(
    post,
    path = "/api/v1/auth/refresh",
    tag = "auth",
    request_body(content = RefreshRequest, description = "CLI only; web clients use the refresh_token cookie"),
    responses((status = 200, description = "Fresh access token", body = RefreshResponse))
)]
pub async fn refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<RefreshRequest>>,
) -> AppResult<Response> {
    let from_cookie = cookie_value(&headers, REFRESH_COOKIE).filter(|t| !t.is_empty());
    let token = match &from_cookie {
        Some(t) => t.clone(),
        None => body.map(|Json(b)| b.refresh_token).unwrap_or_default(),
    };
    if token.is_empty() {
        return Err(AppError::unauthorized("missing refresh token"));
    }
    // A failed web refresh also clears the cookie: there is nothing left to keep.
    let outcome = match sessions::refresh(&state.pool, &token, from_cookie.is_some()).await {
        Ok(o) => o,
        Err(err) if from_cookie.is_some() => {
            return Ok((
                [(SET_COOKIE, clear_refresh_cookie(&state))],
                err.into_response(),
            )
                .into_response())
        }
        Err(err) => return Err(err),
    };
    let (session, next) = match outcome {
        sessions::RefreshOutcome::Rotated {
            session,
            refresh_token,
            ttl,
        } => (session, Some((refresh_token, ttl))),
        sessions::RefreshOutcome::Grace { session } => (session, None),
    };
    let access = jwt::generate_access_token(
        &session.account_id.to_string(),
        &session.session_id.to_string(),
        &state.config.jwt_secret,
    )
    .map_err(|_| AppError::internal("token"))?;
    let body = RefreshResponse {
        access_token: access,
        session_id: session.session_id.to_string(),
        refresh_token: if session.client.uses_cookie() {
            None
        } else {
            next.as_ref().map(|(token, _)| token.clone())
        },
    };
    match (session.client.uses_cookie(), next) {
        (true, Some((next, ttl))) => Ok((
            [(SET_COOKIE, refresh_cookie(&state, &next, ttl))],
            Json(body),
        )
            .into_response()),
        _ => Ok(Json(body).into_response()),
    }
}

/// `GET /api/v1/account` — mirrors `GetMe`.
#[utoipa::path(
    get,
    path = "/api/v1/account",
    tag = "auth",
    security(("BearerAuth" = [])),
    responses((status = 200, description = "The caller's profile", body = AccountResponse))
)]
pub async fn get_me(State(state): State<AppState>, user: AuthAccount) -> AppResult<Response> {
    type Row = (
        Uuid,
        String,
        String,
        String,
        bool,
        bool,
        i64,
        String,
        String,
        i32,
        Option<i64>,
        bool,
    );
    // Public sharing: off only with the account's own switch at 0
    // (`crate::public_sharing`).
    let row: Option<Row> = sqlx::query_as(
        r#"SELECT id, COALESCE(key_binding::text, ''), COALESCE(username, ''),
                  COALESCE(kutup_b64(drive_xwing_public_key), ''),
                  totp_secret_sealed IS NOT NULL, totp_pending_secret_sealed IS NOT NULL,
                  storage_used_bytes,
                  role, COALESCE(color, ''), version_retention_days,
                  (SELECT value FROM account_entitlements WHERE account_id = u.id AND key = $2),
                  kutup_account_federates(u.id)
           FROM accounts u WHERE id = $1"#,
    )
    .bind(parse_uuid(&user.account_id)?)
    .bind(crate::entitlements::PUBLIC_SHARING)
    .fetch_optional(&state.pool)
    .await?;

    let Some((
        id,
        envelope_binding,
        username,
        drive_xwing_public_key,
        totp_on,
        totp_pending,
        used,
        role,
        color,
        version_retention_days,
        public_sharing,
        federates,
    )) = row
    else {
        return Err(AppError::not_found("user not found"));
    };
    let quota = crate::storage_pool::quota(&state.pool, id).await?;
    let public_sharing = crate::public_sharing::account_switch(public_sharing).to_owned();
    let federation = if federates { "on" } else { "off" }.to_owned();
    let address = if username.is_empty() {
        String::new()
    } else {
        format!("{username}@{}", state.config.chat_server_name)
    };
    // The account's rename chain, of its current incarnation: where it ends.
    let anchor: Option<(i32, String)> = sqlx::query_as(
        "SELECT r.sequence, encode(r.digest, 'hex') FROM account_renames r
           JOIN accounts u ON u.account_incarnation_id = r.incarnation_id
          WHERE u.id = $1 ORDER BY r.sequence DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(Json(AccountResponse {
        id: id.to_string(),
        account_id: id.to_string(),
        server: state.config.chat_server_name.clone(),
        address,
        envelope_binding,
        username,
        drive_xwing_public_key,
        two_factor: crate::models::TwoFactorState::of(totp_on, totp_pending),
        security_keys: crate::two_factor::factors(&state.pool, id).await?.keys,
        storage_quota_bytes: quota,
        storage_used_bytes: used,
        role: crate::models::AccountRole::stored(&role),
        color,
        version_retention_days,
        version_retention_choices: crate::site_settings::version_retention_choices(&state.pool)
            .await?,
        public_sharing,
        federation,
        renames: crate::models::RenameAnchor {
            sequence: anchor.as_ref().map_or(0, |a| a.0),
            digest: anchor.map(|a| a.1),
        },
    })
    .into_response())
}

/// `PATCH /api/v1/account` — mirrors `UpdateMe`.
#[utoipa::path(
    patch,
    path = "/api/v1/account",
    tag = "auth",
    security(("BearerAuth" = [])),
    request_body = UpdateMeRequest,
    responses((status = 200, description = "Profile updated", body = OkResponse))
)]
pub async fn update_me(
    State(state): State<AppState>,
    user: AuthAccount,
    body: Result<Json<UpdateMeRequest>, JsonRejection>,
) -> AppResult<Response> {
    let Json(req) = body.map_err(|rejection| {
        if rejection.status() == axum::http::StatusCode::PAYLOAD_TOO_LARGE {
            AppError::new(
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            )
        } else {
            AppError::bad_request("invalid request body")
        }
    })?;

    if let Some(color) = req.color {
        if !color.is_empty() && !is_valid_hex_color(&color) {
            return Err(AppError::bad_request("invalid color: expected #rrggbb hex"));
        }
        let value: Option<String> = if color.is_empty() { None } else { Some(color) };
        sqlx::query("UPDATE accounts SET color = $1 WHERE id = $2")
            .bind(value)
            .bind(parse_uuid(&user.account_id)?)
            .execute(&state.pool)
            .await
            .map_err(|_| AppError::internal("failed to update color"))?;
    }

    if let Some(days) = req.version_retention_days {
        // One of the periods the administrators offer
        // (`drive.version_retention_choices`).
        let choices = crate::site_settings::version_retention_choices(&state.pool).await?;
        if !choices.contains(&days) {
            let offered = choices
                .iter()
                .map(i32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(AppError::bad_request(format!(
                "versionRetentionDays must be one of {offered}"
            ))
            .with_details(serde_json::json!({
                "code": "versionRetentionNotOffered",
                "choices": choices,
            })));
        }
        sqlx::query("UPDATE accounts SET version_retention_days = $1 WHERE id = $2")
            .bind(days)
            .bind(parse_uuid(&user.account_id)?)
            .execute(&state.pool)
            .await
            .map_err(|_| AppError::internal("failed to update version retention"))?;
    }

    Ok(Json(OkResponse { ok: true }).into_response())
}

/// The username in `address` when it is an account address of this server
/// (`username@<server name>`), which looks like an email address but is not
/// one.
fn local_account_username(address: &str, server_name: &str) -> Option<String> {
    let (username, server) = address.trim().rsplit_once('@')?;
    if username.is_empty() || !server.eq_ignore_ascii_case(server_name) {
        return None;
    }
    Some(username.to_ascii_lowercase())
}

/// `GET /api/v1/accounts/by-address/:address` — an account by the address a
/// person would type: its Kutup address, here or on another server. The one
/// place a name becomes an account (docs/plans/account-ids.md); everything
/// after takes the account id. Another server's account is asked of that
/// server through federation (its pinned identity), as `by-id` asks.
#[utoipa::path(
    get,
    path = "/api/v1/accounts/by-address/{address}",
    tag = "auth",
    security(("BearerAuth" = [])),
    params(("address" = String, Path, description = "Target account's Kutup address (username@server)")),
    responses((status = 200, description = "The account and its keys, here or on its server", body = crate::drive_federation::AccountLookupResponse), (status = 404, description = "No such account"))
)]
pub async fn get_user_by_address(
    State(state): State<AppState>,
    user: AuthAccount,
    Path(address): Path<String>,
) -> AppResult<Response> {
    if let Some((name, server)) = address.trim().rsplit_once('@') {
        if !server.eq_ignore_ascii_case(&state.config.chat_server_name) {
            // Another server: only for an account that talks to them
            // (crate::federation_switch).
            crate::federation_switch::ensure_federates(
                &state.pool,
                crate::handlers::trusted_uuid(&user.account_id)?,
            )
            .await?;
            let remote = crate::drive_federation::remote_user_by_name(
                &state,
                &user.account_id,
                name,
                &server.to_ascii_lowercase(),
            )
            .await?;
            return Ok(Json(remote).into_response());
        }
    }
    // People are found by their Kutup address (docs/plans/account-identity.md);
    // the answer is the account, in the one shape `by-id` gives too.
    let local = local_account_username(&address, &state.config.chat_server_name);
    let id: Option<Uuid> = match &local {
        Some(username) => {
            sqlx::query_scalar("SELECT kutup_current_account($1)")
                .bind(username)
                .fetch_one(&state.pool)
                .await?
        }
        None => None,
    };
    let found = match id {
        Some(id) => crate::handlers::accounts::local_identity(&state, id, false).await?,
        None => None,
    };
    match (found, local) {
        (Some(found), _) => Ok(Json(found).into_response()),
        // An old name: where the account went (the chains), never its keys.
        (None, Some(username)) => Err(crate::account_names::renamed_or(
            &state.pool,
            &state.config.chat_server_name,
            &username,
            AppError::not_found("user not found"),
        )
        .await),
        (None, None) => Err(AppError::not_found("user not found")),
    }
}

/// `POST /api/v1/account/2fa/setup` — mirrors `SetupTOTP`.
#[utoipa::path(
    post,
    path = "/api/v1/account/2fa/setup",
    tag = "auth",
    security(("BearerAuth" = [])),
    responses((status = 200, description = "TOTP secret + provisioning URI", body = TotpSetupResponse))
)]
pub async fn setup_totp(State(state): State<AppState>, user: AuthAccount) -> AppResult<Response> {
    let username: Option<Option<String>> =
        sqlx::query_scalar("SELECT username FROM accounts WHERE id = $1")
            .bind(parse_uuid(&user.account_id)?)
            .fetch_optional(&state.pool)
            .await?;
    let Some(username) = username else {
        return Err(AppError::not_found("user not found"));
    };
    // Labelled with the account's identity, its Kutup address.
    let label = format!(
        "{}@{}",
        username.unwrap_or_default(),
        state.config.chat_server_name
    );

    let (secret, qr_uri) =
        totp::generate_totp(&label, "Kutup").map_err(|_| AppError::internal("totp"))?;

    // Never while it is on: the secret in use is replaced only by turning it
    // off (with the password) and on again.
    let user_id = parse_uuid(&user.account_id)?;
    let sealed = seal_totp_secret(&state, user_id, &secret).await?;
    let set = sqlx::query(
        "UPDATE accounts SET totp_pending_secret_sealed = $1
          WHERE id = $2 AND totp_secret_sealed IS NULL",
    )
    .bind(&sealed)
    .bind(user_id)
    .execute(&state.pool)
    .await?;
    if set.rows_affected() != 1 {
        return Err(AppError::conflict("two-step sign-in is already on"));
    }

    Ok(Json(TotpSetupResponse { secret, qr_uri }).into_response())
}

/// `POST /api/v1/account/2fa/verify` — mirrors `VerifyTOTP`.
#[utoipa::path(
    post,
    path = "/api/v1/account/2fa/verify",
    tag = "auth",
    security(("BearerAuth" = [])),
    request_body = CodeRequest,
    responses((status = 200, description = "TOTP enabled, with the recovery codes (shown once)", body = TotpEnabledResponse))
)]
pub async fn verify_totp(
    State(state): State<AppState>,
    user: AuthAccount,
    body: Result<Json<CodeRequest>, JsonRejection>,
) -> AppResult<Response> {
    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;

    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT totp_pending_secret_sealed FROM accounts WHERE id = $1")
            .bind(parse_uuid(&user.account_id)?)
            .fetch_optional(&state.pool)
            .await?
            .flatten();
    let Some(sealed) = sealed else {
        return Err(AppError::bad_request("TOTP not set up"));
    };
    // A secret being set up whose key is gone: set it up again.
    let Some(secret) = open_totp_secret(&state, parse_uuid(&user.account_id)?, &sealed).await?
    else {
        return Err(AppError::conflict("set the authenticator app up again")
            .with_details(serde_json::json!({ "code": "authenticatorLost" })));
    };

    let user_id = parse_uuid(&user.account_id)?;
    let skew = totp::skew_for(&state.pool, user_id).await?;
    // The code's step becomes the account's last once the secret is turned
    // on, with it: the code that turned it on doesn't sign in too.
    let Some(step) = totp::matched_step(&secret, &req.code, skew) else {
        return Err(AppError::bad_request("invalid code"));
    };

    // The password proved again, for this session: used with the change.
    let mut tx = state.pool.begin().await?;
    crate::grants::take_for_session(&mut *tx, &req.grant, crate::grants::Purpose::Totp, &user)
        .await?;
    // Already on with a security key: the app joins it once a key (or a
    // recovery code) is proved too, and the recovery codes the account has
    // stay (none are shown).
    let (mut tx, already_on) = second_factor_if_on(
        tx,
        &state,
        &user,
        &req.recovery_code,
        req.security_key.as_ref(),
    )
    .await?;
    let enabled = sqlx::query(
        "UPDATE accounts SET totp_secret_sealed = totp_pending_secret_sealed,
                             totp_pending_secret_sealed = NULL, totp_last_step = $3
          WHERE id = $1 AND totp_pending_secret_sealed = $2",
    )
    .bind(user_id)
    .bind(&sealed)
    .bind(step)
    .execute(&mut *tx)
    .await?;
    // A new setup or a turn-off landed since the secret was read.
    if enabled.rows_affected() != 1 {
        return Err(AppError::conflict("two-step sign-in changed meanwhile"));
    }
    // Turning two-step sign-in on makes its recovery codes
    // (docs/plans/security-keys.md, D2).
    let (recovery_codes, kind) = if already_on {
        (Vec::new(), crate::security_events::Kind::AuthenticatorOn)
    } else {
        let count = crate::site_settings::TWO_FACTOR_RECOVERY_CODES
            .load_for(&mut *tx, user_id)
            .await?;
        (
            crate::two_factor::replace(&mut tx, &state.pool, user_id, count).await?,
            crate::security_events::Kind::TwoFactorOn,
        )
    };
    crate::security_events::record(&mut tx, user_id, kind, Some(user.session.session_id), None)
        .await?;
    tx.commit().await?;

    Ok(Json(TotpEnabledResponse {
        message: "TOTP enabled".to_string(),
        recovery_codes,
    })
    .into_response())
}

/// Two-factor sign-in turned on: its recovery codes, shown once.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpEnabledResponse {
    message: String,
    recovery_codes: Vec<String>,
}

/// The account's recovery codes left.
#[derive(Serialize, ToSchema)]
pub struct RecoveryCodesLeft {
    remaining: i64,
}

/// New recovery codes, shown once.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCodesResponse {
    recovery_codes: Vec<String>,
}

/// `GET /api/v1/account/2fa/recovery-codes` — how many recovery codes are left.
#[utoipa::path(
    get,
    path = "/api/v1/account/2fa/recovery-codes",
    tag = "auth",
    security(("BearerAuth" = [])),
    responses((status = 200, body = RecoveryCodesLeft))
)]
pub async fn recovery_codes_left(
    State(state): State<AppState>,
    user: AuthAccount,
) -> AppResult<Json<RecoveryCodesLeft>> {
    let remaining =
        crate::two_factor::remaining(&state.pool, parse_uuid(&user.account_id)?).await?;
    Ok(Json(RecoveryCodesLeft { remaining }))
}

/// `POST /api/v1/account/2fa/recovery-codes` — new recovery codes in place of the
/// old ones, with the password proved again (a `totp` grant from a reauth of
/// this session) and the second factor too (an authenticator code, or an
/// unused recovery code), as Proton asks: a stolen session and password
/// alone cannot mint codes. `409` while two-factor sign-in is off.
#[utoipa::path(
    post,
    path = "/api/v1/account/2fa/recovery-codes",
    tag = "auth",
    security(("BearerAuth" = [])),
    request_body = CodeRequest,
    responses(
        (status = 200, description = "The new codes, shown once; the old ones stop working", body = RecoveryCodesResponse),
        (status = 400, description = "The code is wrong"),
        (status = 409, description = "Two-factor sign-in is off"),
    )
)]
pub async fn renew_recovery_codes(
    State(state): State<AppState>,
    user: AuthAccount,
    body: Result<Json<CodeRequest>, JsonRejection>,
) -> AppResult<Response> {
    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;
    let user_id = parse_uuid(&user.account_id)?;
    second_factor_not_blocked(user_id)?;
    let mut tx = state.pool.begin().await?;
    crate::grants::take_for_session(&mut *tx, &req.grant, crate::grants::Purpose::Totp, &user)
        .await?;
    let outcome =
        prove_second_factor(&mut tx, &state, &user, &req.code, req.security_key.as_ref()).await?;
    if outcome == SecondFactor::Off {
        return Err(AppError::conflict("two-step sign-in is off"));
    }
    let mut tx = settle_second_factor(tx, user_id, &outcome).await?;
    let count = crate::site_settings::TWO_FACTOR_RECOVERY_CODES
        .load_for(&mut *tx, user_id)
        .await?;
    let recovery_codes = crate::two_factor::replace(&mut tx, &state.pool, user_id, count).await?;
    crate::security_events::record(
        &mut tx,
        user_id,
        crate::security_events::Kind::RecoveryCodesRenewed,
        Some(user.session.session_id),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(RecoveryCodesResponse { recovery_codes }).into_response())
}

/// Whether the account's second factor is on, and if so whether the proof
/// given holds.
#[derive(PartialEq, Eq)]
pub(crate) enum SecondFactor {
    Off,
    Proved,
    Wrong,
}

/// In `tx`, with the account's row locked: [`SecondFactor::Off`] while
/// two-step sign-in is off; [`SecondFactor::Proved`] for the authenticator's
/// code, an unused recovery code (then spent) or a security key's answer to
/// this session's proof ceremony (`security_key`); else
/// [`SecondFactor::Wrong`]. Callers take the grant first and settle with
/// [`settle_second_factor`].
pub(crate) async fn prove_second_factor(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    state: &AppState,
    user: &AuthAccount,
    code: &str,
    security_key: Option<&serde_json::Value>,
) -> AppResult<SecondFactor> {
    let user_id = parse_uuid(&user.account_id)?;
    let factors = crate::two_factor::factors_locked(tx, user_id).await?;
    if !factors.on() {
        return Ok(SecondFactor::Off);
    }
    if let Some(answer) = security_key {
        let Some(rp) = state.webauthn.as_deref() else {
            return Ok(SecondFactor::Wrong);
        };
        let answer = serde_json::to_vec(answer).unwrap_or_default();
        let checked = crate::security_keys::finish_assertion(
            tx,
            rp,
            crate::security_keys::CeremonyKind::Proof,
            user_id,
            &crate::security_keys::binding(&user.session.session_id.to_string()),
            &answer,
        )
        .await?;
        return Ok(if checked.is_ok() {
            SecondFactor::Proved
        } else {
            SecondFactor::Wrong
        });
    }
    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT totp_secret_sealed FROM accounts WHERE id = $1")
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await?;
    if code.is_empty() {
        return Ok(SecondFactor::Wrong);
    }
    // A destroyed secret checks no code; a recovery code still does.
    let secret = match &sealed {
        Some(sealed) => open_totp_secret(state, user_id, sealed).await?,
        None => None,
    };
    // The code's step is recorded in `tx`, with the change it allows: one
    // code proves once (RFC 6238 §5.2); a reused one is a wrong one.
    let app = match (secret, &sealed) {
        (Some(secret), Some(sealed)) => {
            let skew = totp::skew_for(&mut **tx, user_id).await?;
            match totp::matched_step(&secret, code, skew) {
                Some(step) => totp::record_step(&mut **tx, user_id, sealed, step).await?,
                None => false,
            }
        }
        _ => false,
    };
    if !(app || crate::two_factor::spend(tx, &state.pool, user_id, code).await?) {
        return Ok(SecondFactor::Wrong);
    }
    Ok(SecondFactor::Proved)
}

/// Adding or weakening a second factor while two-step sign-in is on (a key,
/// the authenticator app beside keys, "Require PIN" off): a factor the
/// account has, proved again as removing one takes (`code`: the
/// authenticator's or a recovery code; or `security_key`), so a password
/// and a session alone can't plant a factor that outlives the session
/// (docs/plans/security-keys.md §4). Whether one was proved (false while
/// two-step sign-in is off). `403 secondFactorRequired` when it is on and
/// nothing was given (the transaction, and its grant, rolled back); a wrong
/// one settles as [`settle_second_factor`] does.
pub(crate) async fn second_factor_if_on<'c>(
    mut tx: sqlx::Transaction<'c, sqlx::Postgres>,
    state: &AppState,
    user: &AuthAccount,
    code: &str,
    security_key: Option<&serde_json::Value>,
) -> AppResult<(sqlx::Transaction<'c, sqlx::Postgres>, bool)> {
    let user_id = parse_uuid(&user.account_id)?;
    if !crate::two_factor::factors_locked(&mut tx, user_id)
        .await?
        .on()
    {
        return Ok((tx, false));
    }
    if code.is_empty() && security_key.is_none() {
        return Err(AppError::forbidden("prove your second factor again first")
            .with_details(serde_json::json!({ "code": "secondFactorRequired" })));
    }
    second_factor_not_blocked(user_id)?;
    let outcome = prove_second_factor(&mut tx, state, user, code, security_key).await?;
    let tx = settle_second_factor(tx, user_id, &outcome).await?;
    Ok((tx, outcome == SecondFactor::Proved))
}

/// Before a signed-in second-factor check: `429` while the account's checks
/// are blocked.
pub(crate) fn second_factor_not_blocked(user_id: Uuid) -> AppResult<()> {
    if ratelimit::is_account_totp_blocked(user_id) {
        return Err(AppError::too_many_requests(
            "too many wrong codes, try again later",
        ));
    }
    Ok(())
}

/// After [`prove_second_factor`]: a wrong code still spends the grant (the
/// transaction commits, so each guess takes the password again) and counts
/// against the account (`totp_attempts` wrong codes block it for
/// `totp_block_minutes`); `400`, or `429` once blocked. A right one clears
/// the count. `Off` is the caller's to answer.
pub(crate) async fn settle_second_factor<'c>(
    tx: sqlx::Transaction<'c, sqlx::Postgres>,
    user_id: Uuid,
    outcome: &SecondFactor,
) -> AppResult<sqlx::Transaction<'c, sqlx::Postgres>> {
    match outcome {
        SecondFactor::Wrong => {
            tx.commit().await?;
            if ratelimit::record_account_totp_attempt(user_id, false) {
                Err(AppError::bad_request("invalid code"))
            } else {
                Err(AppError::too_many_requests(
                    "too many wrong codes, try again later",
                ))
            }
        }
        SecondFactor::Proved => {
            ratelimit::record_account_totp_attempt(user_id, true);
            Ok(tx)
        }
        SecondFactor::Off => Ok(tx),
    }
}

/// `DELETE /api/v1/account/2fa` — mirrors `DisableTOTP`.
#[utoipa::path(
    delete,
    path = "/api/v1/account/2fa",
    tag = "auth",
    security(("BearerAuth" = [])),
    request_body = CodeRequest,
    responses((status = 200, description = "TOTP disabled", body = MessageResponse))
)]
pub async fn disable_totp(
    State(state): State<AppState>,
    user: AuthAccount,
    body: Result<Json<CodeRequest>, JsonRejection>,
) -> AppResult<Response> {
    let req = match body {
        Ok(Json(req)) => req,
        Err(_) => CodeRequest::default(),
    };
    if req.code.is_empty() && req.security_key.is_none() {
        return Err(AppError::bad_request("totp code required"));
    }

    // The password (the grant, taken first) and the code (an authenticator's,
    // or a recovery code when the authenticator is lost): a stolen session
    // alone cannot turn it off.
    let user_id = parse_uuid(&user.account_id)?;
    second_factor_not_blocked(user_id)?;
    let mut tx = state.pool.begin().await?;
    crate::grants::take_for_session(&mut *tx, &req.grant, crate::grants::Purpose::Totp, &user)
        .await?;
    let outcome =
        prove_second_factor(&mut tx, &state, &user, &req.code, req.security_key.as_ref()).await?;
    if outcome == SecondFactor::Off {
        return Err(AppError::bad_request("TOTP not enabled"));
    }
    let mut tx = settle_second_factor(tx, user_id, &outcome).await?;
    let factors = crate::two_factor::factors_locked(&mut tx, user_id).await?;
    if !factors.totp {
        return Err(AppError::bad_request("TOTP not enabled"));
    }
    // With security keys left, two-step sign-in stays on (and its recovery
    // codes): only the authenticator app goes.
    let kind = if factors.keys > 0 {
        sqlx::query(
            "UPDATE accounts SET totp_secret_sealed = NULL, totp_pending_secret_sealed = NULL,
                                 totp_last_step = NULL
              WHERE id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
        crate::security_events::Kind::AuthenticatorOff
    } else {
        crate::two_factor::turn_off(&mut tx, user_id).await?;
        crate::security_events::Kind::TwoFactorOff
    };
    crate::security_events::record(&mut tx, user_id, kind, Some(user.session.session_id), None)
        .await?;
    tx.commit().await?;

    Ok(Json(MessageResponse {
        message: "TOTP disabled".to_string(),
    })
    .into_response())
}

/// `POST /api/v1/auth/complete-setup` — mirrors `CompleteSetup`. Authenticated by the
/// short-lived setup token (not a regular access token).
#[utoipa::path(
    post,
    path = "/api/v1/auth/complete-setup",
    tag = "auth",
    security(("BearerAuth" = [])),
    request_body = RegisterRequest,
    responses((status = 200, description = "Setup complete; full session issued", body = CompleteSetupResponse))
)]
pub async fn complete_setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Json<RegisterRequest>, JsonRejection>,
) -> AppResult<Response> {
    let client = direct_sign_in_client(&headers)?;
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let (user_id, setup_epoch) = jwt::validate_setup_token(token, &state.config.jwt_secret)
        .map_err(|_| setup_token_invalid())?;

    let active: Option<bool> =
        sqlx::query_scalar("SELECT state = 'active' FROM accounts WHERE id = $1")
            .bind(parse_uuid(&user_id).map_err(|_| AppError::unauthorized("unauthorized"))?)
            .fetch_optional(&state.pool)
            .await?;
    let Some(true) = active else {
        return Err(AppError::unauthorized("account disabled"));
    };

    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;
    // The keys made here are bound to the key binding the browser drew.
    if !is_key_binding(&req.key_binding) {
        return Err(AppError::bad_request("keyBinding is a lowercase UUID v4"));
    }
    let account_binding = req.key_binding.clone();
    // The new password's record, under the key binding drawn now (the
    // temporary password's record goes with this).
    let (opaque_record, opaque_server_key_id) = req.record.checked(&state)?;
    use kutup_crypto::account_record::AccountRecordPurpose;
    validate_account_record(
        &req.master_key_envelope,
        AccountRecordPurpose::PasswordMasterKey,
        &account_binding,
        "masterKeyEnvelope",
    )?;
    validate_account_record(
        &req.recovery_key_envelope,
        AccountRecordPurpose::RecoveryMasterKey,
        &account_binding,
        "recoveryKeyEnvelope",
    )?;
    validate_account_identity(&req)?;
    let roots = crate::account_roots::checked_first(&req.account_roots, &account_binding)?;
    let uid = parse_uuid(&user_id).map_err(|_| AppError::unauthorized("unauthorized"))?;
    // The account has its id already (an administrator made it).
    if req.account_id.is_some() || req.account_id_proof.is_some() {
        return Err(AppError::bad_request("an account made for you has its id"));
    }
    let drive_key_binding = checked_drive_key_binding(
        &req,
        &crate::account_ids::local(&state.config.chat_server_name, uid)?,
    )?;
    let recovery_verifier = hash_recovery_proof(&req.recovery_proof)?;

    // Only while the account is still a first-login one — prevents replay
    // after setup completes.
    let mut tx = state.pool.begin().await?;
    let res = sqlx::query(
        r#"UPDATE accounts SET
              opaque_record = $1, opaque_suite = $9, opaque_server_key_id = $10,
              master_key_envelope = kutup_unb64($2), recovery_key_envelope = kutup_unb64($3),
              drive_xwing_public_key = kutup_unb64($4),
              account_authority_public_key = kutup_unb64($5),
              account_authority_key_id = decode($6, 'hex'),
              account_incarnation_id = decode($7, 'hex'),
              drive_signing_public_key = kutup_unb64($8),
              recovery_key_verifier = $11,
              drive_key_binding = kutup_unb64($13),
              key_binding = $14::uuid,
              identity_suite = 2, drive_key_binding_epoch = 1,
              keys_set_up_at = NOW(), updated_at = NOW()
           WHERE id = $12 AND keys_set_up_at IS NULL
             AND substring(sha256(opaque_record) from 1 for 16) = $15"#,
    )
    .bind(&opaque_record)
    .bind(&req.master_key_envelope)
    .bind(&req.recovery_key_envelope)
    .bind(&req.drive_xwing_public_key)
    .bind(&req.account_authority_public_key)
    .bind(&req.account_authority_key_id)
    .bind(&req.account_incarnation_id)
    .bind(&req.drive_signing_public_key)
    .bind(kutup_crypto::opaque::SUITE as i16)
    .bind(opaque_server_key_id)
    .bind(&recovery_verifier)
    .bind(uid)
    .bind(&drive_key_binding)
    .bind(&account_binding)
    .bind(&setup_epoch)
    .execute(&mut *tx)
    .await;
    match res {
        Ok(r) if r.rows_affected() > 0 => {}
        // Two setups at once, both with fresh key bindings, or a binding
        // another account drew: one wins.
        Err(err) if matches!(&err, sqlx::Error::Database(db) if db.code().as_deref() == Some("23505")) => {
            return Err(map_insert_conflict(err))
        }
        Err(err) => return Err(err.into()),
        // Done already, or the temporary password changed since this
        // token's sign-in (an admin reset): sign in again.
        Ok(_) => return Err(setup_token_invalid()),
    }
    crate::grants::end_all(&mut tx, uid).await?;
    // The new keys' roots (an account made by an administrator, or reset,
    // has none until now).
    crate::account_roots::delete(&mut tx, uid).await?;
    crate::account_roots::store(&mut tx, uid, &roots).await?;
    // The name belongs to this incarnation from now on (its rename chain
    // starts under the new authority).
    crate::account_names::set_incarnation(&mut tx, uid, &req.account_incarnation_id).await?;
    tx.commit().await?;

    let quota = crate::storage_pool::quota(&state.pool, uid).await?;
    let (role, used, username): (String, i64, String) = sqlx::query_as(
        "SELECT role, storage_used_bytes, COALESCE(username, '')
           FROM accounts WHERE id = $1",
    )
    .bind(uid)
    .fetch_one(&state.pool)
    .await?;
    let role = crate::models::AccountRole::stored(&role);

    let issued = sessions::create(&state.pool, uid, client, None, user_agent(&headers)).await?;
    // An admin reset may land between the setup and its session.
    let mut tx = state.pool.begin().await?;
    let held = credential_held(&mut tx, uid, &auth_check::credential_epoch(&opaque_record)).await?;
    tx.commit().await?;
    if held.is_none() {
        sessions::revoke_owned(&state.pool, uid, issued.session_id).await?;
        return Err(setup_token_invalid());
    }
    let mut tx = state.pool.begin().await?;
    crate::security_events::record(
        &mut tx,
        uid,
        crate::security_events::Kind::SignIn,
        Some(issued.session_id),
        None,
    )
    .await?;
    tx.commit().await?;
    let access = jwt::generate_access_token(
        &user_id,
        &issued.session_id.to_string(),
        &state.config.jwt_secret,
    )
    .map_err(|_| AppError::internal("token"))?;
    let body = CompleteSetupResponse {
        access_token: access,
        session_id: issued.session_id.to_string(),
        refresh_token: (!client.uses_cookie()).then(|| issued.refresh_token.clone()),
        account_id: user_id,
        username,
        role,
        storage_quota_bytes: quota,
        storage_used_bytes: used,
    };
    if client.uses_cookie() {
        Ok((
            [(
                SET_COOKIE,
                refresh_cookie(&state, &issued.refresh_token, issued.ttl),
            )],
            Json(body),
        )
            .into_response())
    } else {
        Ok(Json(body).into_response())
    }
}

// --- helpers ---

/// The 2FA step's token is expired, not one, or from a password the account
/// no longer has: back to the password step (a wrong code is
/// `invalidCredentials`, and the token still holds).
pub(crate) fn pre_auth_invalid() -> AppError {
    AppError::unauthorized("sign in again")
        .with_details(serde_json::json!({ "code": "preAuthInvalid" }))
}

/// The first sign-in's setup token is expired, not one, already used, or from
/// a temporary password since replaced: sign in again.
pub(crate) fn setup_token_invalid() -> AppError {
    AppError::unauthorized("sign in again")
        .with_details(serde_json::json!({ "code": "setupTokenInvalid" }))
}

/// Inside `tx`: whether the account still holds the credential whose epoch
/// (`auth_check::credential_epoch`) a sign-in proved, and if so its record's
/// setup id. The row is locked for share until `tx` ends, so a credential
/// change (which updates the row first, then ends sessions and grants in the
/// same transaction) either is seen here or ends what this one makes.
pub(crate) async fn credential_held(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    epoch: &[u8],
) -> AppResult<Option<Option<i16>>> {
    Ok(sqlx::query_scalar(
        "SELECT opaque_server_key_id FROM accounts
         WHERE id = $1 AND state = 'active'
           AND substring(sha256(opaque_record) from 1 for 16) = $2
         FOR SHARE",
    )
    .bind(user_id)
    .bind(epoch)
    .fetch_optional(&mut **tx)
    .await?)
}

/// The client a password sign-in comes from (`X-Kutup-Client`). Only clients that
/// sign in directly are accepted here; drive and chat get forked sessions.
pub(crate) fn direct_sign_in_client(headers: &HeaderMap) -> AppResult<ClientType> {
    let client = client_header(headers)
        .ok_or_else(|| AppError::bad_request("missing or unknown X-Kutup-Client header"))?;
    if !client.signs_in_directly() {
        return Err(AppError::bad_request(
            "this client signs in through the account app",
        ));
    }
    Ok(client)
}

/// The client type `X-Kutup-Client` names (`<type>/<version>`, or the type
/// alone); its version is the gate's (crate::client_version).
pub(crate) fn client_header(headers: &HeaderMap) -> Option<ClientType> {
    headers
        .get(CLIENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|value| {
            // A version that doesn't parse still names the type: the gate
            // left it unchecked, and sign-in must not fail on it.
            crate::client_version::parse_client(value)
                .map(|(client, _)| client)
                .or_else(|| ClientType::parse(value.split('/').next().unwrap_or(value)))
        })
}

pub(crate) fn user_agent(headers: &HeaderMap) -> Option<&str> {
    headers.get(USER_AGENT).and_then(|v| v.to_str().ok())
}

#[allow(clippy::too_many_arguments)]
async fn issue_tokens_and_respond(
    state: &AppState,
    headers: &HeaderMap,
    client: ClientType,
    user_id: &str,
    username: &str,
    master_key_envelope: &str,
    pub_key: &str,
    role: crate::models::AccountRole,
    quota: i64,
    used: i64,
    color: &str,
    envelope_binding: &str,
    epoch: &[u8],
    stale: fn() -> AppError,
) -> AppResult<Response> {
    let uid = parse_uuid(user_id)?;
    // Every step passed, for an account asked to close: no session, but the
    // offer to keep it (docs/plans/server-personal-data.md, A5).
    let closing: Option<(time::OffsetDateTime, bool)> = sqlx::query_as(
        "SELECT closes_at, closes_at > now() OR kutup_account_held(id)
           FROM accounts WHERE id = $1 AND state = 'closing'",
    )
    .bind(uid)
    .fetch_optional(&state.pool)
    .await?;
    if let Some((closes_at, keepable)) = closing {
        // Past its date it is being deleted: nothing to keep any more.
        if !keepable {
            return Err(crate::account_closing::deleting());
        }
        let grant = crate::grants::issue(
            &state.pool,
            crate::grants::Purpose::Keep,
            uid,
            None,
            None,
            crate::grants::GRANT_MINUTES,
        )
        .await?;
        return Ok(Json(LoginResponse {
            account_id: user_id.to_owned(),
            username: username.to_owned(),
            closing: Some(Closing { closes_at, grant }),
            ..Default::default()
        })
        .into_response());
    }
    let issued = sessions::create(&state.pool, uid, client, None, user_agent(headers)).await?;
    let mut tx = state.pool.begin().await?;
    // Still the password that was proved: a change or recovery that landed
    // since ends this session here, or (landing after) with the rest.
    let Some(record_key) = credential_held(&mut tx, uid, epoch).await? else {
        drop(tx);
        sessions::revoke_owned(&state.pool, uid, issued.session_id).await?;
        return Err(stale());
    };
    // Registered under a setup that is no longer the current one: moved by
    // the client now, while it holds the password (docs/plans/opaque.md §5).
    let rotate_grant = match record_key {
        Some(id) if id != state.opaque.current().0 as i16 => Some(
            crate::grants::issue(
                &mut *tx,
                crate::grants::Purpose::Rotate,
                uid,
                Some(issued.session_id),
                None,
                crate::grants::ROTATE_MINUTES,
            )
            .await?,
        ),
        _ => None,
    };
    // The account's security log (docs/plans/server-personal-data.md, A8).
    crate::security_events::record(
        &mut tx,
        uid,
        crate::security_events::Kind::SignIn,
        Some(issued.session_id),
        None,
    )
    .await?;
    tx.commit().await?;
    // The account's roots and the authority they must give, with the
    // session only (docs/plans/identity-root.md).
    let keys = crate::account_roots::account_keys(&state.pool, uid).await?;
    let access = jwt::generate_access_token(
        user_id,
        &issued.session_id.to_string(),
        &state.config.jwt_secret,
    )
    .map_err(|_| AppError::internal("token"))?;
    let body = LoginResponse {
        access_token: access,
        session_id: issued.session_id.to_string(),
        refresh_token: (!client.uses_cookie()).then(|| issued.refresh_token.clone()),
        account_id: user_id.to_string(),
        username: username.to_string(),
        master_key_envelope: master_key_envelope.to_string(),
        account_roots: keys.account_roots,
        account_authority_public_key: keys.account_authority_public_key,
        master_key_generation: keys.master_key_generation,
        master_keyring: keys.master_keyring,
        drive_xwing_public_key: pub_key.to_string(),
        role: Some(role),
        storage_quota_bytes: quota,
        storage_used_bytes: used,
        color: color.to_string(),
        envelope_binding: envelope_binding.to_string(),
        rotate: rotate_grant.is_some(),
        grant: rotate_grant,
        ..Default::default()
    };
    if client.uses_cookie() {
        Ok((
            AppendHeaders([
                (
                    SET_COOKIE,
                    refresh_cookie(state, &issued.refresh_token, issued.ttl),
                ),
                (
                    SET_COOKIE,
                    auth_check::known_client_cookie(state, uid).await?,
                ),
            ]),
            Json(body),
        )
            .into_response())
    } else {
        Ok(Json(body).into_response())
    }
}

pub(crate) const REFRESH_COOKIE: &str = "kutup.refresh";
pub(crate) const CLIENT_HEADER: &str = crate::client_version::CLIENT_HEADER;

/// The refresh cookie: HttpOnly, host-only on the app's own origin (no `Domain`), sent
/// only to `/api/v1/auth/refresh`, living as long as the session does unused (`ttl`,
/// `account.session_ttl_days`); `Secure` outside development.
pub(crate) fn refresh_cookie(state: &AppState, value: &str, ttl: time::Duration) -> String {
    let mut c = format!(
        "{REFRESH_COOKIE}={value}; Max-Age={}; Path=/api/v1/auth/refresh; HttpOnly; SameSite=Lax",
        ttl.whole_seconds()
    );
    if state.config.app_env == "production" {
        c.push_str("; Secure");
    }
    c
}

pub(crate) fn clear_refresh_cookie(state: &AppState) -> String {
    let mut c =
        format!("{REFRESH_COOKIE}=; Max-Age=0; Path=/api/v1/auth/refresh; HttpOnly; SameSite=Lax");
    if state.config.app_env == "production" {
        c.push_str("; Secure");
    }
    c
}

/// Reads a single cookie value from the `Cookie` header.
pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(COOKIE)?.to_str().ok()?;
    let prefix = format!("{name}=");
    raw.split(';')
        .map(|p| p.trim())
        .find_map(|p| p.strip_prefix(&prefix).map(|v| v.to_string()))
}

fn parse_uuid(s: &str) -> AppResult<Uuid> {
    Uuid::parse_str(s).map_err(|_| AppError::internal("invalid user id"))
}

/// Maps a duplicate-key INSERT error to the right 409 — mirrors `isDuplicateKeyError` +
/// the username branch in `Register`.
pub(crate) fn map_insert_conflict(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(db) = &err {
        if db.code().as_deref() == Some("23505") {
            let constraint = db.constraint().unwrap_or("");
            if constraint.contains("username") {
                return AppError::conflict("username already taken");
            }
            if constraint.contains("key_binding") {
                return AppError::conflict("keyBinding is taken; draw another")
                    .with_details(serde_json::json!({ "code": "keyBindingTaken" }));
            }
            return AppError::conflict("already registered");
        }
    }
    AppError::internal(format!(
        "register ({}): {err}",
        crate::error::sql_failure(&err)
    ))
}

/// `^[a-z0-9_-]{3,32}$` — mirrors `usernameRegexp`.
fn is_valid_username(s: &str) -> bool {
    let len = s.chars().count();
    (3..=32).contains(&len)
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// `^#[0-9a-fA-F]{6}$` — mirrors `colorHexRegexp`. Shared by user and folder colours.
pub(crate) fn is_valid_hex_color(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
}

/// Bytes that stand in for a real account's, for a name that is not one:
/// the same each time, and told from real ones by no one without the
/// server's own key for them (an HMAC under a key derived from it).
fn deterministic_fake_bytes(secret: &[u8], name: &str, purpose: &str, len: usize) -> String {
    use kutup_crypto::primitives::{mac, subkey, Suite};
    let key = subkey(Suite::V1, secret, kutup_crypto::labels::FAKE_ACCOUNT_V1);
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u32;
    while out.len() < len {
        let tag = mac(
            Suite::V1,
            key.as_ref(),
            &[
                purpose.as_bytes(),
                b"\0",
                name.trim().to_lowercase().as_bytes(),
                b"\0",
                &counter.to_be_bytes(),
            ],
        );
        out.extend_from_slice(tag.as_bytes());
        counter += 1;
    }
    out.truncate(len);
    STANDARD.encode(out)
}

/// Where the authenticator app's secret is sealed: the account's own row.
fn totp_field(user_id: &str) -> (&'static str, &'static str, &str) {
    ("accounts", "totp_secret", user_id)
}

/// The authenticator app's secret, sealed under the account's data key
/// (docs/plans/server-personal-data.md, A2): it goes with the account.
async fn seal_totp_secret(state: &AppState, user_id: Uuid, secret: &str) -> AppResult<Vec<u8>> {
    let row = user_id.to_string();
    crate::account_data::seal(
        &state.pool,
        &state.config.opaque_setup_keys,
        user_id,
        totp_field(&row),
        secret.as_bytes(),
    )
    .await
}

/// The authenticator app's secret; None when it is destroyed (its account
/// data key is gone: a restore brought the sealed secret back without it).
/// Then no code of the app can be checked: the account signs in with a
/// recovery code or a security key, or an administrator turns two-step
/// sign-in off ([`authenticator_lost`]).
async fn open_totp_secret(
    state: &AppState,
    user_id: Uuid,
    sealed: &[u8],
) -> AppResult<Option<String>> {
    let row = user_id.to_string();
    let Some(plain) = crate::account_data::open(
        &state.pool,
        &state.config.opaque_setup_keys,
        user_id,
        totp_field(&row),
        sealed,
    )
    .await?
    else {
        return Ok(None);
    };
    String::from_utf8(plain.to_vec())
        .map(Some)
        .map_err(|_| AppError::internal("the sealed authenticator secret is not text"))
}

/// The authenticator app's secret is destroyed: its codes can't be checked.
fn authenticator_lost() -> AppError {
    AppError::unauthorized("the authenticator app's secret can't be read")
        .with_details(serde_json::json!({ "code": "authenticatorLost" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_against_nothing_cost_as_much_as_real_ones() {
        // A real hash at the stored cost, so verify does the whole work.
        assert!(FAKE_BCRYPT_HASH.starts_with(&format!("$2b${BCRYPT_COST}$")));
        assert_eq!(bcrypt::verify("other", &FAKE_BCRYPT_HASH).ok(), Some(false));
        let real = bcrypt::hash("secret", BCRYPT_COST).unwrap();
        let time = |f: &dyn Fn() -> bool| {
            let started = std::time::Instant::now();
            assert!(!f());
            started.elapsed()
        };
        let checked = time(&|| auth_check::verify_hash("wrong", &real));
        // An empty (voided) hash takes about as long, not a moment.
        let voided = time(&|| auth_check::verify_hash("wrong", ""));
        assert!(
            voided * 3 > checked,
            "voided {voided:?} vs checked {checked:?}"
        );
    }

    #[test]
    fn an_account_address_of_this_server_is_told_from_others() {
        let here = "kutup.example";
        assert_eq!(
            local_account_username("ada@kutup.example", here).as_deref(),
            Some("ada")
        );
        assert_eq!(
            local_account_username(" Ada@Kutup.Example ", here).as_deref(),
            Some("ada")
        );
        // Another domain is another server's account or an outside address.
        assert_eq!(local_account_username("ada@mail.example", here), None);
        assert_eq!(local_account_username("ada@sub.kutup.example", here), None);
        assert_eq!(local_account_username("@kutup.example", here), None);
        assert_eq!(local_account_username("ada", here), None);
    }

    #[test]
    fn username_validation_matches_regex() {
        assert!(is_valid_username("abc"));
        assert!(is_valid_username("a_b-c9"));
        assert!(!is_valid_username("ab")); // too short
        assert!(!is_valid_username("Abc")); // uppercase
        assert!(!is_valid_username("a".repeat(33).as_str())); // too long
        assert!(!is_valid_username("has space"));
    }

    #[test]
    fn hex_color_validation_matches_regex() {
        assert!(is_valid_hex_color("#ef4444"));
        assert!(is_valid_hex_color("#ABCDEF"));
        assert!(!is_valid_hex_color("ef4444")); // missing #
        assert!(!is_valid_hex_color("#fff")); // too short
        assert!(!is_valid_hex_color("#gggggg")); // non-hex
    }

    #[test]
    fn fake_salt_is_deterministic_and_purpose_scoped() {
        let secret = b"a-server-secret-of-at-least-32-bytes";
        let a = deterministic_fake_bytes(secret, "ada", "kdf", 16);
        let b = deterministic_fake_bytes(secret, " ADA ", "kdf", 16);
        let c = deterministic_fake_bytes(secret, "ada", "login", 16);
        let d = deterministic_fake_bytes(b"another-server-secret-of-32-bytes!!", "ada", "kdf", 16);
        assert_eq!(a, b);
        assert_ne!(a, c);
        // Without the secret nothing is told: another server answers otherwise.
        assert_ne!(a, d);
        // Longer than one HMAC block.
        assert_eq!(
            STANDARD
                .decode(deterministic_fake_bytes(secret, "ada", "long", 40))
                .unwrap()
                .len(),
            40
        );
        // 16 raw bytes → 24-char standard base64.
        assert_eq!(a.len(), 24);
    }

    #[test]
    fn registered_account_identity_identifiers_are_key_bound() {
        let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(
            &kutup_crypto::account_roots::IdentityRoot::from_bytes([9u8; 32]),
        )
        .unwrap();
        let mut request = RegisterRequest {
            drive_xwing_public_key: STANDARD.encode(identity.drive_xwing_public_key()),
            account_authority_public_key: STANDARD.encode(identity.authority_public_key()),
            account_authority_key_id: identity.authority_key_id(),
            account_incarnation_id: identity.incarnation_id(),
            drive_signing_public_key: STANDARD.encode(identity.drive_signing_public_key()),
            ..Default::default()
        };
        validate_account_identity(&request).unwrap();
        request.account_incarnation_id = "0".repeat(64);
        assert!(validate_account_identity(&request).is_err());
        request.account_incarnation_id = identity.incarnation_id();
        request.drive_signing_public_key = STANDARD.encode([0u8; 31]);
        assert!(validate_account_identity(&request).is_err());
    }

    #[test]
    fn recovery_proof_requires_canonical_32_bytes() {
        assert!(hash_recovery_proof("").is_err());
        assert!(hash_recovery_proof(&STANDARD.encode([7u8; 31])).is_err());
        assert!(hash_recovery_proof(&STANDARD.encode([7u8; 32])).is_ok());
    }

    #[test]
    fn login_setup_branch_omits_omitempty_fields() {
        let body = serde_json::to_value(LoginResponse {
            requires_setup: true,
            setup_token: Some("tok".into()),
            ..Default::default()
        })
        .unwrap();
        let obj = body.as_object().unwrap();
        // Present (non-omitempty), zero-valued:
        assert_eq!(obj["accessToken"], "");
        assert_eq!(obj["storageQuotaBytes"], 0);
        // omitempty, absent at default:
        assert!(!obj.contains_key("role"));
        assert!(!obj.contains_key("driveXwingPublicKey"));
        assert!(!obj.contains_key("requiresTotp"));
        assert!(!obj.contains_key("preAuthToken"));
        // Set on this branch:
        assert_eq!(obj["requiresSetup"], true);
        assert_eq!(obj["setupToken"], "tok");
    }
}
