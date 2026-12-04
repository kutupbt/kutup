//! API request/response DTOs — mirrors `backend/handlers/models.go` (+ `health.go`).
//!
//! Wire-format parity rules (see `docs/rust-conversion/approach.md`):
//!   * JSON keys are camelCase (`serde(rename_all = "camelCase")`).
//!   * Field declaration order == Go struct field order (serde serializes in order).
//!   * Go `,omitempty` on a pointer/string/bool ⇒ `skip_serializing_if` here.
//!   * Go pointer field *without* `omitempty` ⇒ `Option<T>` that serializes `null`.
//!   * `time.Time` ⇒ RFC3339 (`time::serde::rfc3339`), matching Go's `encoding/json`.
//!
//! These DTOs are the full API surface mirrored up front; request-body structs read
//! as dead code until their handler slice lands, so `dead_code` is allowed here and
//! lifted once every handler is wired (server slice 8).
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

/// `skip_serializing_if` predicate for Go `bool ,omitempty` (omit when false).
fn is_false(b: &bool) -> bool {
    !*b
}

/// Liveness/identity probe body — mirrors `handlers/health.go` `Get`.
/// Anonymous, no DB hit; field order is `name`, `version`, `tusVersions`.
#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    pub name: &'static str,
    pub version: String,
    #[serde(rename = "tusVersions")]
    pub tus_versions: Vec<&'static str>,
    /// The API versions served under `/api/v{n}/`.
    #[serde(rename = "apiVersions")]
    pub api_versions: Vec<u32>,
    /// The lowest version per client type, for types that have one.
    #[serde(rename = "minimumClients")]
    pub minimum_clients: std::collections::BTreeMap<String, String>,
    /// This database's instance id: another one than a client remembers
    /// means the server was reset (docs/plans/api-surface.md §5).
    #[serde(rename = "instanceId")]
    pub instance_id: String,
}

/// Wraps API error messages — mirrors `handlers.ErrorResponse`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorResponse {
    pub error: String,
}

/// Wraps simple success messages — mirrors `handlers.MessageResponse`.
#[derive(Debug, Serialize, ToSchema)]
pub struct MessageResponse {
    pub message: String,
}

/// Public server settings (`GET /api/v1/auth/settings`) — how a client learns what
/// the server supports before showing UI for it.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SettingsResponse {
    /// Who may register: `on`, `code` (with a referral code) or `off`.
    pub registration_mode: crate::registration::RegistrationMode,
    /// Chat feature advertisement (docs/chat-protocol.md §10). A client
    /// feature-gates chat on this and must not show chat UI when absent/disabled.
    pub chat: kutup_chat_proto::ChatCapabilities,
    /// Where each Kutup web app lives (server config; see docs/self-hosting.md).
    pub apps: crate::config::AppOrigins,
    pub feedback: FeedbackSettings,
    /// Days a name an account leaves stays held before anyone may take it.
    pub name_hold_days: i64,
    /// Days a renamed account's old address still receives.
    pub old_address_receive_days: i64,
    /// The largest `.kdbx` file Kutup Pass takes in an upload, in bytes.
    pub pass_vault_max_bytes: i64,
    /// The weakest key derivation Kutup Pass sets a vault to.
    pub pass_kdf_minimums: PassKdfMinimums,
    /// Who may open public links: `on`, `off` or `signedIn` (the share
    /// dialogs say why links are off).
    pub public_sharing: crate::public_sharing::PublicSharing,
    /// Calendar sharing's limits and switches (docs/plans/calendar-e3.md):
    /// a signed-in caller's own where it has one.
    pub calendar: CalendarPublicSettings,
    /// Photos (docs/plans/account-pin.md): a signed-in caller's own.
    pub photos: PhotosPublicSettings,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PhotosPublicSettings {
    /// How long a right PIN or password keeps Hidden open in a tab; 0 asks
    /// every time.
    pub hidden_unlock_seconds: i64,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CalendarPublicSettings {
    /// Links with the key in the address are allowed.
    pub query_links_allowed: bool,
    pub members_per_calendar: i64,
    pub links_per_calendar: i64,
    /// The widest window one busy-times question asks, in days.
    pub busy_window_days: i64,
    /// The key generations one calendar keeps: the owner's app compacts a
    /// calendar nearing it.
    pub key_generations: i64,
    /// An `.ics` import's largest file (bytes) and most components.
    pub import_max_bytes: i64,
    pub import_max_events: i64,
    /// The changes one events sync carries, the largest `COUNT`, and the
    /// reminders one event takes: what an import holds its events to.
    pub sync_batch: i64,
    pub max_count: i64,
    pub reminders_per_event: i64,
    /// Invitations (docs/plans/calendar-e4.md): the attendees one event
    /// lists, the largest COUNT of one received, whose busy times the
    /// editor shows at once, and the largest invitation file read.
    pub attendees_per_event: i64,
    pub invitation_count_max: i64,
    pub busy_shown_max: i64,
    pub invitation_ics_max_bytes: i64,
}

/// The weakest key derivation Kutup Pass sets a vault to (administrators'
/// settings): Argon2 memory in MiB and passes, AES-KDF rounds.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PassKdfMinimums {
    pub argon2_memory_mib: i64,
    pub argon2_iterations: i64,
    pub aes_kdf_rounds: i64,
}

/// What the feedback form offers besides sending to the administrators.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FeedbackSettings {
    /// The public tracker, `owner/repo` on GitHub; absent when the server has none.
    pub github_repository: Option<String>,
}

/// Authenticated global settings managed by a server administrator.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdminSettingsResponse {
    /// Who may register: `on`, `code` (with a referral code) or `off`.
    pub registration_mode: crate::registration::RegistrationMode,
    /// Who may open public links: `on`, `off` or `signedIn`
    /// (docs/plans/server-personal-data.md, A11).
    pub public_sharing: crate::public_sharing::PublicSharing,
    /// Whether a new account talks to other servers.
    pub federation_default: bool,
    /// Whether turning federation on asks for the `federation` consent
    /// (`server.federation_consent_required`, off unless set); a new account
    /// then starts off.
    pub federation_consent_required: bool,
    /// The storage quota new accounts get. Existing accounts keep theirs.
    pub default_storage_quota_bytes: i64,
    /// Retention for unread Chat mailbox ciphertext. Zero disables expiry.
    pub chat_mailbox_retention_days: i64,
    /// Retention for temporary Chat-media delivery copies. Zero disables expiry.
    pub chat_media_delivery_retention_days: i64,
    /// Days a name an account left stays held before anyone may take it.
    pub name_hold_days: i64,
    /// Days a renamed account's old address still receives (at most the hold).
    pub old_address_receive_days: i64,
    /// Joins from a group link and requests to join, per minute per relay
    /// server and group (1 to 1000000).
    pub chat_group_link_joins_per_relay_group_per_min: i64,
    /// The same per minute per relay server, across all groups.
    pub chat_group_link_joins_per_relay_per_min: i64,
    /// The largest group avatar blob this home takes: 8233, 16425, 32809 or
    /// 41001 bytes.
    pub chat_group_avatar_max_bytes: i64,
    /// The most a hosted group's avatars (current and pending) may take:
    /// at least twice the largest avatar, at most 82002 bytes.
    pub chat_group_avatar_storage_per_group_bytes: i64,
    /// How long an avatar upload waits for a change to name it (60 seconds
    /// to a week).
    pub chat_group_avatar_pending_seconds: i64,
    /// The largest `.kdbx` file Kutup Pass takes in an upload: 1 MiB to 1 GiB.
    pub pass_vault_max_bytes: i64,
    /// The Drive version retention periods an account may choose (days,
    /// ascending; 1 to 20 of them, each 1 to 36500).
    pub drive_version_retention_choices: Vec<i32>,
}

/// `GET /api/v1/auth/recover/preflight`: what a recovery proof is derived with.
/// The recovery envelope comes only with the grant, after the proof
/// (`RecoverGrantResponse`), so nothing in its header (the master key's
/// generation) tells a real account from an unknown name.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PreflightRecoverResponse {
    /// What the envelopes carry now (the recovery check is derived with it too).
    pub envelope_binding: String,
}

/// `POST /api/v1/auth/refresh` — mirrors `handlers.RefreshResponse`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RefreshResponse {
    pub access_token: String,
    pub session_id: String,
    /// The rotated refresh token, for non-web clients only (web: cookie).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// `GET /api/v1/account` — mirrors `handlers.AccountResponse`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccountResponse {
    pub id: String,
    /// The account's permanent id (= `id`), with `server` what names the
    /// account everywhere (docs/plans/account-ids.md).
    pub account_id: String,
    pub server: String,
    /// The account's Kutup address (`username@<domain>`): its identity.
    pub address: String,
    /// What the account's envelopes carry now (docs/plans/account-identity.md).
    pub envelope_binding: String,
    pub username: String,
    /// The account's Drive key (X-Wing), what shares to it are sealed to.
    pub drive_xwing_public_key: String,
    /// The authenticator app: `on`, `pending` (set up, its first code not
    /// confirmed yet) or `off`.
    pub two_factor: TwoFactorState,
    /// Security keys the account has (a compromised one included): two-step
    /// sign-in is on while this is above 0 or `twoFactor` is `on`.
    pub security_keys: i64,
    pub storage_quota_bytes: i64,
    pub storage_used_bytes: i64,
    /// `member`, `admin` or `breakGlassAdmin`.
    pub role: AccountRole,
    pub color: String,
    /// How long this account's file versions are kept (days).
    pub version_retention_days: i32,
    /// The periods it may choose from (days, ascending), as the
    /// administrators set them; `versionRetentionDays` may be one taken off
    /// the list since.
    pub version_retention_choices: Vec<i32>,
    /// Where the account's rename chain stands (`sequence` 0 and no `digest`
    /// before a first rename): what its own devices anchor to.
    /// Whether this account may share by public link (`on`, `off`), as an
    /// administrator set it; the site's switch is in the public settings.
    pub public_sharing: String,
    /// Whether it talks to other servers (`on`, `off`; Settings → Privacy).
    pub federation: String,
    pub renames: RenameAnchor,
}

/// The account's rename chain as its devices remember it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RenameAnchor {
    pub sequence: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// Generic success — mirrors `handlers.OkResponse`.
#[derive(Debug, Serialize, ToSchema)]
pub struct OkResponse {
    pub ok: bool,
}

/// `POST /api/v1/account/2fa/setup` — mirrors `handlers.TOTPSetupResponse`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpSetupResponse {
    pub secret: String,
    #[serde(rename = "qrUri")]
    pub qr_uri: String,
}

/// Body for TOTP verify/disable — mirrors `handlers.TOTPCodeRequest`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TotpCodeRequest {
    pub code: String,
}

/// Collection list/get row — mirrors `handlers.CollectionRow`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CollectionRow {
    pub id: String,
    pub owner_account_id: String,
    pub name_envelope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_key_envelope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named_share_envelope: Option<String>,
    pub key_epoch: i32,
    pub name_revision: i64,
    pub epoch_statement: String,
    pub epoch_statement_hash: String,
    /// A shared folder's owner: their server, with `owner_account_id` their
    /// account id (the share's envelope names them by both).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_server: Option<String>,
    /// Shown only: the owner's address now (server-asserted).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_incarnation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_drive_signing_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_authority_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_collection_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub can_upload: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub can_delete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_quota_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_used_bytes: Option<i64>,
    #[serde(skip_serializing_if = "is_false")]
    pub is_shared: bool,
    /// The name's hash in its place (docs/plans/drive-unique-names.md);
    /// absent until filled in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_hash: Option<String>,
    /// An owned top-level folder's: the Drive-root generation its name
    /// hash's key came from (docs/plans/identity-rotation.md §3).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_hash_generation: Option<i32>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: time::OffsetDateTime,
    /// The folder's own last change (rename, colour) or its newest direct child's
    /// (a file uploaded, renamed or edited; a subfolder created) — what a file
    /// manager shows as a folder's "modified" time.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: time::OffsetDateTime,
}

/// `POST /api/v1/drive/collections` body — mirrors `handlers.CreateCollectionRequest`.
/// `default` so missing JSON fields decode to zero values (Go `c.BodyParser`).
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateCollectionRequest {
    pub id: String,
    pub name_envelope: String,
    pub owner_key_envelope: String,
    pub epoch_statement: String,
    pub parent_collection_id: Option<String>,
    /// The name's hash under the parent's hash key, or at the top level
    /// the account's top-level one (docs/plans/drive-unique-names.md).
    /// Required for a folder; ignored for an album.
    pub name_hash: Option<String>,
    /// At the top level, the Drive-root generation the hash key came from
    /// (docs/plans/identity-rotation.md §3): the owner's newest. Absent in a
    /// folder.
    pub name_hash_generation: Option<u32>,
}

/// `POST /api/v1/drive/collections` result — mirrors `handlers.CreateCollectionResult`.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreateCollectionResult {
    pub id: String,
}

/// `PUT /api/v1/drive/collections/{id}` body — mirrors `handlers.UpdateCollectionRequest`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateCollectionRequest {
    pub name_envelope: String,
    pub name_revision: i64,
    /// The new name's hash (docs/plans/drive-unique-names.md).
    pub name_hash: Option<String>,
    /// At the top level, the Drive-root generation of its hash key.
    pub name_hash_generation: Option<u32>,
}

/// `PATCH /api/v1/drive/collections/{id}/color` body — mirrors `handlers.UpdateColorRequest`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(default)]
pub struct UpdateColorRequest {
    pub color: Option<String>,
}

/// `POST /api/v1/drive/collections/{id}/share` body — mirrors `handlers.ShareCollectionRequest`.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", default)]
pub struct ShareCollectionRequest {
    pub recipient_account_id: String,
    pub named_share_envelope: String,
    pub can_upload: bool,
    pub can_delete: bool,
    pub upload_quota_bytes: Option<i64>,
}

/// File listing row — mirrors `handlers.FileRow`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FileRow {
    pub id: String,
    pub collection_id: String,
    pub uploader_account_id: String,
    pub metadata_envelope: String,
    pub file_key_envelope: String,
    /// The folder epoch the file key is wrapped at; below the folder's own
    /// epoch, the file is re-keyed before it is written to or moved.
    pub key_epoch: i32,
    /// The generation of the file's current key (docs/plans/drive-move.md).
    pub key_generation: i32,
    pub metadata_revision: i64,
    pub encrypted_size_bytes: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// When each thumbnail variant was stored; absent when there is none.
    pub thumbnails: FileThumbnails,
    /// A thumbnail exists but was drawn from something other than the
    /// latest version (docs/plans/drive-thumbnails.md): redraw it.
    pub thumbnail_stale: bool,
    /// The key generation the uploaded content was sealed at.
    pub original_key_generation: i32,
    /// The key generation of the content a download serves (its latest
    /// whole-file version, else the upload).
    pub content_key_generation: i32,
    /// The file's older keys, each sealed under the next (generations 2 to
    /// `key_generation`, in order). Empty for most files.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_history: Vec<FileKeyHistoryEntry>,
    /// Shared with someone by itself (docs/plans/drive-file-sharing.md).
    /// Shown to the owner only; false for everyone else.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    /// The name's and content's hashes under the folder's hash key
    /// (docs/plans/drive-unique-names.md); absent until filled in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    /// The original upload is gone (deleted from the version history, or
    /// pruned by retention): `GET …/original` answers 404, and the history
    /// lists no first upload. Absent while it is kept.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub original_pruned: bool,
}

/// Generation `generation`'s record: the key of `generation − 1` sealed under
/// its own (`PreviousFileKey`).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct FileKeyHistoryEntry {
    pub generation: i32,
    pub previous_key_envelope: String,
}

/// The key generation of what `GET /files/{id}/download` serves
/// (`file_content`): the latest whole-file version's, else the original's;
/// for `files f`.
pub const CONTENT_KEY_GENERATION_SQL: &str = "COALESCE((SELECT v.key_generation FROM drive_file_versions v WHERE v.file_id = f.id AND v.kind = 'file' ORDER BY v.created_at DESC LIMIT 1), f.original_key_generation)";

/// The `key_history` column for a query over `files f`.
pub const FILE_KEY_HISTORY_SQL: &str = "COALESCE((SELECT json_agg(json_build_object('generation', h.generation, 'previousKeyEnvelope', kutup_b64(h.previous_key_envelope)) ORDER BY h.generation) FROM drive_file_key_history h WHERE h.file_id = f.id), '[]'::json)";

#[derive(Debug, Default, Serialize, ToSchema)]
pub struct FileThumbnails {
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub sm: Option<OffsetDateTime>,
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub lg: Option<OffsetDateTime>,
    /// The key generation each variant was sealed at.
    #[serde(rename = "smKeyGeneration", skip_serializing_if = "Option::is_none")]
    pub sm_key_generation: Option<i32>,
    #[serde(rename = "lgKeyGeneration", skip_serializing_if = "Option::is_none")]
    pub lg_key_generation: Option<i32>,
}

/// File upload result — mirrors `handlers.UploadResult`.
#[derive(Debug, Serialize, ToSchema)]
pub struct UploadResult {
    pub id: String,
}

/// A trashed folder (a trash root) — `GET /api/v1/drive/trash`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrashFolderRow {
    pub id: String,
    pub owner_account_id: String,
    pub name_envelope: String,
    pub owner_key_envelope: String,
    pub key_epoch: i32,
    pub name_revision: i64,
    pub epoch_statement: String,
    pub epoch_statement_hash: String,
    pub color: Option<String>,
    /// Where a restore puts it: its parent while that folder is live, else
    /// the top level (null). Its name is hashed there (`409 nameTaken`).
    pub parent_collection_id: Option<String>,
    /// Files trashed together with this folder (its whole subtree).
    pub items: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub deleted_at: OffsetDateTime,
}

/// A trashed file (a trash root) — `GET /api/v1/drive/trash`. Carries the parent collection's
/// owner-wrapped key so the metadata chain decrypts even when the collection itself
/// is not in the live listing.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrashFileRow {
    pub id: String,
    pub collection_id: String,
    pub metadata_envelope: String,
    pub file_key_envelope: String,
    pub key_epoch: i32,
    pub key_generation: i32,
    pub metadata_revision: i64,
    pub collection_owner_account_id: String,
    pub collection_owner_key_envelope: String,
    pub collection_key_epoch: i32,
    pub collection_epoch_statement: String,
    pub collection_epoch_statement_hash: String,
    #[serde(with = "time::serde::rfc3339")]
    pub deleted_at: OffsetDateTime,
    /// Its thumbnails, which its owner may still read while it is in the trash.
    pub thumbnails: FileThumbnails,
}

/// `GET /api/v1/drive/trash` body — the caller's trash roots, newest first.
#[derive(Debug, Serialize, ToSchema)]
pub struct TrashResponse {
    pub folders: Vec<TrashFolderRow>,
    pub files: Vec<TrashFileRow>,
}

/// `POST /api/v1/drive/public-links` body — mirrors `handlers.CreateShareRequest`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateShareRequest {
    pub share_type: String,
    pub target_id: String,
    pub collection_key_envelope: String,
    pub expires_in_hours: Option<i32>,
}

/// `POST /api/v1/drive/public-links` result — mirrors `handlers.CreateShareResult`.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreateShareResult {
    pub id: String,
    pub token: String,
}

/// `GET /api/v1/drive/public-links/{token}` — mirrors `handlers.PublicShareResponse`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublicShareResponse {
    pub id: String,
    pub share_type: String,
    pub target_id: String,
    pub collection_key_envelope: String,
    pub collection_key_epoch: i32,
    pub owner_account_id: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// The link key's revision.
    pub key_revision: i32,
    /// A password-protected link opened with `X-Kutup-Link-Proof`: the
    /// link key under the password wrap key (docs/plans/drive-link-password.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_link_key_envelope: Option<String>,
}

/// `POST /api/v1/admin/accounts` body — mirrors `handlers.CreateAdminAccountRequest`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateAdminAccountRequest {
    pub username: String,
    /// The temporary password, registered by the administrator's client.
    #[serde(flatten)]
    pub setup: crate::handlers::admin::TempRegistration,
    /// The account's own quota; 0 leaves it on the site's default.
    pub storage_quota_bytes: i64,
}

/// `PUT /api/v1/admin/accounts/{id}` body — mirrors `handlers.UpdateAdminAccountRequest`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAdminAccountRequest {
    pub storage_quota_bytes: Option<i64>,
    /// `suspended` suspends the account; `active` makes a suspended or
    /// closing account active again (a closing one is kept).
    pub state: Option<String>,
    /// Why it is suspended (with `state: suspended`): `admin` (the default),
    /// `operatorOrder` or `security`.
    pub suspended_reason: Option<String>,
    /// Whether it may share by public link: `on` or `off`.
    pub public_sharing: Option<String>,
    /// Whether it talks to other servers: `on` or `off`.
    pub federation: Option<String>,
    /// `member` or `admin`.
    pub role: Option<AccountRole>,
}

/// `PUT /api/v1/admin/settings` body — mirrors `handlers.UpdateAdminSettingsRequest`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAdminSettingsRequest {
    pub registration_mode: Option<crate::registration::RegistrationMode>,
    /// Who may open public links: `on`, `off` or `signedIn`.
    pub public_sharing: Option<crate::public_sharing::PublicSharing>,
    /// Whether a new account talks to other servers.
    pub federation_default: Option<bool>,
    /// Whether turning federation on asks for the `federation` consent.
    pub federation_consent_required: Option<bool>,
    pub default_storage_quota_bytes: Option<i64>,
    pub chat_mailbox_retention_days: Option<i64>,
    pub chat_media_delivery_retention_days: Option<i64>,
    pub name_hold_days: Option<i64>,
    pub old_address_receive_days: Option<i64>,
    /// `null` resets to the configured first value.
    pub chat_group_link_joins_per_relay_group_per_min: Option<i64>,
    /// `null` resets to the configured first value.
    pub chat_group_link_joins_per_relay_per_min: Option<i64>,
    /// `null` resets to the first value (41001).
    pub chat_group_avatar_max_bytes: Option<i64>,
    /// `null` resets to the first value (82002).
    pub chat_group_avatar_storage_per_group_bytes: Option<i64>,
    /// `null` resets to the first value (86400).
    pub chat_group_avatar_pending_seconds: Option<i64>,
    /// 1 MiB to 1 GiB.
    pub pass_vault_max_bytes: Option<i64>,
    /// Days, ascending, none twice: 1 to 20 periods of 1 to 36500 days.
    pub drive_version_retention_choices: Option<Vec<i32>>,
}

/// `GET /api/v1/admin/stats` — mirrors `handlers.StatsResponse`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatsResponse {
    pub total_accounts: i64,
    pub active_accounts: i64,
    pub total_files: i64,
    #[serde(rename = "totalStorageUsedBytes")]
    pub total_storage_used: i64,
    pub total_collections: i64,
}

/// The authenticator app's state: its sealed secret (`on`), a secret set
/// up but not confirmed by a first code (`pending`), or neither (`off`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum TwoFactorState {
    On,
    Pending,
    Off,
}

impl TwoFactorState {
    pub const fn of(on: bool, pending: bool) -> Self {
        if on {
            Self::On
        } else if pending {
            Self::Pending
        } else {
            Self::Off
        }
    }
}

/// What an account may do on its server: `accounts.role`. An organization
/// role is the organization's own (`organization_members.role`).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "camelCase")]
pub enum AccountRole {
    Member,
    /// Administers the server.
    Admin,
    /// The administrator `bootstrap_admin` made (at most one): never demoted,
    /// suspended, closed or reset.
    BreakGlassAdmin,
}

impl AccountRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Admin => "admin",
            Self::BreakGlassAdmin => "breakGlassAdmin",
        }
    }

    /// The stored role; the column's CHECK allows nothing else, and an
    /// unknown one is taken as the least (`member`).
    pub fn stored(value: &str) -> Self {
        Self::parse(value).unwrap_or(Self::Member)
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "member" => Some(Self::Member),
            "admin" => Some(Self::Admin),
            "breakGlassAdmin" => Some(Self::BreakGlassAdmin),
            _ => None,
        }
    }

    /// Administers the server (the break-glass administrator too).
    pub const fn is_admin(self) -> bool {
        !matches!(self, Self::Member)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_json_matches_go() {
        // Mirrors handlers/health.go: keys name, version, tusVersions (in order).
        let body = serde_json::to_string(&HealthResponse {
            name: "kutup",
            version: "0.0.0-dev".to_string(),
            tus_versions: vec!["1.0.0"],
            api_versions: vec![1],
            minimum_clients: [("cli".to_string(), "0.0.14".to_string())].into(),
            instance_id: "AAAAAAAAAAAAAAAAAAAAAA".to_string(),
        })
        .unwrap();
        assert_eq!(
            body,
            r#"{"name":"kutup","version":"0.0.0-dev","tusVersions":["1.0.0"],"apiVersions":[1],"minimumClients":{"cli":"0.0.14"},"instanceId":"AAAAAAAAAAAAAAAAAAAAAA"}"#
        );
    }

    #[test]
    fn error_response_shape() {
        let body = serde_json::to_string(&ErrorResponse {
            error: "nope".to_string(),
        })
        .unwrap();
        assert_eq!(body, r#"{"error":"nope"}"#);
    }

    #[test]
    fn account_roles_read_as_stored() {
        for role in [
            AccountRole::Member,
            AccountRole::Admin,
            AccountRole::BreakGlassAdmin,
        ] {
            assert_eq!(AccountRole::parse(role.as_str()), Some(role));
            assert_eq!(
                serde_json::to_value(role).unwrap(),
                serde_json::json!(role.as_str())
            );
        }
        assert_eq!(AccountRole::parse("is_admin"), None);
        assert!(!AccountRole::Member.is_admin());
        assert!(AccountRole::Admin.is_admin() && AccountRole::BreakGlassAdmin.is_admin());
    }

    #[test]
    fn collection_row_omits_empty_optionals() {
        // Go `,omitempty` pointers/bool are absent when nil/false.
        let row = CollectionRow {
            id: "c1".into(),
            owner_account_id: "u1".into(),
            name_envelope: "n".into(),
            owner_key_envelope: Some("k".into()),
            named_share_envelope: None,
            key_epoch: 1,
            name_revision: 1,
            epoch_statement: "statement".into(),
            epoch_statement_hash: "11".repeat(32),
            owner_server: None,
            owner_account: None,
            owner_incarnation_id: None,
            owner_drive_signing_public_key: None,
            owner_authority_public_key: None,
            parent_collection_id: None,
            color: None,
            can_upload: None,
            can_delete: None,
            upload_quota_bytes: None,
            upload_used_bytes: None,
            is_shared: false,
            name_hash: None,
            name_hash_generation: None,
            created_at: time::macros::datetime!(2026-09-01 10:00 UTC),
            updated_at: time::macros::datetime!(2026-09-23 12:30 UTC),
        };
        let v: serde_json::Value = serde_json::to_value(&row).unwrap();
        let obj = v.as_object().unwrap();
        assert!(!obj.contains_key("parentCollectionId"));
        assert!(!obj.contains_key("color"));
        assert!(!obj.contains_key("isShared"));
        assert!(obj.contains_key("ownerKeyEnvelope"));
        assert!(!obj.contains_key("namedShareEnvelope"));
        assert_eq!(obj["createdAt"], "2026-09-01T10:00:00Z");
        assert_eq!(obj["updatedAt"], "2026-09-23T12:30:00Z");
    }

    #[test]
    fn public_share_context_serializes_explicitly() {
        let resp = PublicShareResponse {
            id: "s1".into(),
            share_type: "collection".into(),
            target_id: "c1".into(),
            collection_key_envelope: "envelope".into(),
            collection_key_epoch: 1,
            owner_account_id: "u1".into(),
            expires_at: None,
            key_revision: 1,
            password_link_key_envelope: None,
        };
        let v: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(v.get("collectionKeyEpoch").unwrap(), 1);
        assert_eq!(v.get("ownerAccountId").unwrap(), "u1");
        assert!(v.get("expiresAt").unwrap().is_null());
    }
}
