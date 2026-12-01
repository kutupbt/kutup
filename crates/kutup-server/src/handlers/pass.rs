//! Kutup Pass on the server (docs/plans/pass.md).
//!
//! The vaults' kept keys are the account-records scope `passSecrets`
//! (docs/plans/account-records.md): one record per vault, keyed by the
//! vault's Drive file id, stored and listed by the records store under the
//! account head. Here, what has become of each kept key's vault
//! (`VaultSecretState`): a key whose vault is in the trash, out of reach now
//! (unshared, perhaps for a moment) or gone (purged) is never deleted by the
//! server; it goes only when its owner forgets it. It also keeps the PIN
//! lock (below).

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use kutup_crypto::account_records::RecordScope;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::handlers::{can_access_file, trusted_uuid};
use crate::middleware::AuthAccount;
use crate::AppState;

/// What has become of a kept key's vault, for its owner now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum VaultSecretState {
    /// The owner can open the vault: its kept key is in use.
    Open,
    /// The vault is in the trash: its key waits for a restore.
    Trashed,
    /// The vault is there, but not for this person now (unshared, perhaps
    /// only for a moment).
    Unreachable,
    /// The vault was purged: its key waits for its owner to forget it.
    Gone,
}

/// One kept key's vault and its state.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VaultState {
    file_id: String,
    state: VaultSecretState,
}

/// `GET /api/v1/pass/vault-states` — what has become of the vault of every key
/// the account keeps (its `passSecrets` records), by file id.
#[utoipa::path(
    get,
    path = "/api/v1/pass/vault-states",
    tag = "pass",
    security(("BearerAuth" = [])),
    responses((status = 200, description = "Each kept key's vault and its state", body = Vec<VaultState>))
)]
pub async fn vault_states(State(state): State<AppState>, user: AuthAccount) -> AppResult<Response> {
    let user_id = trusted_uuid(&user.account_id)?;
    // `exists`, `trashed`: a purged vault's file row is gone (a record has no
    // foreign key to it). The record id is the file id (canonical text).
    let rows: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT r.record_id, f.id IS NOT NULL, f.deleted_at IS NOT NULL
           FROM account_records r LEFT JOIN drive_files f ON f.id::text = r.record_id
          WHERE r.account_id = $1 AND r.scope = $2
          ORDER BY r.record_id",
    )
    .bind(user_id)
    .bind(RecordScope::PassSecrets.info().number)
    .fetch_all(&state.pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (file_id, exists, trashed) in rows {
        // A failed access check fails the request: never "unreachable" by
        // mistake.
        let vault = if !exists {
            VaultSecretState::Gone
        } else if trashed {
            VaultSecretState::Trashed
        } else if !can_access_file(
            &state.pool,
            user_id,
            Uuid::parse_str(&file_id)
                .map_err(|_| AppError::internal("a Pass record id is not a file id"))?,
        )
        .await?
        {
            VaultSecretState::Unreachable
        } else {
            VaultSecretState::Open
        };
        out.push(VaultState {
            file_id,
            state: vault,
        });
    }
    Ok(Json(out).into_response())
}
