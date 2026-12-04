//! One PIN for the account (docs/plans/account-pin.md): set in the Account
//! app, used by Pass's lock and Photos' Hidden. Moved from Pass
//! (docs/plans/pass.md, "The PIN") with its rules unchanged.

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::handlers::trusted_uuid;
use crate::middleware::AuthAccount;
use crate::AppState;

// As Proton Pass's PIN lock, one per account for every app that locks
// something (Pass's lock, Photos' Hidden; docs/plans/account-pin.md): six digits, kept here as a
// bcrypt hash and checked here only. Like the password lock it releases no
// key: the app already holds the vault's kept key and opens it after a yes.
// What the server check adds is the limit: a PIN can be tried three times
// per sign-in, and the third wrong one in a row, from any app, ends that sign-in (every
// session of it), so neither someone at a locked tab nor a stolen access
// token can work through the PINs. The count is per sign-in, each try is
// reserved before the check (parallel tries get no more), only that
// sign-in's right PIN clears it, and it is never reset on a lockout: a new
// sign-in, with the password, starts its own. Setting or removing the PIN
// takes the account password.

/// Wrong PINs in a row, from any app, before the sign-in ends (`pass.rate.pin_attempts`).
fn pin_attempts() -> i16 {
    i16::try_from(crate::ratelimit::value(
        crate::ratelimit::Limit::PassPinAttempts,
    ))
    .unwrap_or(i16::MAX)
}

fn valid_pin(pin: &str) -> bool {
    pin.len() == 6 && pin.bytes().all(|b| b.is_ascii_digit())
}

/// Whether the account has a PIN.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PinStatus {
    set: bool,
}

// No Debug: it carries a one-time grant (or tokens).
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetPinRequest {
    /// A `pin` grant from a reauth of this session (the account password,
    /// docs/plans/opaque.md).
    grant: String,
    /// Six digits.
    pin: String,
}

// No Debug: it carries a one-time grant (or tokens).
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RemovePinRequest {
    /// A `pin` grant from a reauth of this session.
    grant: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VerifyPinRequest {
    pin: String,
    /// The app asking, `pass` or `photos`, for the log only (absent: `pass`).
    #[serde(default)]
    app: Option<String>,
}

/// Why a PIN was refused: `wrongPin` (with the tries left), `signedOut`
/// (that was the last one; the sign-in has ended) or `noPin` (removed,
/// perhaps on another device).
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PinRefusal {
    /// The same word as `code`, kept for readers of the text.
    error: &'static str,
    /// `wrongPin`, `signedOut` or `noPin` (docs/api.md, "Errors").
    code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempts_left: Option<i16>,
}

fn refusal(status: StatusCode, error: &'static str, attempts_left: Option<i16>) -> Response {
    (
        status,
        Json(PinRefusal {
            error,
            code: error,
            attempts_left,
        }),
    )
        .into_response()
}

/// `GET /api/v1/account/pin` — whether the account has a PIN.
#[utoipa::path(
    get,
    path = "/api/v1/account/pin",
    tag = "account",
    security(("BearerAuth" = [])),
    responses((status = 200, description = "Whether a PIN is set", body = PinStatus))
)]
pub async fn pin_status(State(state): State<AppState>, user: AuthAccount) -> AppResult<Response> {
    let user_id = trusted_uuid(&user.account_id)?;
    let set: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM account_pins WHERE account_id = $1)")
            .bind(user_id)
            .fetch_one(&state.pool)
            .await?;
    Ok(Json(PinStatus { set }).into_response())
}

/// `PUT /api/v1/account/pin` — sets or changes the PIN, with the account password.
#[utoipa::path(
    put,
    path = "/api/v1/account/pin",
    tag = "account",
    security(("BearerAuth" = [])),
    request_body = SetPinRequest,
    responses(
        (status = 204, description = "Set"),
        (status = 400, description = "Not six digits"),
        (status = 403, description = "grantInvalid: no fresh pin grant of this session")
    )
)]
pub async fn set_pin(
    State(state): State<AppState>,
    user: AuthAccount,
    body: Result<Json<SetPinRequest>, JsonRejection>,
) -> AppResult<Response> {
    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;
    if !valid_pin(&req.pin) {
        return Err(AppError::bad_request("the PIN must be six digits"));
    }
    let user_id = trusted_uuid(&user.account_id)?;
    let hash = bcrypt::hash(&req.pin, bcrypt::DEFAULT_COST)
        .map_err(|e| AppError::internal(format!("hash PIN: {e}")))?;
    let mut tx = state.pool.begin().await?;
    crate::grants::take_for_session(&mut *tx, &req.grant, crate::grants::Purpose::Pin, &user)
        .await?;
    sqlx::query(
        "INSERT INTO account_pins (account_id, pin_hash) VALUES ($1, $2)
         ON CONFLICT (account_id) DO UPDATE SET pin_hash = $2, updated_at = NOW()",
    )
    .bind(user_id)
    .bind(hash)
    .execute(&mut *tx)
    .await?;
    // A new PIN, with the password: every sign-in's tries start again.
    sqlx::query("DELETE FROM account_pin_failures WHERE account_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `DELETE /api/v1/account/pin` — removes the PIN, with the account password.
#[utoipa::path(
    delete,
    path = "/api/v1/account/pin",
    tag = "account",
    security(("BearerAuth" = [])),
    request_body = RemovePinRequest,
    responses(
        (status = 204, description = "Removed (or there was none)"),
        (status = 403, description = "grantInvalid: no fresh pin grant of this session")
    )
)]
pub async fn remove_pin(
    State(state): State<AppState>,
    user: AuthAccount,
    body: Result<Json<RemovePinRequest>, JsonRejection>,
) -> AppResult<Response> {
    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;
    let user_id = trusted_uuid(&user.account_id)?;
    let mut tx = state.pool.begin().await?;
    crate::grants::take_for_session(&mut *tx, &req.grant, crate::grants::Purpose::Pin, &user)
        .await?;
    sqlx::query("DELETE FROM account_pins WHERE account_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `POST /api/v1/account/pin/verify` — checks the PIN.
#[utoipa::path(
    post,
    path = "/api/v1/account/pin/verify",
    tag = "account",
    security(("BearerAuth" = [])),
    request_body = VerifyPinRequest,
    responses(
        (status = 204, description = "The PIN is right"),
        (status = 403, description = "Wrong (`wrongPin`, with the tries left), or the last try: the sign-in has ended (`signedOut`)", body = PinRefusal),
        (status = 404, description = "The account has no PIN (`noPin`)", body = PinRefusal)
    )
)]
pub async fn verify_pin(
    State(state): State<AppState>,
    user: AuthAccount,
    body: Result<Json<VerifyPinRequest>, JsonRejection>,
) -> AppResult<Response> {
    let Json(req) = body.map_err(|_| AppError::bad_request("invalid request"))?;
    let app = match req.app.as_deref() {
        None | Some("pass") => "pass",
        Some("photos") => "photos",
        Some(_) => return Err(AppError::bad_request("app is pass or photos")),
    };
    let user_id = trusted_uuid(&user.account_id)?;
    let hash: Option<String> =
        sqlx::query_scalar("SELECT pin_hash FROM account_pins WHERE account_id = $1")
            .bind(user_id)
            .fetch_optional(&state.pool)
            .await?;
    let Some(hash) = hash else {
        return Ok(refusal(StatusCode::NOT_FOUND, "noPin", None));
    };
    // The sign-in this session belongs to (the root of its tree).
    let sign_in: Uuid = sqlx::query_scalar(
        "SELECT COALESCE(parent_session_id, id) FROM auth_sessions
         WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(user.session.session_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::unauthorized("session ended"))?;
    // Reserve a try first: of any number of tries at once, at most the
    // remaining ones reach the check.
    let reserved: Option<i16> = sqlx::query_scalar(
        "INSERT INTO account_pin_failures (sign_in_id, account_id, failures) VALUES ($1, $2, 1)
         ON CONFLICT (sign_in_id) DO UPDATE SET failures = account_pin_failures.failures + 1
         WHERE account_pin_failures.failures < $3
         RETURNING failures",
    )
    .bind(sign_in)
    .bind(user_id)
    .bind(pin_attempts())
    .fetch_optional(&state.pool)
    .await?;
    let Some(failures) = reserved else {
        // This sign-in has used its tries (a parallel try ended it).
        crate::sessions::sign_out(&state.pool, user.session.session_id).await?;
        return Ok(refusal(StatusCode::FORBIDDEN, "signedOut", Some(0)));
    };
    // Checked at full cost even when the PIN is malformed.
    let right = crate::auth_check::verify_hash(&req.pin, &hash) && valid_pin(&req.pin);
    if right {
        sqlx::query("DELETE FROM account_pin_failures WHERE sign_in_id = $1")
            .bind(sign_in)
            .execute(&state.pool)
            .await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    tracing::warn!(user_id = %user_id, app, failures, "wrong account PIN");
    if failures >= pin_attempts() {
        crate::sessions::sign_out(&state.pool, user.session.session_id).await?;
        tracing::warn!(user_id = %user_id, app, "account PIN tries used up; the sign-in was ended");
        return Ok(refusal(StatusCode::FORBIDDEN, "signedOut", Some(0)));
    }
    Ok(refusal(
        StatusCode::FORBIDDEN,
        "wrongPin",
        Some(pin_attempts() - failures),
    ))
}
