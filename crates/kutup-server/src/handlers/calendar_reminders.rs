//! Calendar reminders' routes (docs/plans/calendar.md, E2 §4): the caller's
//! alarms in a window (Proton's `/alarms`, for the open app to fire its own),
//! the account's calendar zone (all-day reminders fire in it), and the
//! browsers that take reminder pushes.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::handlers::calendar::present;
use crate::handlers::trusted_uuid;
use crate::middleware::AuthAccount;
use crate::site_settings::CALENDAR_ALARMS_PAGE;
use crate::AppState;

fn coded(error: AppError, code: &str) -> AppError {
    error.with_details(serde_json::json!({ "code": code }))
}

#[derive(Debug, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase")]
pub struct AlarmsQuery {
    /// RFC 3339: the window's start and end, by fire time.
    pub start: String,
    pub end: String,
    /// The last page's last alarm (its fire time and event), to go on after.
    pub after_fire: Option<String>,
    pub after_event: Option<Uuid>,
}

/// One alarm of the caller's.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlarmView {
    pub calendar_id: Uuid,
    pub event_id: Uuid,
    /// `device` or `email`.
    pub action: String,
    #[serde(with = "time::serde::rfc3339")]
    pub occurrence_start: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub fire_at: time::OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Alarms {
    pub alarms: Vec<AlarmView>,
}

fn instant(text: &str, what: &str) -> AppResult<time::OffsetDateTime> {
    time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339)
        .map_err(|_| AppError::bad_request(format!("{what} is an RFC 3339 time")))
}

/// `GET /api/v1/calendar/alarms?start=&end=` — the caller's next alarms in a
/// window, by fire time, `calendarAlarmsPage` at most (Proton's `/alarms`):
/// the open app fires its own device notifications from these.
#[utoipa::path(
    get,
    path = "/api/v1/calendar/alarms",
    tag = "calendar",
    security(("BearerAuth" = [])),
    params(AlarmsQuery),
    responses((status = 200, body = Alarms), (status = 400))
)]
pub async fn alarms(
    State(state): State<AppState>,
    user: AuthAccount,
    Query(query): Query<AlarmsQuery>,
) -> AppResult<Json<Alarms>> {
    let user_id = trusted_uuid(&user.account_id)?;
    let start = instant(&query.start, "start")?;
    let end = instant(&query.end, "end")?;
    let after_fire = query
        .after_fire
        .as_deref()
        .map(|t| instant(t, "afterFire"))
        .transpose()?;
    if end <= start {
        return Err(AppError::bad_request("the window ends after it starts"));
    }
    let page = CALENDAR_ALARMS_PAGE.load(&state.pool).await?;
    type Row = (
        Uuid,
        Uuid,
        String,
        time::OffsetDateTime,
        time::OffsetDateTime,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT e.calendar_id, a.event_id, a.action, a.occurrence_start, a.fire_at
           FROM calendar_alarms a
           JOIN calendar_events e ON e.id = a.event_id
           JOIN calendar_members m ON m.calendar_id = e.calendar_id AND m.account_id = a.account_id
          WHERE a.account_id = $1 AND a.fire_at >= $2 AND a.fire_at < $3
            AND ($4::timestamptz IS NULL OR (a.fire_at, a.event_id) > ($4, $5))
          ORDER BY a.fire_at, a.event_id
          LIMIT $6",
    )
    .bind(user_id)
    .bind(start)
    .bind(end)
    .bind(after_fire)
    .bind(query.after_event.unwrap_or_default())
    .bind(page)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(Alarms {
        alarms: rows
            .into_iter()
            .map(
                |(calendar_id, event_id, action, occurrence_start, fire_at)| AlarmView {
                    calendar_id,
                    event_id,
                    action,
                    occurrence_start,
                    fire_at,
                },
            )
            .collect(),
    }))
}

/// The account's calendar settings (Proton's calendar user settings; E2 §7),
/// the same on every device.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CalendarSettings {
    /// The IANA zone the account's calendars show in; all-day reminders
    /// fire in it. Null: UTC until set.
    pub zone: Option<String>,
    /// 0 Sunday … 6 Saturday; null: the locale's.
    pub week_start: Option<i16>,
    /// null: the locale's clock.
    pub hour12: Option<bool>,
    pub week_numbers: bool,
    /// `day`, `week` or `month`; null: week.
    pub default_view: Option<String>,
    /// Where new events go; null: the first calendar written to.
    pub default_calendar_id: Option<Uuid>,
    /// Ask to update the zone when the device's changed (Proton's).
    pub ask_zone: bool,
    /// A Kutup meeting added with an event's first guest (Proton's
    /// AutoAddConferenceLink): `notify` (and say so once), `on` or `off`.
    pub auto_meeting: String,
    /// A second zone beside the hours (Proton's), kept while hidden.
    pub secondary_zone: Option<String>,
    pub show_secondary_zone: bool,
}

/// A change to the settings: a field left out stays as it is; `null`
/// clears one that may be empty.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CalendarSettingsChange {
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub zone: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<i16>)]
    pub week_start: Option<Option<i16>>,
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<bool>)]
    pub hour12: Option<Option<bool>>,
    #[serde(default)]
    pub week_numbers: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub default_view: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<Uuid>)]
    pub default_calendar_id: Option<Option<Uuid>>,
    #[serde(default)]
    pub ask_zone: Option<bool>,
    #[serde(default)]
    pub auto_meeting: Option<String>,
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub secondary_zone: Option<Option<String>>,
    #[serde(default)]
    pub show_secondary_zone: Option<bool>,
}

type SettingsRow = (
    Option<String>,
    Option<i16>,
    Option<bool>,
    bool,
    Option<String>,
    Option<Uuid>,
    bool,
    String,
    Option<String>,
    bool,
);

async fn load_settings<'e, E: sqlx::PgExecutor<'e>>(
    executor: E,
    user_id: Uuid,
) -> AppResult<CalendarSettings> {
    let row: Option<SettingsRow> = sqlx::query_as(
        "SELECT zone, week_start, hour12, week_numbers, default_view, default_calendar_id, ask_zone,
                auto_meeting, secondary_zone, show_secondary
           FROM calendar_account_settings WHERE account_id = $1",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await?;
    let (
        zone,
        week_start,
        hour12,
        week_numbers,
        default_view,
        default_calendar_id,
        ask_zone,
        auto_meeting,
        secondary_zone,
        show_secondary_zone,
    ) = row.unwrap_or((
        None,
        None,
        None,
        false,
        None,
        None,
        true,
        "notify".to_owned(),
        None,
        false,
    ));
    Ok(CalendarSettings {
        zone,
        week_start,
        hour12,
        week_numbers,
        default_view,
        default_calendar_id,
        ask_zone,
        auto_meeting,
        secondary_zone,
        show_secondary_zone,
    })
}

/// `GET /api/v1/calendar/settings`
#[utoipa::path(
    get,
    path = "/api/v1/calendar/settings",
    tag = "calendar",
    security(("BearerAuth" = [])),
    responses((status = 200, body = CalendarSettings))
)]
pub async fn settings(
    State(state): State<AppState>,
    user: AuthAccount,
) -> AppResult<Json<CalendarSettings>> {
    let user_id = trusted_uuid(&user.account_id)?;
    Ok(Json(load_settings(&state.pool, user_id).await?))
}

/// `PUT /api/v1/calendar/settings` — change the account's calendar settings
/// (only what is sent). A new zone moves its all-day reminders with it
/// (shortly: the reminder job recomputes them).
#[utoipa::path(
    put,
    path = "/api/v1/calendar/settings",
    tag = "calendar",
    security(("BearerAuth" = [])),
    request_body = CalendarSettingsChange,
    responses(
        (status = 200, body = CalendarSettings),
        (status = 400, description = "Not a known zone (unknownZone), or a value out of range"),
        (status = 403, description = "The default calendar isn't one the caller writes to (notWritable)"),
    )
)]
pub async fn put_settings(
    State(state): State<AppState>,
    user: AuthAccount,
    Json(input): Json<CalendarSettingsChange>,
) -> AppResult<Json<CalendarSettings>> {
    let user_id = trusted_uuid(&user.account_id)?;
    crate::handlers::calendar::limited(user_id)?;
    for zone in [&input.zone, &input.secondary_zone]
        .into_iter()
        .flatten()
        .flatten()
    {
        // The bundled time zone database knows it.
        if kutup_crypto::calendar_event::utc_to_local("2026-01-01T00:00:00Z", zone).is_err() {
            return Err(coded(
                AppError::bad_request("not a known time zone"),
                "unknownZone",
            ));
        }
    }
    if let Some(Some(day)) = input.week_start {
        if !(0..=6).contains(&day) {
            return Err(AppError::bad_request("the week starts on day 0 to 6"));
        }
    }
    if let Some(Some(view)) = &input.default_view {
        if !["day", "week", "month"].contains(&view.as_str()) {
            return Err(AppError::bad_request(
                "the default view is day, week or month",
            ));
        }
    }
    if let Some(auto) = &input.auto_meeting {
        if !["notify", "on", "off"].contains(&auto.as_str()) {
            return Err(AppError::bad_request(
                "adding meetings is notify, on or off",
            ));
        }
    }
    let mut tx = state.pool.begin().await?;
    if let Some(Some(calendar)) = input.default_calendar_id {
        let permissions =
            crate::handlers::calendar::member_permissions(&mut tx, user_id, calendar).await?;
        if permissions & crate::handlers::calendar::WRITE == 0 {
            return Err(coded(
                AppError::forbidden("new events can only go to a calendar you write to"),
                "notWritable",
            ));
        }
        crate::handlers::calendar_feeds::refuse_feed(&mut *tx, calendar).await?;
    }
    let current = load_settings(&mut *tx, user_id).await?;
    let zone_changed = input
        .zone
        .as_ref()
        .is_some_and(|zone| *zone != current.zone);
    let next = CalendarSettings {
        zone: input.zone.unwrap_or(current.zone),
        week_start: input.week_start.unwrap_or(current.week_start),
        hour12: input.hour12.unwrap_or(current.hour12),
        week_numbers: input.week_numbers.unwrap_or(current.week_numbers),
        default_view: input.default_view.unwrap_or(current.default_view),
        default_calendar_id: input
            .default_calendar_id
            .unwrap_or(current.default_calendar_id),
        ask_zone: input.ask_zone.unwrap_or(current.ask_zone),
        auto_meeting: input.auto_meeting.unwrap_or(current.auto_meeting),
        secondary_zone: input.secondary_zone.unwrap_or(current.secondary_zone),
        show_secondary_zone: input
            .show_secondary_zone
            .unwrap_or(current.show_secondary_zone),
    };
    sqlx::query(
        "INSERT INTO calendar_account_settings (account_id, zone, week_start, hour12, week_numbers,
             default_view, default_calendar_id, ask_zone, auto_meeting, secondary_zone, show_secondary)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (account_id) DO UPDATE SET zone = EXCLUDED.zone,
             week_start = EXCLUDED.week_start, hour12 = EXCLUDED.hour12,
             week_numbers = EXCLUDED.week_numbers, default_view = EXCLUDED.default_view,
             default_calendar_id = EXCLUDED.default_calendar_id, ask_zone = EXCLUDED.ask_zone,
             auto_meeting = EXCLUDED.auto_meeting, secondary_zone = EXCLUDED.secondary_zone,
             show_secondary = EXCLUDED.show_secondary, updated_at = now()",
    )
    .bind(user_id)
    .bind(&next.zone)
    .bind(next.week_start)
    .bind(next.hour12)
    .bind(next.week_numbers)
    .bind(&next.default_view)
    .bind(next.default_calendar_id)
    .bind(next.ask_zone)
    .bind(&next.auto_meeting)
    .bind(&next.secondary_zone)
    .bind(next.show_secondary_zone)
    .execute(&mut *tx)
    .await?;
    // The caller's all-day alarms fire in the new zone: the job recomputes
    // their alarms (they may have many events).
    if zone_changed {
        crate::calendar_alarms::queue_recompute(&mut tx, user_id, None)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?;
    }
    tx.commit().await?;
    Ok(Json(next))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CalendarPushSubscription {
    /// The browser's `PushSubscription`: its endpoint, and its keys
    /// (`p256dh`, `auth`, base64url) for RFC 8291.
    pub endpoint: String,
    pub p256dh: String,
    pub auth: String,
}

/// `PUT /api/v1/calendar/push-subscription` — this signed-in browser takes
/// reminder pushes (one subscription per session; signing out ends it).
/// The push services are Chat's allowlist.
#[utoipa::path(
    put,
    path = "/api/v1/calendar/push-subscription",
    tag = "calendar",
    security(("BearerAuth" = [])),
    request_body = CalendarPushSubscription,
    responses((status = 204), (status = 400), (status = 404, description = "Web Push is off on this server"))
)]
pub async fn put_push_subscription(
    State(state): State<AppState>,
    user: AuthAccount,
    Json(input): Json<CalendarPushSubscription>,
) -> AppResult<StatusCode> {
    let push = state
        .web_push
        .as_ref()
        .ok_or_else(|| AppError::not_found("Web Push is off on this server"))?;
    let user_id = trusted_uuid(&user.account_id)?;
    crate::handlers::calendar::limited(user_id)?;
    if !push.allowed_endpoint(&input.endpoint) {
        return Err(AppError::bad_request(
            "this push service is not one the server sends to",
        ));
    }
    let p256dh = URL_SAFE_NO_PAD
        .decode(input.p256dh.trim_end_matches('='))
        .ok()
        .filter(|key| key.len() == 65 && p256::PublicKey::from_sec1_bytes(key).is_ok())
        .ok_or_else(|| AppError::bad_request("p256dh is a P-256 public key"))?;
    let auth = URL_SAFE_NO_PAD
        .decode(input.auth.trim_end_matches('='))
        .ok()
        .filter(|auth| auth.len() == 16)
        .ok_or_else(|| AppError::bad_request("auth is 16 bytes"))?;
    let session = user.session.session_id;
    let mut tx = state.pool.begin().await?;
    // One subscription change per account at a time: two new browsers at
    // once can't both take the same longest-held one's place and go over.
    sqlx::query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    // The browser's subscription is this account's under one session: this
    // one takes it over from an earlier one (signed out, expired or still
    // signed in). Another account in the same browser has its own.
    sqlx::query(
        "DELETE FROM calendar_push_subscriptions
          WHERE account_id = $1 AND endpoint = $2 AND session_id <> $3",
    )
    .bind(user_id)
    .bind(&input.endpoint)
    .bind(session)
    .execute(&mut *tx)
    .await?;
    // At most `calendarPushSubscriptionsPerAccount` browsers: those of
    // sessions that ended go first, then the longest-held makes room for
    // this one. An account over a lowered limit keeps what it has: one goes
    // for each that comes, never more.
    let most = crate::site_settings::CALENDAR_PUSH_SUBSCRIPTIONS_PER_ACCOUNT
        .load_for(&mut *tx, user_id)
        .await?;
    sqlx::query(
        "DELETE FROM calendar_push_subscriptions p USING auth_sessions a
          WHERE p.account_id = $1 AND a.id = p.session_id
            AND (a.revoked_at IS NOT NULL OR a.expires_at <= now())",
    )
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM calendar_push_subscriptions WHERE session_id IN (
           SELECT session_id FROM calendar_push_subscriptions
            WHERE account_id = $1 AND session_id <> $2
            ORDER BY created_at LIMIT 1)
           AND (SELECT count(*) FROM calendar_push_subscriptions
                 WHERE account_id = $1 AND session_id <> $2) >= $3
           AND NOT EXISTS (SELECT 1 FROM calendar_push_subscriptions WHERE session_id = $2)",
    )
    .bind(user_id)
    .bind(session)
    .bind(most)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO calendar_push_subscriptions (session_id, account_id, endpoint, p256dh, auth)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (session_id) DO UPDATE
            SET endpoint = EXCLUDED.endpoint, p256dh = EXCLUDED.p256dh, auth = EXCLUDED.auth",
    )
    .bind(session)
    .bind(user_id)
    .bind(&input.endpoint)
    .bind(&p256dh)
    .bind(&auth)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/v1/calendar/push-subscription` — this browser takes no more.
#[utoipa::path(
    delete,
    path = "/api/v1/calendar/push-subscription",
    tag = "calendar",
    security(("BearerAuth" = [])),
    responses((status = 204))
)]
pub async fn delete_push_subscription(
    State(state): State<AppState>,
    user: AuthAccount,
) -> AppResult<StatusCode> {
    sqlx::query("DELETE FROM calendar_push_subscriptions WHERE session_id = $1")
        .bind(user.session.session_id)
        .execute(&state.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
