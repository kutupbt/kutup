//! Holiday calendars (Proton's "Add holiday calendar"; docs/plans/calendar.md,
//! D-4): a directory of public `.ics` feeds the administrator edits
//! (Administration → Calendar), each added by a person as a calendar from a
//! URL (E5a), so the server fetches and refreshes it like any feed.

use axum::extract::State;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit_log::AdminAction;
use crate::error::{AppError, AppResult};
use crate::handlers::admin::audit;
use crate::middleware::{AdminAccount, AuthAccount};
use crate::AppState;

/// The most entries the directory holds.
const MAX_SOURCES: usize = 500;

/// One holiday calendar on offer.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HolidaySource {
    pub id: Uuid,
    /// ISO 3166-1 alpha-2: `TR`.
    pub country: String,
    /// The language its names are in: `tr`.
    pub language: String,
    /// What the calendar is called when added.
    pub name: String,
    /// Its public `.ics` address.
    pub url: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HolidaySources {
    pub holidays: Vec<HolidaySource>,
}

/// One entry as the administrator writes it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HolidaySourceInput {
    pub country: String,
    pub language: String,
    pub name: String,
    pub url: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HolidaySourcesInput {
    pub holidays: Vec<HolidaySourceInput>,
}

async fn list(state: &AppState) -> AppResult<HolidaySources> {
    let rows: Vec<(Uuid, String, String, String, String)> = sqlx::query_as(
        "SELECT id, country, language, name, url FROM calendar_holiday_sources ORDER BY position",
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(HolidaySources {
        holidays: rows
            .into_iter()
            .map(|(id, country, language, name, url)| HolidaySource {
                id,
                country,
                language,
                name,
                url,
            })
            .collect(),
    })
}

/// `GET /api/v1/calendar/holidays`
#[utoipa::path(
    get,
    path = "/api/v1/calendar/holidays",
    tag = "calendar",
    security(("BearerAuth" = [])),
    responses((status = 200, body = HolidaySources))
)]
pub async fn holidays(
    State(state): State<AppState>,
    _user: AuthAccount,
) -> AppResult<Json<HolidaySources>> {
    Ok(Json(list(&state).await?))
}

/// `GET /api/v1/admin/calendar/holidays`
#[utoipa::path(
    get,
    path = "/api/v1/admin/calendar/holidays",
    tag = "admin",
    security(("BearerAuth" = [])),
    responses((status = 200, body = HolidaySources))
)]
pub async fn admin_holidays(
    State(state): State<AppState>,
    _admin: AdminAccount,
) -> AppResult<Json<HolidaySources>> {
    Ok(Json(list(&state).await?))
}

/// An entry as stored: the country upper case, the language lower case, a
/// public https address (as a feed takes it; `webcal://` is https).
fn checked(input: HolidaySourceInput) -> AppResult<(String, String, String, String)> {
    let country = input.country.trim().to_ascii_uppercase();
    if !(country.len() == 2 && country.bytes().all(|b| b.is_ascii_uppercase())) {
        return Err(AppError::bad_request(
            "a country is two letters (ISO 3166-1)",
        ));
    }
    let language = input.language.trim().to_ascii_lowercase();
    if !((2..=3).contains(&language.len()) && language.bytes().all(|b| b.is_ascii_lowercase())) {
        return Err(AppError::bad_request(
            "a language is a two- or three-letter code",
        ));
    }
    let name = input.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(AppError::bad_request("a name is 1 to 100 characters"));
    }
    let url = crate::handlers::calendar_feeds::parse_url(&input.url)?.to_string();
    if url.len() > 2048 {
        return Err(AppError::bad_request("the address is too long"));
    }
    Ok((country, language, name, url))
}

/// `PUT /api/v1/admin/calendar/holidays`: replaces the directory, in the
/// order given; recorded in the audit log. Calendars already added keep
/// their feed.
#[utoipa::path(
    put,
    path = "/api/v1/admin/calendar/holidays",
    tag = "admin",
    security(("BearerAuth" = [])),
    request_body = HolidaySourcesInput,
    responses(
        (status = 200, body = HolidaySources),
        (status = 400, description = "A malformed entry, a country and language twice, or too many"),
    )
)]
pub async fn set_holidays(
    State(state): State<AppState>,
    admin: AdminAccount,
    Json(input): Json<HolidaySourcesInput>,
) -> AppResult<Json<HolidaySources>> {
    if input.holidays.len() > MAX_SOURCES {
        return Err(AppError::bad_request(format!(
            "at most {MAX_SOURCES} holiday calendars"
        )));
    }
    let entries = input
        .holidays
        .into_iter()
        .map(checked)
        .collect::<AppResult<Vec<_>>>()?;
    let mut seen = std::collections::HashSet::new();
    for (country, language, ..) in &entries {
        if !seen.insert((country.clone(), language.clone())) {
            return Err(AppError::bad_request(format!(
                "{country} in {language} is listed twice"
            )));
        }
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM calendar_holiday_sources")
        .execute(&mut *tx)
        .await?;
    for (position, (country, language, name, url)) in entries.iter().enumerate() {
        sqlx::query(
            "INSERT INTO calendar_holiday_sources (country, language, name, url, position)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(country)
        .bind(language)
        .bind(name)
        .bind(url)
        .bind(position as i32)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    audit(
        &state.pool,
        &admin.account_id,
        AdminAction::CalendarUpdateHolidays,
        None,
        json!({ "count": entries.len() }),
    )
    .await;
    Ok(Json(list(&state).await?))
}
