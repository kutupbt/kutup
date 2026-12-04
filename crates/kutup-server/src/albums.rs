//! Albums (docs/plans/photos.md): collections of kind `album` that hold
//! references to photos, never files. Each item is a file id and the file's
//! key sealed under the album key (Drive envelope purpose 12), so a photo in
//! five albums is one file, counted once. Albums are shared as folders are;
//! members see its photos, and those allowed to add put in their own.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use kutup_crypto::drive_envelope::DriveEnvelopeContextV1;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::handlers::collections::{
    collection_rows, create_owned_collection, validate_drive_envelope,
};
use crate::handlers::files::file_rows;
use crate::handlers::trusted_uuid;
use crate::middleware::AuthAccount;
use crate::models::{CollectionRow, CreateCollectionRequest, FileRow};
use crate::AppState;

/// At most this many photos go in with one request.
const MAX_ADD: usize = 500;

/// An album as the collection listing gives it, with how many photos it holds.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlbumRow {
    #[serde(flatten)]
    pub collection: CollectionRow,
    pub item_count: i64,
    /// Its cover and photo order, when its owner has set them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<AlbumRecordWire>,
}

/// An album's record (docs/plans/photos-tags-album-details.md): its cover and
/// photo order, sealed under the album's key of `keyEpoch` (Drive envelope
/// purpose 16), at `revision`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlbumRecordWire {
    pub envelope: String,
    pub revision: i64,
    pub key_epoch: i32,
}

/// The records of `albums` that have one.
pub(crate) async fn album_records(
    pool: &sqlx::PgPool,
    albums: &[Uuid],
) -> AppResult<std::collections::HashMap<Uuid, AlbumRecordWire>> {
    let rows: Vec<(Uuid, String, i64, i32)> = sqlx::query_as(
        "SELECT album_id, kutup_b64(envelope), revision, key_epoch FROM photos_album_records
         WHERE album_id = ANY($1)",
    )
    .bind(albums)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, envelope, revision, key_epoch)| {
            (
                id,
                AlbumRecordWire {
                    envelope,
                    revision,
                    key_epoch,
                },
            )
        })
        .collect())
}

/// `GET /api/v1/photos/albums` — your albums and those shared with you.
#[utoipa::path(
    get,
    path = "/api/v1/photos/albums",
    tag = "photos",
    security(("BearerAuth" = [])),
    responses((status = 200, description = "Your albums and albums shared with you", body = [AlbumRow]))
)]
pub async fn list(
    State(state): State<AppState>,
    user: AuthAccount,
) -> AppResult<Json<Vec<AlbumRow>>> {
    let user_id = trusted_uuid(&user.account_id)?;
    let rows = collection_rows(&state, user_id, "album").await?;
    let ids: Vec<Uuid> = rows
        .iter()
        .filter_map(|r| Uuid::parse_str(&r.id).ok())
        .collect();
    let counts: Vec<(Uuid, i64)> = sqlx::query_as(
        "SELECT i.album_id, COUNT(*) FROM photos_album_items i JOIN drive_files f ON f.id = i.file_id
         WHERE i.album_id = ANY($1) AND f.deleted_at IS NULL GROUP BY i.album_id",
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await?;
    let counts: std::collections::HashMap<String, i64> = counts
        .into_iter()
        .map(|(id, n)| (id.to_string(), n))
        .collect();
    let mut records = album_records(&state.pool, &ids).await?;
    Ok(Json(
        rows.into_iter()
            .map(|collection| AlbumRow {
                item_count: counts.get(&collection.id).copied().unwrap_or(0),
                record: Uuid::parse_str(&collection.id)
                    .ok()
                    .and_then(|id| records.remove(&id)),
                collection,
            })
            .collect(),
    ))
}

/// `POST /api/v1/photos/albums` — a new album: the body is a new collection's, without
/// a parent (albums are not inside folders).
#[utoipa::path(
    post,
    path = "/api/v1/photos/albums",
    tag = "photos",
    security(("BearerAuth" = [])),
    request_body = CreateCollectionRequest,
    responses((status = 201, description = "Album created"))
)]
pub async fn create(
    State(state): State<AppState>,
    user: AuthAccount,
    Json(request): Json<CreateCollectionRequest>,
) -> AppResult<Response> {
    let user_id = trusted_uuid(&user.account_id)?;
    create_owned_collection(&state, user_id, request, "album").await
}

/// What `user_id` may do with an album.
struct AlbumAccess {
    id: Uuid,
    epoch: i32,
    owner: bool,
    /// Put their own photos in (the owner, or a member allowed to add).
    can_add: bool,
}

/// The album, if `user_id` owns it or it is shared with them.
async fn album_access(state: &AppState, user_id: Uuid, album_id: &str) -> AppResult<AlbumAccess> {
    let id = Uuid::parse_str(album_id).map_err(|_| AppError::not_found("album not found"))?;
    let row: Option<(i32, Uuid, Option<bool>)> = sqlx::query_as(
        "SELECT c.key_epoch, c.owner_account_id,
                (SELECT cs.can_upload FROM drive_collection_shares cs
                  WHERE cs.collection_id = c.id AND cs.recipient_account_id = $2)
         FROM drive_collections c WHERE c.id = $1 AND c.kind = 'album' AND c.deleted_at IS NULL",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&state.pool)
    .await?;
    let (epoch, owner_id, share) = row.ok_or_else(|| AppError::not_found("album not found"))?;
    let owner = owner_id == user_id;
    if !owner && share.is_none() {
        return Err(AppError::not_found("album not found"));
    }
    Ok(AlbumAccess {
        id,
        epoch,
        owner,
        can_add: owner || share == Some(true),
    })
}

/// The album, if `user_id` owns it: its key epoch.
async fn owned_album(state: &AppState, user_id: Uuid, album_id: &str) -> AppResult<(Uuid, i32)> {
    let access = album_access(state, user_id, album_id).await?;
    if !access.owner {
        return Err(AppError::forbidden("only the album's owner can do that"));
    }
    Ok((access.id, access.epoch))
}

/// `DELETE /api/v1/photos/albums/{id}` — the album goes; its photos stay where they are.
#[utoipa::path(
    delete,
    path = "/api/v1/photos/albums/{id}",
    tag = "photos",
    security(("BearerAuth" = [])),
    params(("id" = String, Path, description = "Album id")),
    responses((status = 204, description = "Deleted"))
)]
pub async fn delete(
    State(state): State<AppState>,
    user: AuthAccount,
    Path(album): Path<String>,
) -> AppResult<StatusCode> {
    let user_id = trusted_uuid(&user.account_id)?;
    let (id, _) = owned_album(&state, user_id, &album).await?;
    sqlx::query("DELETE FROM drive_collections WHERE id = $1 AND kind = 'album'")
        .bind(id)
        .execute(&state.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlbumItem {
    /// The file as a folder listing gives it (its own key sealed under its
    /// folder's; album viewers use `fileKeyEnvelope` instead).
    pub file: FileRow,
    /// The file key of `keyGeneration`, sealed under the album key of `albumEpoch`.
    pub file_key_envelope: String,
    pub key_generation: i32,
    pub album_epoch: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_by: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub added_at: OffsetDateTime,
}

/// `GET /api/v1/photos/albums/{id}/items` — the album's photos (those in the trash are left out).
#[utoipa::path(
    get,
    path = "/api/v1/photos/albums/{id}/items",
    tag = "photos",
    security(("BearerAuth" = [])),
    params(("id" = String, Path, description = "Album id")),
    responses((status = 200, description = "The album's photos", body = [AlbumItem]))
)]
pub async fn items(
    State(state): State<AppState>,
    user: AuthAccount,
    Path(album): Path<String>,
) -> AppResult<Json<Vec<AlbumItem>>> {
    let user_id = trusted_uuid(&user.account_id)?;
    let id = album_access(&state, user_id, &album).await?.id;
    let files = file_rows(
        &state.pool,
        "f.id IN (SELECT file_id FROM photos_album_items WHERE album_id = $1)",
        id,
        user_id,
    )
    .await?;
    #[derive(sqlx::FromRow)]
    struct Item {
        file_id: Uuid,
        file_key_envelope: String,
        key_generation: i32,
        album_epoch: i32,
        #[sqlx(rename = "added_by_account_id")]
        added_by: Option<Uuid>,
        added_at: OffsetDateTime,
    }
    let rows: Vec<Item> = sqlx::query_as(
        "SELECT file_id, kutup_b64(file_key_envelope) AS file_key_envelope, key_generation, album_epoch, added_by_account_id, added_at
         FROM photos_album_items WHERE album_id = $1",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    let mut by_file: std::collections::HashMap<String, Item> = rows
        .into_iter()
        .map(|r| (r.file_id.to_string(), r))
        .collect();
    Ok(Json(
        files
            .into_iter()
            .filter_map(|file| {
                let item = by_file.remove(&file.id)?;
                Some(AlbumItem {
                    file,
                    file_key_envelope: item.file_key_envelope,
                    key_generation: item.key_generation,
                    album_epoch: item.album_epoch,
                    added_by: item.added_by.map(|u| u.to_string()),
                    added_at: item.added_at,
                })
            })
            .collect(),
    ))
}

/// `DELETE /api/v1/photos/albums/{id}/membership` — leave an album shared with you.
/// The photos you put in leave with you (they are yours).
#[utoipa::path(
    delete,
    path = "/api/v1/photos/albums/{id}/membership",
    tag = "photos",
    security(("BearerAuth" = [])),
    params(("id" = String, Path, description = "Album id")),
    responses((status = 204, description = "Left"))
)]
pub async fn leave(
    State(state): State<AppState>,
    user: AuthAccount,
    Path(album): Path<String>,
) -> AppResult<StatusCode> {
    let user_id = trusted_uuid(&user.account_id)?;
    let access = album_access(&state, user_id, &album).await?;
    if access.owner {
        return Err(AppError::bad_request(
            "the owner deletes an album rather than leaving it",
        ));
    }
    let mut tx = state.pool.begin().await?;
    sqlx::query("DELETE FROM photos_album_items WHERE album_id = $1 AND added_by_account_id = $2")
        .bind(access.id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM drive_collection_shares WHERE collection_id = $1 AND recipient_account_id = $2",
    )
    .bind(access.id)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AlbumItemKey {
    pub file_id: String,
    pub file_key_envelope: String,
    pub key_generation: i32,
    pub album_epoch: i32,
}

/// `GET /api/v1/photos/albums/{id}/keys` — every photo's sealed key, those in the
/// trash too: what the owner re-seals when the album moves to a new key.
#[utoipa::path(
    get,
    path = "/api/v1/photos/albums/{id}/keys",
    tag = "photos",
    security(("BearerAuth" = [])),
    params(("id" = String, Path, description = "Album id")),
    responses((status = 200, description = "Every item's sealed key", body = [AlbumItemKey]))
)]
pub async fn keys(
    State(state): State<AppState>,
    user: AuthAccount,
    Path(album): Path<String>,
) -> AppResult<Json<Vec<AlbumItemKey>>> {
    let user_id = trusted_uuid(&user.account_id)?;
    let (id, _) = owned_album(&state, user_id, &album).await?;
    let rows: Vec<(Uuid, String, i32, i32)> = sqlx::query_as(
        "SELECT file_id, kutup_b64(file_key_envelope), key_generation, album_epoch FROM photos_album_items WHERE album_id = $1",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(
                |(file_id, file_key_envelope, key_generation, album_epoch)| AlbumItemKey {
                    file_id: file_id.to_string(),
                    file_key_envelope,
                    key_generation,
                    album_epoch,
                },
            )
            .collect(),
    ))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlbumItemInput {
    pub file_id: String,
    /// The file key of `keyGeneration` (its current one), sealed under the album key.
    pub file_key_envelope: String,
    pub key_generation: i32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddAlbumItems {
    pub items: Vec<AlbumItemInput>,
}

/// `POST /api/v1/photos/albums/{id}/items` — put photos in the album (or re-seal ones
/// already in it): its owner, or a member allowed to add. Each must be one
/// of the caller's own files (it stays in their storage), not in the trash,
/// with its key sealed at its current generation and the album's current
/// epoch.
#[utoipa::path(
    post,
    path = "/api/v1/photos/albums/{id}/items",
    tag = "photos",
    security(("BearerAuth" = [])),
    params(("id" = String, Path, description = "Album id")),
    request_body = AddAlbumItems,
    responses(
        (status = 204, description = "Added"),
        (status = 400, description = "Not your file, or a key not sealed as the album and file are now"),
        (status = 409, description = "A file's key or the album's changed: seal again")
    )
)]
pub async fn add_items(
    State(state): State<AppState>,
    user: AuthAccount,
    Path(album): Path<String>,
    Json(request): Json<AddAlbumItems>,
) -> AppResult<StatusCode> {
    let user_id = trusted_uuid(&user.account_id)?;
    if request.items.is_empty() || request.items.len() > MAX_ADD {
        return Err(AppError::bad_request(
            "add between 1 and 500 photos at a time",
        ));
    }
    let access = album_access(&state, user_id, &album).await?;
    if !access.can_add {
        return Err(AppError::forbidden(
            "this album's owner has not let you add photos",
        ));
    }
    let (album_id, epoch) = (access.id, access.epoch);
    let album_string = album_id.to_string();
    let mut tx = state.pool.begin().await?;
    for item in &request.items {
        let file_id =
            Uuid::parse_str(&item.file_id).map_err(|_| AppError::bad_request("invalid file id"))?;
        let generation: Option<i32> = sqlx::query_scalar(
            "SELECT f.key_generation FROM drive_files f JOIN drive_collections c ON c.id = f.collection_id
             WHERE f.id = $1 AND c.owner_account_id = $2 AND f.deleted_at IS NULL AND c.deleted_at IS NULL
             FOR SHARE OF f",
        )
        .bind(file_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        let generation = generation
            .ok_or_else(|| AppError::bad_request("only your own photos go in your albums"))?;
        if generation != item.key_generation {
            return Err(AppError::conflict("the photo's key changed: seal it again"));
        }
        let generation_u32 = u32::try_from(generation)
            .map_err(|_| AppError::bad_request("invalid key generation"))?;
        let epoch_u32 = u32::try_from(epoch).map_err(|_| AppError::internal("album epoch"))?;
        validate_drive_envelope(
            &item.file_key_envelope,
            DriveEnvelopeContextV1::album_file_key(
                &file_id.to_string(),
                &album_string,
                epoch_u32,
                generation_u32,
            )
            .map_err(|_| AppError::bad_request("invalid Drive envelope"))?,
        )?;
        sqlx::query(
            "INSERT INTO photos_album_items (album_id, file_id, file_key_envelope, key_generation, album_epoch, added_by_account_id)
             VALUES ($1, $2, kutup_unb64($3), $4, $5, $6)
             ON CONFLICT (album_id, file_id) DO UPDATE SET
                 file_key_envelope = EXCLUDED.file_key_envelope,
                 key_generation = EXCLUDED.key_generation,
                 album_epoch = EXCLUDED.album_epoch",
        )
        .bind(album_id)
        .bind(file_id)
        .bind(&item.file_key_envelope)
        .bind(generation)
        .bind(epoch)
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE drive_collections SET updated_at = now() WHERE id = $1")
        .bind(album_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /api/v1/photos/albums/{id}/record` — set the album's cover and photo
/// order: its owner only. The record is sealed under the album's current key
/// and advances the revision by one (the first is 1).
#[utoipa::path(
    put,
    path = "/api/v1/photos/albums/{id}/record",
    tag = "photos",
    security(("BearerAuth" = [])),
    params(("id" = String, Path, description = "Album id")),
    request_body = AlbumRecordWire,
    responses(
        (status = 204, description = "Saved"),
        (status = 400, description = "Not sealed as the album is now"),
        (status = 403, description = "Not the album's owner"),
        (status = 409, description = "The album's key or record changed: reload and seal again")
    )
)]
pub async fn put_record(
    State(state): State<AppState>,
    user: AuthAccount,
    Path(album): Path<String>,
    Json(request): Json<AlbumRecordWire>,
) -> AppResult<StatusCode> {
    let user_id = trusted_uuid(&user.account_id)?;
    let (album_id, _) = owned_album(&state, user_id, &album).await?;
    let mut tx = state.pool.begin().await?;
    // The album's row first, then its record: the order rotation takes.
    let epoch: Option<i32> = sqlx::query_scalar(
        "SELECT key_epoch FROM drive_collections WHERE id = $1 AND deleted_at IS NULL FOR SHARE",
    )
    .bind(album_id)
    .fetch_optional(&mut *tx)
    .await?;
    let epoch = epoch.ok_or_else(|| AppError::not_found("album not found"))?;
    if request.key_epoch != epoch {
        return Err(AppError::conflict("the album's key changed: seal it again"));
    }
    let current: Option<i64> = sqlx::query_scalar(
        "SELECT revision FROM photos_album_records WHERE album_id = $1 FOR UPDATE",
    )
    .bind(album_id)
    .fetch_optional(&mut *tx)
    .await?;
    if request.revision != current.unwrap_or(0).saturating_add(1) {
        return Err(AppError::conflict(
            "the album's record changed: reload and seal again",
        ));
    }
    validate_drive_envelope(
        &request.envelope,
        DriveEnvelopeContextV1::album_record(
            &album_id.to_string(),
            &user_id.to_string(),
            u32::try_from(epoch).map_err(|_| AppError::internal("album epoch"))?,
            u64::try_from(request.revision)
                .map_err(|_| AppError::bad_request("invalid revision"))?,
        )
        .map_err(|_| AppError::bad_request("invalid Drive envelope"))?,
    )?;
    sqlx::query(
        "INSERT INTO photos_album_records (album_id, envelope, revision, key_epoch)
         VALUES ($1, kutup_unb64($2), $3, $4)
         ON CONFLICT (album_id) DO UPDATE SET envelope = EXCLUDED.envelope,
             revision = EXCLUDED.revision, key_epoch = EXCLUDED.key_epoch, updated_at = NOW()",
    )
    .bind(album_id)
    .bind(&request.envelope)
    .bind(request.revision)
    .bind(epoch)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoveAlbumItems {
    pub file_ids: Vec<String>,
}

/// `POST /api/v1/photos/albums/{id}/items/remove` — take photos out of the album (the
/// photos stay where they are): the owner any, a member those they added.
#[utoipa::path(
    post,
    path = "/api/v1/photos/albums/{id}/items/remove",
    tag = "photos",
    security(("BearerAuth" = [])),
    params(("id" = String, Path, description = "Album id")),
    request_body = RemoveAlbumItems,
    responses((status = 204, description = "Removed"))
)]
pub async fn remove_items(
    State(state): State<AppState>,
    user: AuthAccount,
    Path(album): Path<String>,
    Json(request): Json<RemoveAlbumItems>,
) -> AppResult<Response> {
    let user_id = trusted_uuid(&user.account_id)?;
    let access = album_access(&state, user_id, &album).await?;
    let album_id = access.id;
    let ids: Vec<Uuid> = request
        .file_ids
        .iter()
        .map(|id| Uuid::parse_str(id))
        .collect::<Result<_, _>>()
        .map_err(|_| AppError::bad_request("invalid file id"))?;
    // The owner takes out anything; a member what they put in.
    sqlx::query(
        "DELETE FROM photos_album_items WHERE album_id = $1 AND file_id = ANY($2) AND ($3 OR added_by_account_id = $4)",
    )
    .bind(album_id)
    .bind(&ids)
    .bind(access.owner)
    .bind(user_id)
    .execute(&state.pool)
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
