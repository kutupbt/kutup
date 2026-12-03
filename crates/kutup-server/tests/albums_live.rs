//! Live e2e for an album's record (docs/plans/photos-tags-album-details.md,
//! slice 3): its cover and photo order, sealed under the album's key.
//!
//! Only the owner writes it; each write advances the revision by one and is
//! sealed at the album's current key epoch; members read it with the album.
//!
//! Gated on `KUTUP_LIVE_SERVER`:
//!   KUTUP_LIVE_SERVER=http://localhost:3000 \
//!     cargo test -p kutup-server --test albums_live -- --nocapture

mod common;

use common::{bearer, client, ctx, owner_collection_key, register, share, uuid, Folder, User};
use kutup_crypto::album_record::{encode_album_record, AlbumOrder, AlbumRecordV1};
use kutup_crypto::collection_epoch::CollectionEpochStatementV1;
use kutup_crypto::drive_envelope::{self, DriveEnvelopeContextV1, DriveEnvelopePurpose};
use reqwest::blocking::Client;
use reqwest::StatusCode;
use serde_json::{json, Value};

fn create_album(c: &Client, base: &str, owner: &User) -> Folder {
    let id = uuid();
    let mut key = [0u8; 32];
    kutup_crypto::primitives::random(&mut key);
    let r = bearer(c.post(format!("{base}/api/v1/photos/albums")), &owner.token)
        .json(&json!({
            "id": id,
            "ownerKeyEnvelope": owner_collection_key(&key, owner, &id, 1),
            "nameEnvelope": drive_envelope::seal_b64(b"Trip", &key, ctx(DriveEnvelopePurpose::CollectionName, &id, &owner.id)).unwrap(),
            "epochStatement": CollectionEpochStatementV1::create(&id, &owner.id, 1, None, &key, owner.identity.authority_signing_key()).unwrap().encode_b64(),
        }))
        .send()
        .unwrap();
    assert!(r.status().is_success(), "create album: {}", r.status());
    Folder { id, key }
}

fn sealed(
    album: &Folder,
    owner: &User,
    epoch: u32,
    revision: u64,
    record: &AlbumRecordV1,
) -> String {
    drive_envelope::seal_b64(
        &encode_album_record(record).unwrap(),
        &album.key,
        DriveEnvelopeContextV1::album_record(&album.id, &owner.id, epoch, revision).unwrap(),
    )
    .unwrap()
}

fn put(
    c: &Client,
    base: &str,
    who: &User,
    album: &Folder,
    envelope: &str,
    revision: i64,
    epoch: i32,
) -> StatusCode {
    bearer(
        c.put(format!("{base}/api/v1/photos/albums/{}/record", album.id)),
        &who.token,
    )
    .json(&json!({ "envelope": envelope, "revision": revision, "keyEpoch": epoch }))
    .send()
    .unwrap()
    .status()
}

/// The album as `who` lists it.
fn listed(c: &Client, base: &str, who: &User, album: &Folder) -> Value {
    let list: Vec<Value> = bearer(c.get(format!("{base}/api/v1/photos/albums")), &who.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    list.into_iter()
        .find(|a| a["id"] == album.id.as_str())
        .expect("album listed")
}

#[test]
fn an_albums_record_is_its_owners_and_advances_by_one() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = client();
    let owner = register(&c, &base);
    let member = register(&c, &base);
    let album = create_album(&c, &base, &owner);
    assert!(listed(&c, &base, &owner, &album).get("record").is_none());

    let cover = uuid();
    let record = AlbumRecordV1 {
        cover_file_id: Some(cover.clone()),
        order: AlbumOrder::Added,
        ..Default::default()
    };
    // The first is revision 1, at the album's epoch, sealed for exactly that.
    assert_eq!(
        put(
            &c,
            &base,
            &owner,
            &album,
            &sealed(&album, &owner, 1, 2, &record),
            2,
            1
        ),
        StatusCode::CONFLICT
    );
    assert_eq!(
        put(
            &c,
            &base,
            &owner,
            &album,
            &sealed(&album, &owner, 2, 1, &record),
            1,
            2
        ),
        StatusCode::CONFLICT
    );
    assert_eq!(
        put(
            &c,
            &base,
            &owner,
            &album,
            &sealed(&album, &owner, 1, 2, &record),
            1,
            1
        ),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put(
            &c,
            &base,
            &owner,
            &album,
            &sealed(&album, &member, 1, 1, &record),
            1,
            1
        ),
        StatusCode::BAD_REQUEST
    );
    let name = drive_envelope::seal_b64(
        b"Trip",
        &album.key,
        ctx(DriveEnvelopePurpose::CollectionName, &album.id, &owner.id),
    )
    .unwrap();
    assert_eq!(
        put(&c, &base, &owner, &album, &name, 1, 1),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put(
            &c,
            &base,
            &owner,
            &album,
            &sealed(&album, &owner, 1, 1, &record),
            1,
            1
        ),
        StatusCode::NO_CONTENT
    );
    // The same revision again is a conflict: a second device reloads first.
    assert_eq!(
        put(
            &c,
            &base,
            &owner,
            &album,
            &sealed(&album, &owner, 1, 1, &record),
            1,
            1
        ),
        StatusCode::CONFLICT
    );

    // A member reads it with the album, and opens it with the album's key.
    share(&c, &base, &owner, &album, &member, true);
    let seen = listed(&c, &base, &member, &album)["record"].clone();
    assert_eq!(seen["revision"], 1);
    assert_eq!(seen["keyEpoch"], 1);
    let opened = drive_envelope::open_b64(
        seen["envelope"].as_str().unwrap(),
        &album.key,
        DriveEnvelopeContextV1::album_record(&album.id, &owner.id, 1, 1).unwrap(),
    )
    .unwrap();
    let opened = kutup_crypto::album_record::decode_album_record(&opened).unwrap();
    assert_eq!(opened.cover_file_id.as_deref(), Some(cover.as_str()));
    assert_eq!(opened.order, AlbumOrder::Added);
    // Even one allowed to add photos does not set the cover or the order.
    let mine = sealed(&album, &owner, 1, 2, &AlbumRecordV1::default());
    assert_eq!(
        put(&c, &base, &member, &album, &mine, 2, 1),
        StatusCode::FORBIDDEN
    );

    assert_eq!(
        put(&c, &base, &owner, &album, &mine, 2, 1),
        StatusCode::NO_CONTENT
    );
    assert_eq!(listed(&c, &base, &owner, &album)["record"]["revision"], 2);

    // The record goes with its album.
    let r = bearer(
        c.delete(format!("{base}/api/v1/photos/albums/{}", album.id)),
        &owner.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        put(&c, &base, &owner, &album, &mine, 3, 1),
        StatusCode::NOT_FOUND
    );
}
