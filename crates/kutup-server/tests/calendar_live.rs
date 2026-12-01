//! Calendars (docs/plans/calendar.md, E1) against a live server. Needs
//! `KUTUP_LIVE_SERVER` and `KUTUP_LIVE_ADMIN` (`username:password`). The
//! client side is the Rust core, as the browser runs it through WASM.

use reqwest::blocking::Client;
use reqwest::StatusCode;
use serde_json::{json, Value};

use kutup_crypto::calendar::{
    self as cal, CalendarShareEnvelopeV1, EventPartV1, Passphrase, SealedEventV1, SealedMetadataV1,
    SessionKey, UnlockedCalendarKey, FIRST_KEY_GENERATION,
};
use kutup_crypto::calendar_event::{EventFieldsV1, TimeV1};
use kutup_crypto::mail_key::{self, MailKeyEntryV1, MailKeyListV1, DEFAULT_FLAGS};

mod common;
use common::*;

/// The account's address and key, as the browser holds them.
struct Owner {
    user: User,
    address_id: String,
    secret_key: Vec<u8>,
    public_key: Vec<u8>,
}

/// A user with an address key, as the Account app sets one up.
fn owner(c: &Client, base: &str) -> Owner {
    let user = register(c, base);
    let addresses: Value = bearer(c.get(format!("{base}/api/v1/mail/addresses")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    let id = addresses[0]["id"].as_str().unwrap().to_string();
    let address = addresses[0]["address"].as_str().unwrap().to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let key = mail_key::generate_address_key(&address, now).unwrap();
    let envelope = mail_key::seal_address_key(
        &user.master_key,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &user.binding,
        &address,
        &key.secret_key,
    )
    .unwrap();
    let hex32 = |value: String| -> [u8; 32] { hex::decode(value).unwrap().try_into().unwrap() };
    let list = MailKeyListV1 {
        incarnation_id: hex32(user.identity.incarnation_id()),
        authority_key_id: hex32(user.identity.authority_key_id()),
        address: address.clone(),
        sequence: 1,
        previous_hash: None,
        issued_at: "2026-10-21T12:00:00Z".into(),
        keys: vec![MailKeyEntryV1::v4(
            key.fingerprint,
            key.sha256_fingerprint,
            true,
            DEFAULT_FLAGS,
        )],
    }
    .sign(user.identity.authority_signing_key())
    .unwrap();
    let r = bearer(
        c.post(format!("{base}/api/v1/mail/addresses/{id}/keys")),
        &user.token,
    )
    .json(&json!({
        "publicKey": b64(&key.public_key),
        "privateKeyEnvelope": b64(&envelope),
        "keyList": { "data": b64(&list.data), "signature": b64(&list.signature) },
    }))
    .send()
    .unwrap();
    assert!(r.status().is_success(), "add key: {}", r.status());
    Owner {
        user,
        address_id: id,
        secret_key: key.secret_key.to_vec(),
        public_key: key.public_key,
    }
}

/// A new calendar's body, its passphrase and its key as made.
fn new_calendar(owner: &Owner, name: &str) -> (Value, Passphrase, UnlockedCalendarKey) {
    new_calendar_with_id(owner, name, uuid::Uuid::new_v4())
}

/// A new calendar under a chosen id: its share and metadata are bound to it.
fn new_calendar_with_id(
    owner: &Owner,
    name: &str,
    id: uuid::Uuid,
) -> (Value, Passphrase, UnlockedCalendarKey) {
    let passphrase = Passphrase::generate();
    let key = cal::generate_calendar_key(&passphrase, 1_790_000_000).unwrap();
    let share = cal::seal_own_passphrase(
        &passphrase,
        &id.to_string(),
        FIRST_KEY_GENERATION,
        &owner.user.person,
        &owner.user.identity,
    )
    .unwrap();
    let metadata = key
        .unlocked
        .seal_metadata(&id.to_string(), name, "Family", &owner.secret_key)
        .unwrap();
    (
        json!({
            "id": id,
            "publicKey": b64(&key.public_key),
            "lockedSecretKey": b64(&key.locked_secret_key),
            "passphraseShare": share.encode_b64().unwrap(),
            "metadata": SealedMetadataV1::of(&metadata),
        }),
        passphrase,
        key.unlocked,
    )
}

fn fields(uid: &str, start: &str, end: &str, summary: &str) -> EventFieldsV1 {
    EventFieldsV1 {
        uid: uid.into(),
        dtstamp: "2026-10-21T08:00:00Z".into(),
        created: None,
        start: TimeV1::Zoned {
            local: start.into(),
            tzid: "Europe/Istanbul".into(),
        },
        end: Some(TimeV1::Zoned {
            local: end.into(),
            tzid: "Europe/Istanbul".into(),
        }),
        recurrence_id: None,
        rrule: None,
        exdates: Vec::new(),
        organizer: None,
        sequence: 0,
        summary: Some(summary.into()),
        description: None,
        location: None,
        conference: None,
        status: Some("confirmed".into()),
        transp: Some("opaque".into()),
        comment: None,
        other: Vec::new(),
        signed_other: Vec::new(),
        calendar_other: Vec::new(),
        comment_other: Vec::new(),
    }
}

fn seal(fields: &EventFieldsV1, calendar: &UnlockedCalendarKey, author_secret: &[u8]) -> Value {
    let sealed = calendar
        .seal_event(&fields.to_parts().unwrap(), author_secret, None, None)
        .unwrap();
    serde_json::to_value(SealedEventV1::of(&sealed)).unwrap()
}

fn sync(c: &Client, base: &str, owner: &Owner, calendar: &str, changes: Value) -> Vec<Value> {
    let r = bearer(
        c.post(format!(
            "{base}/api/v1/calendar/calendars/{calendar}/events/sync"
        )),
        &owner.user.token,
    )
    .json(&json!({ "addressId": owner.address_id, "changes": changes }))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.json::<Value>().unwrap()["results"]
        .as_array()
        .unwrap()
        .clone()
}

/// Deletes the owner's calendars (their events with them): nothing stays
/// charged after a test (the gate checks every account comes back to zero).
fn drop_calendars(c: &Client, base: &str, owner: &Owner, ids: &[&str]) {
    for id in ids {
        let r = bearer(
            c.delete(format!("{base}/api/v1/calendar/calendars/{id}")),
            &owner.user.token,
        )
        .json(&json!({}))
        .send()
        .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
    }
    assert_eq!(storage(c, base, &owner.user), 0);
}

fn storage(c: &Client, base: &str, user: &User) -> i64 {
    let usage: Value = bearer(c.get(format!("{base}/api/v1/account/storage")), &user.token)
        .send()
        .unwrap()
        .json()
        .unwrap();
    usage["calendar"]["bytes"].as_i64().unwrap()
}

#[test]
fn calendars_and_events() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let ada = owner(&c, &base);
    let eve = owner(&c, &base);

    // A calendar: its key, the passphrase shared with Ada's own account key
    // and signed by it, the name sealed to the calendar.
    let (body, passphrase, key) = new_calendar(&ada, "Ev");
    let r = bearer(
        c.post(format!("{base}/api/v1/calendar/calendars")),
        &ada.user.token,
    )
    .json(&body)
    .send()
    .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::CREATED,
        "{}",
        r.text().unwrap_or_default()
    );
    let created: Value = r.json().unwrap();
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["permissions"], 127);
    // The member's colour and display are its sealed settings record, not
    // the server's (docs/plans/account-records.md).
    assert!(created.get("color").is_none() && created.get("revision").is_none());
    assert_eq!(
        decode(created["publicKey"].as_str().unwrap()),
        key.public_key()
    );

    // What the server hands back opens: the passphrase, the key, the name.
    assert_eq!(created["keyGeneration"], 1);
    assert_eq!(created["ownerAccountId"], ada.user.id.as_str());
    let opened = cal::open_own_passphrase(
        &CalendarShareEnvelopeV1::decode_b64(created["passphraseShare"].as_str().unwrap()).unwrap(),
        &id,
        FIRST_KEY_GENERATION,
        &ada.user.person,
        &ada.user.identity,
    )
    .unwrap();
    assert_eq!(opened.as_str(), passphrase.as_str());
    let unlocked = cal::unlock_calendar_key(
        &decode(created["lockedSecretKey"].as_str().unwrap()),
        &opened,
    )
    .unwrap();
    let metadata: SealedMetadataV1 = serde_json::from_value(created["metadata"].clone()).unwrap();
    let (metadata, verified) = unlocked
        .open_metadata(&metadata.to_sealed().unwrap(), &id, &[&ada.public_key])
        .unwrap();
    assert_eq!(unlocked.fingerprint(), key.fingerprint());
    assert!(verified);
    assert_eq!(metadata.name, "Ev");
    let charged = storage(&c, &base, &ada.user);
    assert!(charged > 0);

    // No head scope lists calendars by id any more: the account's settings
    // records (`calendarSettings`) stand for them, under hashed ids.
    let r = bearer(
        c.get(format!("{base}/api/v1/account/index/calendars")),
        &ada.user.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // A second calendar with the same id (its share bound to that id, so
    // only the id clashes): refused.
    let (again, _, _) = new_calendar_with_id(&ada, "Again", id.parse().unwrap());
    let r = bearer(
        c.post(format!("{base}/api/v1/calendar/calendars")),
        &ada.user.token,
    )
    .json(&again)
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_eq!(r.json::<Value>().unwrap()["code"], "calendarExists");

    // Refused calendars: Eve's own share, a share of another calendar of
    // Ada's, a share to Eve signed by Ada, a locked key that isn't the
    // calendar's.
    let (mut bad, _, _) = new_calendar(&ada, "Bad");
    let (other, _, _) = new_calendar(&eve, "Other");
    bad["passphraseShare"] = other["passphraseShare"].clone();
    assert_status(
        &c,
        &base,
        &ada.user,
        "POST",
        "/api/v1/calendar/calendars",
        &bad,
        StatusCode::BAD_REQUEST,
    );
    let (mut bad, _, _) = new_calendar(&ada, "Bad");
    let (elsewhere, _, _) = new_calendar(&ada, "Elsewhere");
    bad["passphraseShare"] = elsewhere["passphraseShare"].clone();
    assert_status(
        &c,
        &base,
        &ada.user,
        "POST",
        "/api/v1/calendar/calendars",
        &bad,
        StatusCode::BAD_REQUEST,
    );
    let (mut bad, _, _) = new_calendar(&ada, "Bad");
    let eve_incarnation = eve.user.identity.incarnation_id();
    let to_eve = cal::seal_passphrase(
        &Passphrase::generate(),
        bad["id"].as_str().unwrap(),
        FIRST_KEY_GENERATION,
        &ada.user.person,
        &ada.user.identity,
        &cal::CalendarMember {
            account: &eve.user.person,
            incarnation_id: &eve_incarnation,
            xwing_public_key: &eve.user.identity.drive_xwing_public_key(),
        },
    )
    .unwrap();
    bad["passphraseShare"] = json!(to_eve.encode_b64().unwrap());
    assert_status(
        &c,
        &base,
        &ada.user,
        "POST",
        "/api/v1/calendar/calendars",
        &bad,
        StatusCode::BAD_REQUEST,
    );
    let (mut bad, _, _) = new_calendar(&ada, "Bad");
    bad["lockedSecretKey"] = other["lockedSecretKey"].clone();
    assert_status(
        &c,
        &base,
        &ada.user,
        "POST",
        "/api/v1/calendar/calendars",
        &bad,
        StatusCode::BAD_REQUEST,
    );

    // An event: the server reads its times from the signed part only.
    let uid = format!("{}@kutup.test", uuid::Uuid::new_v4());
    let first = fields(&uid, "2026-10-29T09:30:00", "2026-10-29T11:00:00", "Lunch");
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "create": { "id": uuid::Uuid::new_v4().to_string(), "event": seal(&first, &key, &ada.secret_key) } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let event = &results[0]["event"];
    let event_id = event["id"].as_str().unwrap().to_owned();
    assert_eq!(event["startUtc"], "2026-10-29T06:30:00Z");
    assert_eq!(event["endUtc"], "2026-10-29T08:00:00Z");
    assert_eq!(event["fullDay"], false);

    // In its window, and opened by the calendar's key.
    let page: Value = bearer(
        c.get(format!(
            "{base}/api/v1/calendar/calendars/{id}/events?start=2026-10-26T00:00:00Z&end=2026-11-02T00:00:00Z"
        )),
        &ada.user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(page["events"].as_array().unwrap().len(), 1, "{page}");
    let stored: SealedEventV1 = serde_json::from_value(page["events"][0]["event"].clone()).unwrap();
    let opened = unlocked
        .open_event(&stored.to_event().unwrap(), &[&ada.public_key])
        .unwrap();
    assert!(opened.verified);
    assert_eq!(EventFieldsV1::of(&opened.parts), first);
    let outside: Value = bearer(
        c.get(format!(
            "{base}/api/v1/calendar/calendars/{id}/events?start=2026-11-02T00:00:00Z&end=2026-11-09T00:00:00Z"
        )),
        &ada.user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(outside["events"].as_array().unwrap().len(), 0);

    // Refused events, each alone in one sync: signed by someone else, a key
    // packet not to the calendar, a repeating one (E2), the same UID again.
    let by_eve = seal(
        &fields(
            "e1@kutup.test",
            "2026-10-30T09:00:00",
            "2026-10-30T10:00:00",
            "x",
        ),
        &key,
        &eve.secret_key,
    );
    let mut elsewhere: SealedEventV1 = serde_json::from_value(seal(
        &fields(
            "e2@kutup.test",
            "2026-10-30T09:00:00",
            "2026-10-30T10:00:00",
            "x",
        ),
        &key,
        &ada.secret_key,
    ))
    .unwrap();
    elsewhere.shared_key_packet =
        b64(&cal::testing::key_packet_to(&SessionKey::generate(), &eve.public_key).unwrap());
    let mut repeating = fields(
        "e3@kutup.test",
        // After the paging window below, so its pages hold the two events.
        "2026-12-04T09:00:00",
        "2026-12-04T10:00:00",
        "x",
    );
    repeating.rrule = Some("FREQ=WEEKLY".into());
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([
            { "create": { "id": uuid::Uuid::new_v4().to_string(), "event": by_eve } },
            { "create": { "id": uuid::Uuid::new_v4().to_string(), "event": elsewhere } },
            { "create": { "id": uuid::Uuid::new_v4().to_string(), "event": seal(&repeating, &key, &ada.secret_key) } },
            { "create": { "id": uuid::Uuid::new_v4().to_string(), "event": seal(&first, &key, &ada.secret_key) } },
        ]),
    );
    let statuses: Vec<_> = results
        .iter()
        .map(|r| r["status"].as_u64().unwrap())
        .collect();
    // A weekly event is taken now (E2); the others are refused.
    assert_eq!(statuses, [400, 400, 200, 409], "{results:?}");
    assert_eq!(results[3]["code"], "uidTaken");
    // A signed part changed after signing: refused.
    let mut moved: SealedEventV1 = serde_json::from_value(seal(
        &fields(
            "e4@kutup.test",
            "2026-10-30T09:00:00",
            "2026-10-30T10:00:00",
            "x",
        ),
        &key,
        &ada.secret_key,
    ))
    .unwrap();
    let text = String::from_utf8(decode(&moved.shared_signed.data))
        .unwrap()
        .replace("20261030T090000", "20261031T090000");
    moved.shared_signed = EventPartV1 {
        data: b64(text.as_bytes()),
        signature: moved.shared_signed.signature,
    };
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "create": { "id": uuid::Uuid::new_v4().to_string(), "event": moved } }]),
    );
    assert_eq!(results[0]["status"], 400);

    // Changed: the same UID, new times read again.
    let later = fields(
        &uid,
        "2026-10-29T12:00:00",
        "2026-10-29T13:00:00",
        "Late lunch",
    );
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "update": { "id": event_id, "baseRevision": 1, "event": seal(&later, &key, &ada.secret_key) } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    assert_eq!(results[0]["event"]["startUtc"], "2026-10-29T09:00:00Z");
    assert_eq!(results[0]["event"]["revision"], 2);
    // From a version no longer stored (a replay, or another device saved
    // first): refused, nothing changed.
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "update": { "id": event_id, "baseRevision": 1, "event": seal(&later, &key, &ada.secret_key) } }]),
    );
    assert_eq!(
        (results[0]["status"].as_u64(), results[0]["code"].as_str()),
        (Some(409), Some("revisionConflict")),
        "{results:?}"
    );
    // A SEQUENCE lower than the stored one: refused.
    let mut ahead = later.clone();
    ahead.sequence = 2;
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "update": { "id": event_id, "baseRevision": 2, "event": seal(&ahead, &key, &ada.secret_key) } }]),
    );
    assert_eq!(results[0]["event"]["revision"], 3, "{results:?}");
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "update": { "id": event_id, "baseRevision": 3, "event": seal(&later, &key, &ada.secret_key) } }]),
    );
    assert_eq!(
        (results[0]["status"].as_u64(), results[0]["code"].as_str()),
        (Some(409), Some("sequenceBehind")),
        "{results:?}"
    );

    // Pages: the cursor is the last event's (start, id), held by the client.
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "create": { "id": uuid::Uuid::new_v4().to_string(), "event": seal(&fields("paged@kutup.test", "2026-10-30T09:00:00", "2026-10-30T10:00:00", "Paged"), &key, &ada.secret_key) } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let window = "start=2026-10-26T00:00:00Z&end=2026-11-02T00:00:00Z";
    let page = |query: &str| -> Value {
        bearer(
            c.get(format!(
                "{base}/api/v1/calendar/calendars/{id}/events?{window}&limit=1{query}"
            )),
            &ada.user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap()
    };
    let one = page("");
    assert_eq!(one["events"].as_array().unwrap().len(), 1, "{one}");
    assert_eq!(one["events"][0]["id"], event_id, "{one}");
    let next = &one["next"];
    let two = page(&format!(
        "&afterStart={}&afterId={}",
        next["afterStart"].as_str().unwrap().replace('+', "%2B"),
        next["afterId"].as_str().unwrap()
    ));
    assert_eq!(two["events"].as_array().unwrap().len(), 1, "{two}");
    assert_ne!(two["events"][0]["id"], event_id, "{two}");
    assert!(two["next"].is_null(), "the last page: {two}");
    // Half a cursor: refused.
    let r = bearer(
        c.get(format!(
            "{base}/api/v1/calendar/calendars/{id}/events?{window}&afterId={event_id}"
        )),
        &ada.user.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let other_uid = fields(
        "other@kutup.test",
        "2026-10-29T12:00:00",
        "2026-10-29T13:00:00",
        "x",
    );
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "update": { "id": event_id, "baseRevision": 3, "event": seal(&other_uid, &key, &ada.secret_key) } }]),
    );
    assert_eq!(results[0]["status"], 400, "an event keeps its UID");

    // Strangers see nothing; a sync over the batch is refused.
    let r = bearer(
        c.get(format!(
            "{base}/api/v1/calendar/calendars/{id}/events/{event_id}"
        )),
        &eve.user.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = bearer(
        c.post(format!("{base}/api/v1/calendar/calendars/{id}/events/sync")),
        &eve.user.token,
    )
    .json(&json!({ "addressId": eve.address_id, "changes": [{ "delete": { "id": event_id, "baseRevision": 3 } }] }))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let eleven: Vec<Value> = (0..11)
        .map(|_| json!({ "delete": { "id": event_id, "baseRevision": 3 } }))
        .collect();
    let r = bearer(
        c.post(format!("{base}/api/v1/calendar/calendars/{id}/events/sync")),
        &ada.user.token,
    )
    .json(&json!({ "addressId": ada.address_id, "changes": eleven }))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // The member's own colour is not the server's to keep: refused.
    let r = bearer(
        c.put(format!("{base}/api/v1/calendar/calendars/{id}")),
        &ada.user.token,
    )
    .json(&json!({ "color": "#00aa55" }))
    .send()
    .unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());

    // A delete from an older revision: refused, the event kept.
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "delete": { "id": event_id, "baseRevision": 2 } }]),
    );
    assert_eq!(results[0]["code"], "revisionConflict", "{results:?}");
    // Deleted with its events; the storage goes back.
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "delete": { "id": event_id, "baseRevision": 3 } }]),
    );
    assert_eq!(results[0]["status"], 200);
    let r = bearer(
        c.delete(format!("{base}/api/v1/calendar/calendars/{id}")),
        &eve.user.token,
    )
    .json(&json!({}))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = bearer(
        c.delete(format!("{base}/api/v1/calendar/calendars/{id}")),
        &ada.user.token,
    )
    .json(&json!({}))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(storage(&c, &base, &ada.user), 0);
    let listed: Value = bearer(
        c.get(format!("{base}/api/v1/calendar/calendars")),
        &ada.user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    assert_eq!(listed["calendars"].as_array().unwrap().len(), 0);
}

/// The calendar limit is the administrators' (`calendarsPerAccount`).
/// A calendar of Ada's, made through the API: its id and key.
fn made_calendar(c: &Client, base: &str, ada: &Owner, name: &str) -> (String, UnlockedCalendarKey) {
    let (body, _, key) = new_calendar(ada, name);
    let r = bearer(
        c.post(format!("{base}/api/v1/calendar/calendars")),
        &ada.user.token,
    )
    .json(&body)
    .send()
    .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::CREATED,
        "{}",
        r.text().unwrap_or_default()
    );
    let created: Value = r.json().unwrap();
    (created["id"].as_str().unwrap().to_owned(), key)
}

fn create(event: Value) -> Value {
    json!({ "create": { "id": uuid::Uuid::new_v4().to_string(), "event": event } })
}

fn berlin(local: &str) -> TimeV1 {
    TimeV1::Zoned {
        local: local.into(),
        tzid: "Europe/Berlin".into(),
    }
}

/// Repeating events on the server (docs/plans/calendar.md, E2b): the range
/// end of a series across a DST change, the window of an endless one, the
/// COUNT setting, the calendar part's EXDATEs held to the series, changed
/// occurrences held to their series, and creates that land once however
/// often they are sent.
#[test]
fn repeating_events() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let ada = owner(&c, &base);
    let (id, key) = made_calendar(&c, &base, &ada, "Tekrar");
    let window = |start: &str, end: &str| -> Vec<String> {
        let page: Value = bearer(
            c.get(format!(
                "{base}/api/v1/calendar/calendars/{id}/events?start={start}&end={end}"
            )),
            &ada.user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["uid"].as_str().unwrap().to_owned())
            .collect()
    };
    let sealed = |fields: &EventFieldsV1| seal(fields, &key, &ada.secret_key);

    // Mondays at 09:00 in Berlin, five times, across the end of summer time
    // (25 October): the last ends 16 November 10:00 CET, 09:00 UTC.
    let mut weekly = fields(
        "weekly@kutup.test",
        "2026-10-19T09:00:00",
        "2026-10-19T10:00:00",
        "Weekly",
    );
    weekly.start = berlin("2026-10-19T09:00:00");
    weekly.end = Some(berlin("2026-10-19T10:00:00"));
    weekly.rrule = Some("FREQ=WEEKLY;COUNT=5".into());
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&weekly))]));
    assert_eq!(results[0]["status"], 200, "{results:?}");
    assert_eq!(results[0]["event"]["rangeEndUtc"], "2026-11-16T09:00:00Z");
    assert!(window("2026-11-16T00:00:00Z", "2026-11-17T00:00:00Z")
        .contains(&"weekly@kutup.test".to_owned()));
    assert!(!window("2026-11-17T00:00:00Z", "2026-11-30T00:00:00Z")
        .contains(&"weekly@kutup.test".to_owned()));

    // Without end: no range end, in every later window.
    let mut daily = fields(
        "daily@kutup.test",
        "2026-10-20T09:00:00",
        "2026-10-20T09:30:00",
        "Daily",
    );
    daily.rrule = Some("FREQ=DAILY".into());
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&daily))]));
    assert_eq!(results[0]["status"], 200, "{results:?}");
    assert!(results[0]["event"]["rangeEndUtc"].is_null());
    assert!(window("2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z")
        .contains(&"daily@kutup.test".to_owned()));

    // A COUNT past the site's (49 by default).
    let mut long = fields(
        "long@kutup.test",
        "2026-10-20T09:00:00",
        "2026-10-20T09:30:00",
        "Long",
    );
    long.rrule = Some("FREQ=DAILY;COUNT=50".into());
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&long))]));
    assert_eq!(
        (results[0]["status"].as_u64(), results[0]["code"].as_str()),
        (Some(400), Some("countTooLarge"))
    );

    // This calendar's own EXDATE: an occurrence of the series (the last
    // one, so the range ends a week earlier), never another time.
    let mut own = weekly.clone();
    own.uid = "own@kutup.test".into();
    let mut parts = own.to_parts().unwrap();
    parts.calendar_signed.exdates = vec![berlin("2026-11-16T09:00:00").to_time().unwrap()];
    let removed = key.seal_event(&parts, &ada.secret_key, None, None).unwrap();
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([create(
            serde_json::to_value(SealedEventV1::of(&removed)).unwrap()
        )]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    assert_eq!(results[0]["event"]["rangeEndUtc"], "2026-11-09T09:00:00Z");
    let mut off = weekly.clone();
    off.uid = "off@kutup.test".into();
    let mut parts = off.to_parts().unwrap();
    // A Tuesday: no occurrence there.
    parts.calendar_signed.exdates = vec![berlin("2026-10-20T09:00:00").to_time().unwrap()];
    let wrong = key.seal_event(&parts, &ada.secret_key, None, None).unwrap();
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([create(
            serde_json::to_value(SealedEventV1::of(&wrong)).unwrap()
        )]),
    );
    assert_eq!(
        (results[0]["status"].as_u64(), results[0]["code"].as_str()),
        (Some(400), Some("exdateNotAnOccurrence")),
        "{results:?}"
    );

    // A changed occurrence: one of its series' (26 October, in summer time
    // no longer), not another time, not without its series.
    let child = |uid: &str, at: &str| {
        let mut f = fields(uid, "2026-10-26T11:00:00", "2026-10-26T12:00:00", "Moved");
        f.start = berlin("2026-10-26T11:00:00");
        f.end = Some(berlin("2026-10-26T12:00:00"));
        f.recurrence_id = Some(berlin(at));
        sealed(&f)
    };
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([
            create(child("weekly@kutup.test", "2026-10-26T09:00:00")),
            create(child("weekly@kutup.test", "2026-10-27T09:00:00")),
            create(child("nobody@kutup.test", "2026-10-26T09:00:00")),
        ]),
    );
    let outcome: Vec<_> = results
        .iter()
        .map(|r| {
            (
                r["status"].as_u64().unwrap(),
                r["code"].as_str().map(str::to_owned),
            )
        })
        .collect();
    assert_eq!(
        outcome,
        [
            (200, None),
            (400, Some("notAnOccurrence".into())),
            (400, Some("parentMissing".into()))
        ],
        "{results:?}"
    );

    // "This and following" from 2 November, Proton's three changes, each
    // landing once however often it is sent: cut the series to two, then
    // the new series from the 2nd (its own UID).
    let stored: Value = bearer(
        c.get(format!("{base}/api/v1/calendar/calendars/{id}/events?start=2026-10-19T00:00:00Z&end=2026-10-20T00:00:00Z")),
        &ada.user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let parent = stored["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["uid"] == "weekly@kutup.test" && e["event"].is_object())
        .unwrap()
        .clone();
    let mut cut = weekly.clone();
    cut.rrule = Some("FREQ=WEEKLY;COUNT=2".into());
    cut.sequence = 1;
    let cut_change = json!({ "update": {
        "id": parent["id"], "baseRevision": parent["revision"], "event": sealed(&cut),
    } });
    let mut following = weekly.clone();
    following.uid = "weekly_R20261102T090000@kutup.test".into();
    following.start = berlin("2026-11-02T09:00:00");
    following.end = Some(berlin("2026-11-02T10:00:00"));
    following.rrule = Some("FREQ=WEEKLY;COUNT=3".into());
    let new_series = json!({ "create": {
        "id": uuid::Uuid::new_v4().to_string(), "event": sealed(&following),
    } });
    for round in 0..2 {
        let results = sync(
            &c,
            &base,
            &ada,
            &id,
            json!([cut_change.clone(), new_series.clone()]),
        );
        if round == 0 {
            assert_eq!(results[0]["status"], 200, "{results:?}");
            assert_eq!(results[0]["event"]["rangeEndUtc"], "2026-10-26T09:00:00Z");
        } else {
            // Sent again: the cut is a conflict the app reads as done.
            assert_eq!(results[0]["code"], "revisionConflict", "{results:?}");
        }
        assert_eq!(results[1]["status"], 200, "{results:?}");
    }
    let november = window("2026-11-02T00:00:00Z", "2026-11-30T00:00:00Z");
    assert_eq!(
        november
            .iter()
            .filter(|uid| uid.contains("_R20261102"))
            .count(),
        1,
        "one new series however often it was sent: {november:?}"
    );

    let events = |start: &str, end: &str| -> Vec<Value> {
        let page: Value = bearer(
            c.get(format!(
                "{base}/api/v1/calendar/calendars/{id}/events?start={start}&end={end}"
            )),
            &ada.user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        page["events"].as_array().unwrap().clone()
    };
    // An event by its UID and start (a series and its changes share one).
    let one = |uid: &str, start_utc: &str| -> Value {
        events("2026-10-19T00:00:00Z", "2026-11-30T00:00:00Z")
            .into_iter()
            .find(|e| e["uid"] == uid && e["startUtc"] == start_utc)
            .unwrap_or_else(|| panic!("{uid} at {start_utc}"))
    };
    let status = |results: &[Value]| {
        (
            results[0]["status"].as_u64(),
            results[0]["code"].as_str().map(str::to_owned),
        )
    };

    // A changed occurrence is not behind its series' SEQUENCE (the cut made
    // it 1).
    let mut behind = fields(
        "weekly@kutup.test",
        "2026-10-19T12:00:00",
        "2026-10-19T13:00:00",
        "Behind",
    );
    behind.start = berlin("2026-10-19T12:00:00");
    behind.end = Some(berlin("2026-10-19T13:00:00"));
    behind.recurrence_id = Some(berlin("2026-10-19T09:00:00"));
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&behind))]));
    assert_eq!(
        status(&results),
        (Some(409), Some("sequenceBehind".into())),
        "{results:?}"
    );
    behind.sequence = 1;
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&behind))]));
    assert_eq!(results[0]["status"], 200, "{results:?}");

    // A series never turns into a changed occurrence.
    let series = one("weekly_R20261102T090000@kutup.test", "2026-11-02T08:00:00Z");
    let mut turned = following.clone();
    turned.recurrence_id = Some(berlin("2026-11-02T09:00:00"));
    turned.rrule = None;
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "update": {
            "id": series["id"], "baseRevision": series["revision"], "event": sealed(&turned),
        } }]),
    );
    assert_eq!(
        status(&results),
        (Some(400), Some("recurrenceIdChanged".into())),
        "{results:?}"
    );

    // Its series deleted, a changed occurrence stays a single event that
    // can still be changed.
    let parent = one("weekly@kutup.test", "2026-10-19T07:00:00Z");
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "delete": { "id": parent["id"], "baseRevision": parent["revision"] } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let orphan = one("weekly@kutup.test", "2026-10-19T10:00:00Z");
    let mut changed = behind.clone();
    changed.summary = Some("Still here".into());
    changed.sequence = 2;
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "update": {
            "id": orphan["id"], "baseRevision": orphan["revision"], "event": sealed(&changed),
        } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");

    // An id another calendar's event has is taken, and that event isn't
    // read for it.
    let (other, other_key) = made_calendar(&c, &base, &ada, "İkinci");
    let elsewhere = fields(
        "elsewhere@kutup.test",
        "2026-12-01T09:00:00",
        "2026-12-01T10:00:00",
        "x",
    );
    let results = sync(
        &c,
        &base,
        &ada,
        &other,
        json!([{ "create": {
            "id": series["id"], "event": seal(&elsewhere, &other_key, &ada.secret_key),
        } }]),
    );
    assert_eq!(
        status(&results),
        (Some(409), Some("eventIdTaken".into())),
        "{results:?}"
    );

    // A series whose last occurrence has no length, at a window's start:
    // in that window.
    let mut zero = fields(
        "zero@kutup.test",
        "2026-12-01T09:00:00",
        "2026-12-01T09:00:00",
        "Zero",
    );
    zero.rrule = Some("FREQ=DAILY;COUNT=2".into());
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&zero))]));
    assert_eq!(
        results[0]["event"]["rangeEndUtc"], "2026-12-02T06:00:00Z",
        "{results:?}"
    );
    assert!(window("2026-12-02T06:00:00Z", "2026-12-02T07:00:00Z")
        .contains(&"zero@kutup.test".to_owned()));
    drop_calendars(&c, &base, &ada, &[&id, &other]);
}

/// A series' changed occurrences (Proton's single edits): listed by the
/// series' UID wherever they are, in the window of the occurrence they
/// replace even when moved out of it, and the series' alarms skip that
/// occurrence until the change is deleted.
#[test]
fn changed_occurrences() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let ada = owner(&c, &base);
    let (id, key) = made_calendar(&c, &base, &ada, "Değişen");
    let sealed = |fields: &EventFieldsV1| seal(fields, &key, &ada.secret_key);
    let get = |path: &str| -> Value {
        let r = bearer(c.get(format!("{base}{path}")), &ada.user.token)
            .send()
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.json().unwrap()
    };

    // Mondays at 09:00 in Berlin from 4 January 2027 (08:00Z), no end.
    let mut weekly = fields(
        "changed@kutup.test",
        "2027-01-04T09:00:00",
        "2027-01-04T10:00:00",
        "Weekly",
    );
    weekly.start = berlin("2027-01-04T09:00:00");
    weekly.end = Some(berlin("2027-01-04T10:00:00"));
    weekly.rrule = Some("FREQ=WEEKLY".into());
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&weekly))]));
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let series_id = results[0]["event"]["id"].as_str().unwrap().to_owned();
    let series_alarms = || -> Vec<String> {
        get("/api/v1/calendar/alarms?start=2027-01-01T00:00:00Z&end=2027-02-01T00:00:00Z")["alarms"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["eventId"] == series_id.as_str())
            .map(|a| a["occurrenceStart"].as_str().unwrap().to_owned())
            .collect()
    };
    // The defaults (device and email) remind of the first.
    assert_eq!(
        series_alarms(),
        ["2027-01-04T08:00:00Z", "2027-01-04T08:00:00Z"]
    );

    // The first occurrence moved to March: the series reminds of the second.
    let mut moved = weekly.clone();
    moved.rrule = None;
    moved.start = berlin("2027-03-10T15:00:00");
    moved.end = Some(berlin("2027-03-10T16:00:00"));
    moved.recurrence_id = Some(berlin("2027-01-04T09:00:00"));
    moved.summary = Some("Moved".into());
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&moved))]));
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let child = results[0]["event"].clone();
    assert_eq!(
        series_alarms(),
        ["2027-01-11T08:00:00Z", "2027-01-11T08:00:00Z"]
    );

    // The window of 4 January lists the change too (its client hides the
    // series' occurrence there); one in February doesn't.
    let uids_at = |start: &str, end: &str| -> Vec<String> {
        get(&format!(
            "/api/v1/calendar/calendars/{id}/events?start={start}&end={end}"
        ))["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let child_id = child["id"].as_str().unwrap().to_owned();
    assert!(uids_at("2027-01-04T00:00:00Z", "2027-01-05T00:00:00Z").contains(&child_id));
    assert!(!uids_at("2027-02-01T00:00:00Z", "2027-02-02T00:00:00Z").contains(&child_id));

    // By the UID: the series and its change, oldest start first; another
    // UID, nothing.
    let listed = get(&format!(
        "/api/v1/calendar/calendars/{id}/events/by-uid?uid=changed%40kutup.test"
    ));
    let ids: Vec<&str> = listed["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [series_id.as_str(), child_id.as_str()]);
    assert!(listed["next"].is_null());
    let none = get(&format!(
        "/api/v1/calendar/calendars/{id}/events/by-uid?uid=nobody%40kutup.test"
    ));
    assert!(none["events"].as_array().unwrap().is_empty());
    let r = bearer(
        c.get(format!(
            "{base}/api/v1/calendar/calendars/{id}/events/by-uid?uid="
        )),
        &ada.user.token,
    )
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // The change deleted: the series reminds of the first again.
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "delete": { "id": child_id, "baseRevision": child["revision"] } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    assert_eq!(
        series_alarms(),
        ["2027-01-04T08:00:00Z", "2027-01-04T08:00:00Z"]
    );
    drop_calendars(&c, &base, &ada, &[&id]);
}

/// Reminders (docs/plans/calendar.md, E2 §4): a member's own or their
/// calendar's defaults, the alarms the server keeps for them (and moves
/// with the event, the defaults and the zone), the browsers that take
/// reminder pushes, and the job firing a due alarm then moving it on.
/// Waits up to two minutes for `done` (a job's work), checking every two
/// seconds.
fn eventually(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "never: {what}");
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
}

#[test]
fn reminders_and_alarms() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let ada = owner(&c, &base);
    let (id, key) = made_calendar(&c, &base, &ada, "Hatırlat");
    let sealed = |fields: &EventFieldsV1| seal(fields, &key, &ada.secret_key);
    let alarms = |start: &str, end: &str| -> Vec<Value> {
        let page: Value = bearer(
            c.get(format!(
                "{base}/api/v1/calendar/alarms?start={start}&end={end}"
            )),
            &ada.user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        page["alarms"].as_array().unwrap().clone()
    };

    // The defaults (15 minutes before, device and email) for a timed event:
    // 29 October 2027 09:00 Istanbul is 06:00Z, so both fire at 05:45Z.
    let timed = fields(
        "timed@kutup.test",
        "2027-10-29T09:00:00",
        "2027-10-29T10:00:00",
        "Timed",
    );
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&timed))]));
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let event_id = results[0]["event"]["id"].as_str().unwrap().to_owned();
    let found = alarms("2027-10-29T00:00:00Z", "2027-10-30T00:00:00Z");
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found
        .iter()
        .all(|a| a["fireAt"] == "2027-10-29T05:45:00Z" && a["eventId"] == event_id.as_str()));

    // Its own: one, an hour before; out-of-bounds or after a timed start refused.
    let update = |reminders: Value, revision: i64| {
        sync(
            &c,
            &base,
            &ada,
            &id,
            json!([{ "update": {
                "id": event_id, "baseRevision": revision, "event": sealed(&timed), "reminders": reminders,
            } }]),
        )
    };
    let results = update(json!([{ "type": "email", "trigger": "PT15M" }]), 1);
    assert_eq!(results[0]["code"], "invalidReminders", "{results:?}");
    let results = update(json!([{ "type": "device", "trigger": "-PT1H" }]), 1);
    assert_eq!(results[0]["status"], 200, "{results:?}");
    // The event shows the caller's own list.
    assert_eq!(
        results[0]["event"]["reminders"],
        json!([{ "type": "device", "trigger": "-PT1H" }])
    );
    let found = alarms("2027-10-29T00:00:00Z", "2027-10-30T00:00:00Z");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["fireAt"], "2027-10-29T05:00:00Z");
    assert_eq!(found[0]["action"], "device");
    // Back to the defaults (null).
    let results = update(Value::Null, 2);
    assert_eq!(results[0]["status"], 200, "{results:?}");
    assert!(
        results[0]["event"]["reminders"].is_null(),
        "back to the defaults"
    );
    assert_eq!(
        alarms("2027-10-29T00:00:00Z", "2027-10-30T00:00:00Z").len(),
        2
    );

    // An all-day event fires in the account's zone: 15 hours before
    // midnight, UTC until a zone is set, then Istanbul's.
    let mut day = fields(
        "day@kutup.test",
        "2027-11-05T00:00:00",
        "2027-11-06T00:00:00",
        "Day",
    );
    day.start = TimeV1::Date("2027-11-05".into());
    day.end = Some(TimeV1::Date("2027-11-06".into()));
    let results = sync(&c, &base, &ada, &id, json!([create(sealed(&day))]));
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let at = |start: &str| {
        alarms(start, "2027-11-06T00:00:00Z")
            .iter()
            .filter(|a| a["occurrenceStart"] == "2027-11-05T00:00:00Z")
            .map(|a| a["fireAt"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        at("2027-11-04T00:00:00Z"),
        ["2027-11-04T09:00:00Z", "2027-11-04T09:00:00Z"]
    );
    let r = bearer(
        c.put(format!("{base}/api/v1/calendar/settings")),
        &ada.user.token,
    )
    .json(&json!({ "zone": "Mars/Olympus" }))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r.json::<Value>().unwrap()["code"], "unknownZone");
    let r = bearer(
        c.put(format!("{base}/api/v1/calendar/settings")),
        &ada.user.token,
    )
    .json(&json!({ "zone": "Europe/Istanbul" }))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // The reminder job recomputes them (within a tick or two).
    eventually("all-day alarms in Istanbul", || {
        at("2027-11-04T00:00:00Z") == ["2027-11-04T06:00:00Z", "2027-11-04T06:00:00Z"]
    });

    // The member's defaults, for every event of the calendar.
    let listed: Value = bearer(
        c.get(format!("{base}/api/v1/calendar/calendars")),
        &ada.user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let mine = listed["calendars"]
        .as_array()
        .unwrap()
        .iter()
        .find(|cal| cal["id"] == id.as_str())
        .unwrap()
        .clone();
    assert_eq!(mine["defaultReminders"]["timed"][0]["trigger"], "-PT15M");
    let r = bearer(
        c.put(format!("{base}/api/v1/calendar/calendars/{id}")),
        &ada.user.token,
    )
    .json(&json!({
        "defaultReminders": {
            "timed": [{ "type": "email", "trigger": "-P1D" }],
            "allDay": [{ "type": "device", "trigger": "PT9H" }],
        },
    }))
    .send()
    .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "{}",
        r.text().unwrap_or_default()
    );
    eventually("the new defaults' alarms", || {
        let found = alarms("2027-10-28T00:00:00Z", "2027-10-30T00:00:00Z");
        // All-day: PT9H, 09:00 Istanbul on the day.
        found.len() == 1
            && found[0]["fireAt"] == "2027-10-28T06:00:00Z"
            && at("2027-11-04T00:00:00Z") == ["2027-11-05T06:00:00Z"]
    });

    // A browser's subscription: Chat's push services only, real keys only
    // (404 where this server has Web Push off).
    let browser = p256::SecretKey::random(&mut kutup_crypto::primitives::Rng);
    let p256dh = {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            browser.public_key().to_encoded_point(false).as_bytes(),
        )
    };
    let subscribe = |endpoint: &str, p256dh: &str| {
        bearer(
            c.put(format!("{base}/api/v1/calendar/push-subscription")),
            &ada.user.token,
        )
        .json(&json!({ "endpoint": endpoint, "p256dh": p256dh, "auth": "AAAAAAAAAAAAAAAAAAAAAA" }))
        .send()
        .unwrap()
        .status()
    };
    let fcm = format!(
        "https://fcm.googleapis.com/fcm/send/{}",
        uuid::Uuid::new_v4()
    );
    let first = subscribe(&fcm, &p256dh);
    if first != StatusCode::NOT_FOUND {
        assert_eq!(first, StatusCode::NO_CONTENT);
        assert_eq!(
            subscribe("https://push.example.com/x", &p256dh),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(subscribe(&fcm, "AAAA"), StatusCode::BAD_REQUEST);
        let r = bearer(
            c.delete(format!("{base}/api/v1/calendar/push-subscription")),
            &ada.user.token,
        )
        .send()
        .unwrap();
        assert_eq!(r.status(), StatusCode::NO_CONTENT);
    }

    // The job: a daily event starting two minutes from now, reminded at its
    // start, fires then moves to the next day's (Istanbul is UTC+3).
    let start = time::OffsetDateTime::now_utc() + time::Duration::minutes(2);
    let start = start
        .replace_second(0)
        .unwrap()
        .replace_nanosecond(0)
        .unwrap();
    let local = (start + time::Duration::hours(3))
        .format(
            &time::format_description::parse("[year]-[month]-[day]T[hour]:[minute]:00").unwrap(),
        )
        .unwrap();
    let end_local = (start + time::Duration::hours(3) + time::Duration::minutes(30))
        .format(
            &time::format_description::parse("[year]-[month]-[day]T[hour]:[minute]:00").unwrap(),
        )
        .unwrap();
    let mut soon = fields("soon@kutup.test", &local, &end_local, "Soon");
    soon.rrule = Some("FREQ=DAILY;COUNT=2".into());
    let results = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "create": {
            "id": uuid::Uuid::new_v4().to_string(), "event": sealed(&soon),
            "reminders": [{ "type": "device", "trigger": "PT0S" }],
        } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let soon_id = results[0]["event"]["id"].as_str().unwrap().to_owned();
    let rfc = |at: time::OffsetDateTime| {
        at.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let window_end = rfc(start + time::Duration::days(2));
    let next = |from: time::OffsetDateTime| -> Option<String> {
        alarms(&rfc(from), &window_end)
            .iter()
            .find(|a| a["eventId"] == soon_id.as_str())
            .map(|a| a["fireAt"].as_str().unwrap().to_owned())
    };
    assert_eq!(next(start - time::Duration::hours(1)), Some(rfc(start)));
    let tomorrow = rfc(start + time::Duration::days(1));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(240);
    while next(start - time::Duration::hours(1)) != Some(tomorrow.clone()) {
        assert!(
            std::time::Instant::now() < deadline,
            "the job never fired and moved the alarm"
        );
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
    drop_calendars(&c, &base, &ada, &[&id]);
}

#[test]
fn the_calendar_limit_is_a_setting() {
    let (Ok(base), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let (name, password) = admin.split_once(':').unwrap();
    let admin_token = admin_token(&c, &base, password, name);
    let set = |value: Value| {
        let r = bearer(c.put(format!("{base}/api/v1/admin/settings")), &admin_token)
            .json(&json!({ "calendarsPerAccount": value }))
            .send()
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    };
    let ada = owner(&c, &base);
    set(json!(1));
    let first = bearer(
        c.post(format!("{base}/api/v1/calendar/calendars")),
        &ada.user.token,
    )
    .json(&new_calendar(&ada, "One").0)
    .send()
    .unwrap();
    let second = bearer(
        c.post(format!("{base}/api/v1/calendar/calendars")),
        &ada.user.token,
    )
    .json(&new_calendar(&ada, "Two").0)
    .send()
    .unwrap();
    set(Value::Null);
    assert_eq!(first.status(), StatusCode::CREATED);
    // Nothing stays charged after the test (the gate checks every account's
    // storage comes back to zero).
    let id = first.json::<Value>().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = bearer(
        c.delete(format!("{base}/api/v1/calendar/calendars/{id}")),
        &ada.user.token,
    )
    .json(&json!({}))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(storage(&c, &base, &ada.user), 0);
    assert_eq!(second.status(), StatusCode::CONFLICT);
    assert_eq!(second.json::<Value>().unwrap()["code"], "calendarLimit");
}

fn assert_status(
    c: &Client,
    base: &str,
    user: &User,
    method: &str,
    path: &str,
    body: &Value,
    status: StatusCode,
) {
    let request = match method {
        "POST" => c.post(format!("{base}{path}")),
        _ => c.put(format!("{base}{path}")),
    };
    let r = bearer(request, &user.token).json(body).send().unwrap();
    assert_eq!(
        r.status(),
        status,
        "{method} {path}: {}",
        r.text().unwrap_or_default()
    );
}

fn decode(value: &str) -> Vec<u8> {
    b64_decode(value)
}

/// An `.ics` import (docs/plans/calendar.md, E2 §5, Q-3): a Google export
/// read by the Rust core, sealed, and sent with `overwrite` (Proton's
/// `Overwrite: 1`) lands once however often it is imported, keeping each
/// event's id; one behind the stored SEQUENCE is refused; without
/// `overwrite` a UID taken is refused. The export's listing pages every
/// event by id.
#[test]
fn imports_overwrite_by_uid_and_the_export_lists_every_event() {
    use kutup_crypto::calendar_ics::import::{import, ImportOptionsV1, ImportOutcomeV1};
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let ada = owner(&c, &base);
    let (id, key) = made_calendar(&c, &base, &ada, "İçe aktarılan");
    let options = ImportOptionsV1 {
        primary_zone: "Europe/Istanbul".into(),
        max_bytes: 10 * 1024 * 1024,
        max_events: 15_000,
        max_count: 49,
        max_reminders: 10,
        now: "2026-11-24T10:00:00Z".into(),
    };
    let ImportOutcomeV1::Read(read) = import(
        include_str!("../../kutup-crypto/tests/ics/google.ics"),
        &options,
    )
    .unwrap() else {
        panic!("refused")
    };
    assert_eq!(read.events.len(), 4);
    let changes = |overwrite: bool| -> Value {
        Value::Array(
            read.events
                .iter()
                .map(|event| {
                    json!({ "create": {
                        "id": uuid::Uuid::new_v4().to_string(),
                        "event": seal(&event.fields, &key, &ada.secret_key),
                        "reminders": event.reminders,
                        "overwrite": overwrite,
                    } })
                })
                .collect(),
        )
    };
    let all = |limit: usize| -> Vec<String> {
        let mut ids = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let query = match &after {
                Some(after) => format!("?limit={limit}&afterId={after}"),
                None => format!("?limit={limit}"),
            };
            let page: Value = bearer(
                c.get(format!(
                    "{base}/api/v1/calendar/calendars/{id}/events/all{query}"
                )),
                &ada.user.token,
            )
            .send()
            .unwrap()
            .json()
            .unwrap();
            for event in page["events"].as_array().unwrap() {
                ids.push(event["id"].as_str().unwrap().to_owned());
            }
            match page["next"].as_str() {
                Some(next) => after = Some(next.to_owned()),
                None => return ids,
            }
        }
    };
    // The series first, then its changed occurrence (whose series must be
    // in the calendar): each result 200.
    let first = sync(&c, &base, &ada, &id, changes(true));
    assert!(first.iter().all(|r| r["status"] == 200), "{first:?}");
    let ids = all(2);
    assert_eq!(ids.len(), 4);
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "paged by id");
    // The reminders came with them.
    assert!(first.iter().any(|r| r["event"]["reminders"]
        .as_array()
        .is_some_and(|l| l.len() == 2)));

    // Imported again: overwritten in place, the same ids.
    let again = sync(&c, &base, &ada, &id, changes(true));
    assert!(again.iter().all(|r| r["status"] == 200), "{again:?}");
    let mut kept = all(10);
    kept.sort();
    assert_eq!(kept, sorted);
    for (before, after) in first.iter().zip(&again) {
        assert_eq!(before["event"]["id"], after["event"]["id"]);
        assert_eq!(after["event"]["revision"], 2);
    }

    // A version behind the stored one is refused; without overwrite, the
    // UID is taken.
    let mut older = read.events[0].fields.clone();
    older.sequence = 0;
    let behind = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([{ "create": { "id": uuid::Uuid::new_v4().to_string(), "event": seal(&older, &key, &ada.secret_key), "overwrite": true } }]),
    );
    assert_eq!(behind[0]["status"], 409);
    assert_eq!(behind[0]["code"], "sequenceBehind");
    let taken = sync(
        &c,
        &base,
        &ada,
        &id,
        json!([create(seal(&read.events[1].fields, &key, &ada.secret_key))]),
    );
    assert_eq!(taken[0]["status"], 409);
    assert_eq!(taken[0]["code"], "uidTaken");
    assert_eq!(all(10).len(), 4);
    drop_calendars(&c, &base, &ada, &[&id]);
}

/// Calendars from a URL (docs/plans/calendar.md, E5a): only a public https
/// address, the account's limit as a setting, the address its owner's only,
/// the feed key published, and no event written through the sync.
#[test]
fn calendars_from_a_url() {
    let (Ok(base), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let (name, password) = admin.split_once(':').unwrap();
    let admin_token = admin_token(&c, &base, password, name);
    let ada = owner(&c, &base);
    let post = |url: &str| {
        let mut body = new_calendar(&ada, "Holidays").0;
        body["feedUrl"] = json!(url);
        bearer(
            c.post(format!("{base}/api/v1/calendar/calendars")),
            &ada.user.token,
        )
        .json(&body)
        .send()
        .unwrap()
    };
    for bad in [
        "https://127.0.0.1/h.ics",
        "http://example.org/h.ics",
        "webcal://10.1.2.3/h.ics",
    ] {
        let r = post(bad);
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(r.json::<Value>().unwrap()["code"], "feedUrlInvalid");
    }
    let r = post("webcal://calendar.invalid/h.ics");
    assert_eq!(r.status(), StatusCode::CREATED);
    let created: Value = r.json().unwrap();
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["feed"]["url"], "https://calendar.invalid/h.ics");
    assert!(created["feed"]["syncedAt"].is_null());
    // The first fetch runs at once; the name never resolves.
    eventually("the feed is found unreachable", || {
        let list: Value = bearer(
            c.get(format!("{base}/api/v1/calendar/calendars")),
            &ada.user.token,
        )
        .send()
        .unwrap()
        .json()
        .unwrap();
        list["calendars"]
            .as_array()
            .unwrap()
            .iter()
            .any(|calendar| {
                calendar["id"] == id.as_str() && calendar["feed"]["status"] == "unreachable"
            })
    });
    // Its events are the feed's only.
    let r = bearer(
        c.post(format!("{base}/api/v1/calendar/calendars/{id}/events/sync")),
        &ada.user.token,
    )
    .json(&json!({ "addressId": ada.address_id, "changes": [{ "delete": { "id": uuid::Uuid::new_v4(), "baseRevision": 1 } }] }))
    .send()
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let results: Value = r.json().unwrap();
    assert_eq!(results["results"][0]["status"], 403);
    assert_eq!(results["results"][0]["code"], "feedReadOnly");
    // The key that signs them is published, and stays the same.
    let feed_key = |token: &str| -> String {
        let r = bearer(c.get(format!("{base}/api/v1/calendar/feed-key")), token)
            .send()
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.json::<Value>().unwrap()["publicKey"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let published = feed_key(&ada.user.token);
    assert!(!decode(&published).is_empty());
    assert_eq!(feed_key(&ada.user.token), published);
    // The account's limit is a setting.
    let set = |value: Value| {
        let r = bearer(c.put(format!("{base}/api/v1/admin/settings")), &admin_token)
            .json(&json!({ "calendarFeedsPerAccount": value }))
            .send()
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    };
    set(json!(1));
    let second = post("https://calendar.invalid/other.ics");
    set(Value::Null);
    assert_eq!(second.status(), StatusCode::CONFLICT);
    assert_eq!(second.json::<Value>().unwrap()["code"], "feedLimit");
    drop_calendars(&c, &base, &ada, &[&id]);
}

/// The account's calendar settings (docs/plans/calendar.md, E2 §7): Proton's
/// calendar user settings on the account; a change keeps what it doesn't
/// name; the default calendar is one the caller writes to; a calendar's
/// length for new events is the member's own.
#[test]
fn calendar_settings_follow_the_account() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let ada = owner(&c, &base);
    let path = format!("{base}/api/v1/calendar/settings");
    let get = || -> Value {
        bearer(c.get(&path), &ada.user.token)
            .send()
            .unwrap()
            .json()
            .unwrap()
    };
    let put = |body: Value| {
        bearer(c.put(&path), &ada.user.token)
            .json(&body)
            .send()
            .unwrap()
    };
    assert_eq!(
        get(),
        json!({ "zone": null, "weekStart": null, "hour12": null, "weekNumbers": false,
                "defaultView": null, "defaultCalendarId": null, "askZone": true,
                "autoMeeting": "notify", "secondaryZone": null, "showSecondaryZone": false })
    );
    let r = put(json!({ "zone": "Europe/Istanbul", "weekStart": 1, "hour12": false }));
    assert_eq!(r.status(), StatusCode::OK);
    let r = put(json!({ "weekNumbers": true, "defaultView": "month", "askZone": false }));
    assert_eq!(r.status(), StatusCode::OK);
    let now = get();
    assert_eq!(
        (
            now["zone"].as_str(),
            now["weekStart"].as_i64(),
            now["hour12"].as_bool()
        ),
        (Some("Europe/Istanbul"), Some(1), Some(false))
    );
    assert_eq!(
        (
            now["weekNumbers"].as_bool(),
            now["defaultView"].as_str(),
            now["askZone"].as_bool()
        ),
        (Some(true), Some("month"), Some(false))
    );
    // Clearing the zone keeps the rest.
    assert_eq!(put(json!({ "zone": null })).status(), StatusCode::OK);
    assert_eq!(
        (get()["zone"].clone(), get()["weekStart"].as_i64()),
        (Value::Null, Some(1))
    );
    // Meetings with guests (Proton's auto-add): said once, then quiet, or off.
    for auto in ["on", "off", "notify"] {
        assert_eq!(put(json!({ "autoMeeting": auto })).status(), StatusCode::OK);
        assert_eq!(get()["autoMeeting"], auto);
    }
    // A second zone beside the hours, kept while hidden.
    let r = put(json!({ "secondaryZone": "Asia/Tokyo", "showSecondaryZone": true }));
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        put(json!({ "showSecondaryZone": false })).status(),
        StatusCode::OK
    );
    assert_eq!(
        (
            get()["secondaryZone"].clone(),
            get()["showSecondaryZone"].clone()
        ),
        (json!("Asia/Tokyo"), json!(false))
    );
    for bad in [
        json!({ "secondaryZone": "Mars/Olympus" }),
        json!({ "weekStart": 7 }),
        json!({ "defaultView": "year" }),
        json!({ "zone": "Mars/Olympus" }),
        json!({ "autoMeeting": "always" }),
    ] {
        assert_eq!(put(bad.clone()).status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    // The default calendar: one of Ada's, never someone else's.
    let (id, _) = made_calendar(&c, &base, &ada, "Work");
    assert_eq!(
        put(json!({ "defaultCalendarId": id })).status(),
        StatusCode::OK
    );
    assert_eq!(get()["defaultCalendarId"], json!(id));
    let bob = owner(&c, &base);
    let (other, _) = made_calendar(&c, &base, &bob, "Bob's");
    assert_eq!(
        put(json!({ "defaultCalendarId": other })).status(),
        StatusCode::NOT_FOUND
    );
    // A calendar's length for new events.
    let calendar = format!("{base}/api/v1/calendar/calendars/{id}");
    let set = |minutes: i64| {
        bearer(c.put(&calendar), &ada.user.token)
            .json(&json!({ "defaultDuration": minutes }))
            .send()
            .unwrap()
            .status()
    };
    assert_eq!(set(45), StatusCode::BAD_REQUEST);
    assert_eq!(set(90), StatusCode::OK);
    let list: Value = bearer(
        c.get(format!("{base}/api/v1/calendar/calendars")),
        &ada.user.token,
    )
    .send()
    .unwrap()
    .json()
    .unwrap();
    let row = list["calendars"]
        .as_array()
        .unwrap()
        .iter()
        .find(|calendar| calendar["id"] == json!(id))
        .unwrap();
    assert_eq!(row["defaultDuration"], 90);
    // Deleted, it is no one's default any more.
    drop_calendars(&c, &base, &ada, &[&id]);
    assert_eq!(get()["defaultCalendarId"], Value::Null);
    drop_calendars(&c, &base, &bob, &[&other]);
}

/// Holiday calendars on offer (docs/plans/calendar.md, D-4): seeded, read by
/// anyone signed in, replaced by an administrator only, each entry checked
/// as a feed's address is.
#[test]
fn holiday_calendars_are_the_administrators_list() {
    let (Ok(base), Ok(admin)) = (
        std::env::var("KUTUP_LIVE_SERVER"),
        std::env::var("KUTUP_LIVE_ADMIN"),
    ) else {
        eprintln!("KUTUP_LIVE_SERVER / KUTUP_LIVE_ADMIN not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let (name, password) = admin.split_once(':').unwrap();
    let admin_token = admin_token(&c, &base, password, name);
    let ada = owner(&c, &base);
    let read = |token: &str| -> Value {
        let r = bearer(c.get(format!("{base}/api/v1/calendar/holidays")), token)
            .send()
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.json().unwrap()
    };
    let seeded = read(&ada.user.token);
    let tr = seeded["holidays"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["country"] == "TR" && h["language"] == "tr")
        .expect("Türkiye's holidays are seeded");
    assert!(tr["url"].as_str().unwrap().starts_with("https://"));

    let put = |token: &str, body: Value| {
        bearer(
            c.put(format!("{base}/api/v1/admin/calendar/holidays")),
            token,
        )
        .json(&body)
        .send()
        .unwrap()
    };
    let entry = |country: &str, language: &str, url: &str| json!({ "country": country, "language": language, "name": "Holidays", "url": url });
    // Not an administrator: refused.
    assert_eq!(
        put(&ada.user.token, json!({ "holidays": [] })).status(),
        StatusCode::FORBIDDEN
    );
    // Malformed entries: refused, the list unchanged.
    for bad in [
        json!({ "holidays": [entry("TUR", "tr", "https://holidays.example/tr.ics")] }),
        json!({ "holidays": [entry("TR", "turkish", "https://holidays.example/tr.ics")] }),
        json!({ "holidays": [entry("TR", "tr", "http://holidays.example/tr.ics")] }),
        json!({ "holidays": [entry("TR", "tr", "https://127.0.0.1/tr.ics")] }),
        json!({ "holidays": [entry("TR", "tr", "https://a.example/1.ics"), entry("tr", "TR", "https://a.example/2.ics")] }),
    ] {
        assert_eq!(
            put(&admin_token, bad.clone()).status(),
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    assert_eq!(read(&ada.user.token), seeded);

    // Replaced (webcal:// taken as https), in order; then put back.
    let r = put(
        &admin_token,
        json!({ "holidays": [entry("de", "DE", "webcal://holidays.example/de.ics"), entry("TR", "en", "https://holidays.example/tr.ics")] }),
    );
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "{}",
        r.text().unwrap_or_default()
    );
    let now = read(&ada.user.token);
    let listed: Vec<(String, String, String)> = now["holidays"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| {
            (
                h["country"].as_str().unwrap().to_owned(),
                h["language"].as_str().unwrap().to_owned(),
                h["url"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        vec![
            (
                "DE".into(),
                "de".into(),
                "https://holidays.example/de.ics".into()
            ),
            (
                "TR".into(),
                "en".into(),
                "https://holidays.example/tr.ics".into()
            ),
        ]
    );
    let back: Vec<Value> = seeded["holidays"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| json!({ "country": h["country"], "language": h["language"], "name": h["name"], "url": h["url"] }))
        .collect();
    assert_eq!(
        put(&admin_token, json!({ "holidays": back })).status(),
        StatusCode::OK
    );
}

/// What a browser's search index follows (docs/plans/calendar.md, "Search"):
/// every event's id with its own and its shared part's revision, by id, in
/// pages; an edit raises a revision, a deleted event leaves the list, and
/// someone with no access to the calendar reads none of it.
#[test]
fn event_revisions_follow_the_calendar() {
    let Ok(base) = std::env::var("KUTUP_LIVE_SERVER") else {
        eprintln!("KUTUP_LIVE_SERVER not set; skipping");
        return;
    };
    let base = base.trim_end_matches('/').to_string();
    let c = crate::common::client();
    let ada = owner(&c, &base);
    let eve = owner(&c, &base);
    let (calendar, key) = made_calendar(&c, &base, &ada, "Search");
    let revisions = |user: &User, query: &str| {
        bearer(
            c.get(format!(
                "{base}/api/v1/calendar/calendars/{calendar}/events/revisions{query}"
            )),
            &user.token,
        )
        .send()
        .unwrap()
    };
    let listed = |query: &str| -> Value {
        let r = revisions(&ada.user, query);
        assert_eq!(r.status(), StatusCode::OK);
        r.json().unwrap()
    };
    assert_eq!(listed(""), json!({ "events": [], "next": null }));

    let mut ids = Vec::new();
    for (uid, summary) in [("a@test", "One"), ("b@test", "Two")] {
        let event = seal(
            &fields(uid, "2026-12-01T09:00:00", "2026-12-01T10:00:00", summary),
            &key,
            &ada.secret_key,
        );
        let results = sync(&c, &base, &ada, &calendar, json!([create(event)]));
        assert_eq!(results[0]["status"], 200, "{results:?}");
        ids.push((results[0]["event"]["id"].as_str().unwrap().to_owned(), uid));
    }
    // By id, as the route lists them; each keeps its own UID (an edit
    // must name the event's own).
    ids.sort();
    let uid_of_first = ids[0].1;
    let ids: Vec<String> = ids.into_iter().map(|(id, _)| id).collect();

    // By id, in pages of one when asked.
    let first = listed("?limit=1");
    assert_eq!(first["events"].as_array().unwrap().len(), 1);
    assert_eq!(first["events"][0][0], ids[0].as_str());
    assert_eq!(first["next"], ids[0].as_str());
    let second = listed(&format!("?limit=1&afterId={}", ids[0]));
    assert_eq!(second["events"][0][0], ids[1].as_str());
    assert_eq!(second["next"], Value::Null);
    let all = listed("");
    assert_eq!(all["events"].as_array().unwrap().len(), 2);
    let revision_of = |page: &Value, id: &str| -> (i64, i64) {
        let row = page["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row[0] == id)
            .unwrap();
        (row[1].as_i64().unwrap(), row[2].as_i64().unwrap())
    };
    let (own, shared) = revision_of(&all, &ids[0]);
    assert_eq!(own, 1);

    // An edit raises the event's revision: the index reads it again.
    let later = seal(
        &fields(
            uid_of_first,
            "2026-12-02T09:00:00",
            "2026-12-02T10:00:00",
            "One, moved",
        ),
        &key,
        &ada.secret_key,
    );
    let results = sync(
        &c,
        &base,
        &ada,
        &calendar,
        json!([{ "update": { "id": ids[0], "baseRevision": 1, "event": later } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let (own_after, shared_after) = revision_of(&listed(""), &ids[0]);
    assert!(own_after > own && shared_after >= shared);

    // A deleted event leaves the list: the index drops it.
    let results = sync(
        &c,
        &base,
        &ada,
        &calendar,
        json!([{ "delete": { "id": ids[1], "baseRevision": 1 } }]),
    );
    assert_eq!(results[0]["status"], 200, "{results:?}");
    let left = listed("");
    assert_eq!(left["events"].as_array().unwrap().len(), 1);
    assert_eq!(left["events"][0][0], ids[0].as_str());

    // Not Eve's calendar: nothing listed.
    assert!(!revisions(&eve.user, "").status().is_success());

    drop_calendars(&c, &base, &ada, &[&calendar]);
}
