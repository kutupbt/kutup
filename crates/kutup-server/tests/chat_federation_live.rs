//! Live two-server contract for transport-only chat federation.
//!
//! Run only through `scripts/test-chat-federation.sh`. The script supplies two
//! isolated server URLs and drives three phases so it can take the destination
//! edge offline and restart the origin between queueing and verification.

mod common;

use kutup_crypto::primitives::{hash, Hasher, Suite};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::chat_identity::{ChatAccount, ChatDevice};
use kutup_chat_proto::{
    AccountManifestHistoryPageV3, AccountPreKeyBundlesResponse, ProfileEnvelopeContextV1,
    ProfileEnvelopePurpose, ProfileSuiteId, PutChatProfileRequest,
};
use kutup_crypto::account_ref::AccountRef;
use kutup_crypto::chat_media::ChatMediaObjectContextV1;
use kutup_crypto::chat_media_blocks;
use kutup_crypto::collection_epoch::CollectionEpochStatementV1;
use kutup_crypto::drive_envelope::{self, DriveEnvelopeContextV1, DriveEnvelopePurpose};
use kutup_crypto::identity::AccountIdentityKeysV1;
use kutup_crypto::named_share::NamedShareEnvelopeV1;
use kutup_crypto::profile_key_share::{ProfileKeyEnvelopeV1, ProfileKeyParties};
use reqwest::blocking::{Client, Response};
use reqwest::StatusCode;
use serde_json::{json, Value};
use time::OffsetDateTime;
use uuid::Uuid;

const ALICE_EMAIL: &str = "federation-alice@example.test";
const ALICE_USERNAME: &str = "alicefed";
const BOB_EMAIL: &str = "federation-bob@example.test";
const BOB_USERNAME: &str = "bobfed";
const PASSWORD: &str = "federation-live-password";
const ADMIN_TEMP_PASSWORD: &str = "federation-admin-temp";
const ADMIN_A_EMAIL: &str = "federation-admin-a@example.test";
const ADMIN_B_EMAIL: &str = "federation-admin-b@example.test";
const ALICE_REGISTRATION_ID: u32 = 4101;
const BOB_REGISTRATION_ID_1: u32 = 4201;
const BOB_REGISTRATION_ID_2: u32 = 4202;
const QUEUED_MEDIA_ATTACHMENT_ID: &str = "50000000-0000-4000-8000-000000000003";
const QUEUED_MEDIA_OPERATION_ID: &str = "50000000-0000-4000-8000-000000000004";
const QUEUED_MEDIA_PLAINTEXT: &[u8] = b"chat-media-queued-across-origin-restart";
/// Behind the queued offer while B is down: one that expires before B is
/// back (refused for good when it arrives), then another valid one.
const EXPIRING_MEDIA_ATTACHMENT_ID: &str = "50000000-0000-4000-8000-000000000010";
const EXPIRING_MEDIA_OPERATION_ID: &str = "50000000-0000-4000-8000-000000000011";
const BEHIND_MEDIA_ATTACHMENT_ID: &str = "50000000-0000-4000-8000-000000000012";
const BEHIND_MEDIA_OPERATION_ID: &str = "50000000-0000-4000-8000-000000000013";
const BEHIND_MEDIA_PLAINTEXT: &[u8] = b"chat-media-behind-a-refused-offer";

/// Where the queue phase leaves its offers for the next phase to repeat.
fn queued_offers_path() -> std::path::PathBuf {
    std::env::temp_dir().join("kutup-federation-queued-media-offers.json")
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// The name a live server gives its accounts' addresses (`user@name`).
fn server_name(c: &Client, base: &str) -> String {
    let settings: Value = c
        .get(format!("{base}/api/v1/auth/settings"))
        .send()
        .unwrap()
        .json()
        .unwrap();
    settings["chat"]["serverName"]
        .as_str()
        .expect("the server advertises its name")
        .to_owned()
}

fn metadata_value(value: &str) -> String {
    STANDARD.encode(value.as_bytes())
}

fn opaque_profile_envelope(
    account: &AccountRef,
    version: &str,
    purpose: ProfileEnvelopePurpose,
    ciphertext_len: usize,
) -> String {
    let context = ProfileEnvelopeContextV1::new(purpose, account, version, 1, 1).unwrap();
    let mut envelope =
        kutup_chat_proto::encode_profile_envelope_header(&context, &[4; 24], ciphertext_len as u32)
            .unwrap();
    envelope.extend(vec![0; ciphertext_len]);
    b64(&envelope)
}

fn publish_direct_delivery_capability(
    c: &Client,
    base: &str,
    token: &str,
    device: &ChatDevice,
    account: &AccountRef,
    (master_key, binding): (&[u8; 32], &str),
    capability: &[u8; 16],
) {
    let version = "71".repeat(32);
    let profile = PutChatProfileRequest {
        suite: ProfileSuiteId::XChaCha20Poly1305V1,
        account: account.clone(),
        version: version.clone(),
        revision: 1,
        source_device_id: device.id,
        name: opaque_profile_envelope(
            account,
            &version,
            ProfileEnvelopePurpose::DisplayName,
            kutup_chat_proto::PROFILE_NAME_PADDED_LENGTHS[0] + 16,
        ),
        avatar: None,
        about: None,
        wrapped_key: common::wrapped_profile_key(master_key, binding, &version, 1),
        access_key_verifier: "72".repeat(32),
        delivery_capability_verifier: hex::encode(hash(Suite::V1, capability)),
    };
    json_response(
        device
            .auth(c.put(format!("{base}/api/v1/chat/profile")))
            .bearer_auth(token)
            .json(&profile)
            .send()
            .unwrap(),
        "publish recipient media capability",
    );
}

fn chat_media_round_trip(
    c: &Client,
    a: &str,
    b: &str,
    alice_token: &str,
    bob_token: &str,
    admin_b: &str,
) {
    let capability = [0x6a; 16];
    publish_direct_delivery_capability(
        c,
        b,
        bob_token,
        &bob_device(1),
        &account_of(c, b, bob_token),
        (
            &test_master_key(BOB_EMAIL),
            common::sign_in(c, b, BOB_USERNAME, PASSWORD)["keyBinding"]
                .as_str()
                .expect("a session names its key binding"),
        ),
        &capability,
    );
    let attachment_id = "50000000-0000-4000-8000-000000000001";
    let attachment_key = [0x51; 32];
    let retrieval_token = [0x52; 32];
    let plaintext = b"sender-free-federated-chat-media";
    let context = ChatMediaObjectContextV1::new(attachment_id).unwrap();
    let object = seal_media(plaintext, &attachment_key, context).unwrap();
    let (digest, _origin_reference) =
        upload_chat_media(c, a, alice_token, attachment_id, &retrieval_token, &object);
    assert_eq!(digest, hex::encode(hash(Suite::V1, &object)));
    let operation_id = "50000000-0000-4000-8000-000000000002";
    let offer = json!({
        "version": 1,
        "originDomain": "a.test",
        "destinationDomain": "b.test",
        "recipient": account_of(c, b, bob_token),
        "operationId": operation_id,
        "attachmentId": attachment_id,
        "suite": 2,
        "ciphertextBytes": object.len(),
        "ciphertextSha256": digest,
        "retrievalToken": b64(&retrieval_token),
        "deliveryCapability": b64(&capability),
        "expiresAt": OffsetDateTime::now_utc().unix_timestamp() + 30 * 86_400,
    });
    let first = json_response(
        c.post(format!("{a}/api/v1/chat/media/deliveries"))
            .bearer_auth(alice_token)
            .json(&offer)
            .send()
            .unwrap(),
        "federated Chat-media delivery",
    );
    assert_eq!(first["operationId"], operation_id);
    assert_eq!(first["status"], "stored");
    let destination_reference = first["storageReferenceId"].as_str().unwrap();
    Uuid::parse_str(destination_reference).unwrap();

    let retry = json_response(
        c.post(format!("{a}/api/v1/chat/media/deliveries"))
            .bearer_auth(alice_token)
            .json(&offer)
            .send()
            .unwrap(),
        "idempotent federated Chat-media delivery",
    );
    assert_eq!(retry["storageReferenceId"], destination_reference);

    let mut changed_offer = offer.clone();
    changed_offer["retrievalToken"] = Value::String(b64(&[0x53; 32]));
    let changed_replay = c
        .post(format!("{a}/api/v1/chat/media/deliveries"))
        .bearer_auth(alice_token)
        .json(&changed_offer)
        .send()
        .unwrap();
    assert_eq!(changed_replay.status().as_u16(), 409);

    let discard_origin = c
        .delete(format!("{a}/api/v1/chat/media/objects/{attachment_id}"))
        .bearer_auth(alice_token)
        .send()
        .unwrap();
    assert_eq!(discard_origin.status().as_u16(), 204);

    let downloaded = c
        .get(format!("{b}/api/v1/chat/media/objects/{attachment_id}"))
        .bearer_auth(bob_token)
        .send()
        .unwrap();
    assert_eq!(downloaded.status().as_u16(), 200);
    assert_eq!(downloaded.bytes().unwrap().as_ref(), object.as_slice());
    let storage = json_response(
        c.get(format!("{b}/api/v1/chat/media/storage"))
            .bearer_auth(bob_token)
            .send()
            .unwrap(),
        "destination Chat-media quota",
    );
    assert_eq!(storage["chatMediaBytes"], object.len() as u64);

    let clear = c
        .delete(format!("{b}/api/v1/chat/media/references/{attachment_id}"))
        .bearer_auth(bob_token)
        .send()
        .unwrap();
    assert_eq!(clear.status().as_u16(), 204);
    assert_eq!(
        c.get(format!("{b}/api/v1/chat/media/objects/{attachment_id}"))
            .bearer_auth(bob_token)
            .send()
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    chat_media_capability_and_quota_recovery(c, a, b, alice_token, bob_token, admin_b);
}

fn admin_user_id(c: &Client, base: &str, admin: &str, username: &str) -> String {
    let users = json_response(
        c.get(format!("{base}/api/v1/admin/accounts"))
            .bearer_auth(admin)
            .send()
            .unwrap(),
        "list users for Chat-media quota gate",
    );
    users
        .as_array()
        .unwrap()
        .iter()
        .find(|user| user["username"] == username)
        .and_then(|user| user["id"].as_str())
        .expect("registered Chat-media recipient must be visible to its admin")
        .to_owned()
}

fn set_user_quota(c: &Client, base: &str, admin: &str, user_id: &str, bytes: i64) {
    json_response(
        c.put(format!("{base}/api/v1/admin/accounts/{user_id}"))
            .bearer_auth(admin)
            .json(&json!({ "storageQuotaBytes": bytes }))
            .send()
            .unwrap(),
        "set Chat-media recipient storage quota",
    );
}

fn chat_media_capability_and_quota_recovery(
    c: &Client,
    a: &str,
    b: &str,
    alice_token: &str,
    bob_token: &str,
    admin_b: &str,
) {
    let capability = [0x6a; 16];
    let attachment_id = "50000000-0000-4000-8000-000000000005";
    let attachment_key = [0x71; 32];
    let retrieval_token = [0x72; 32];
    let plaintext = b"chat-media-quota-recovery";
    let context = ChatMediaObjectContextV1::new(attachment_id).unwrap();
    let object = seal_media(plaintext, &attachment_key, context).unwrap();
    let (digest, _) =
        upload_chat_media(c, a, alice_token, attachment_id, &retrieval_token, &object);
    let bob = account_of(c, b, bob_token);
    // An account id nobody on B has.
    let missing = AccountRef::new("b.test", &Uuid::new_v4().to_string()).unwrap();
    let offer = |operation_id: &str, recipient: &AccountRef, presented_capability: &[u8; 16]| {
        json!({
            "version": 1,
            "originDomain": "a.test",
            "destinationDomain": "b.test",
            "recipient": recipient,
            "operationId": operation_id,
            "attachmentId": attachment_id,
            "suite": 2,
            "ciphertextBytes": object.len(),
            "ciphertextSha256": digest,
            "retrievalToken": b64(&retrieval_token),
            "deliveryCapability": b64(presented_capability),
            "expiresAt": OffsetDateTime::now_utc().unix_timestamp() + 30 * 86_400,
        })
    };

    // Unknown accounts and invalid capabilities are deliberately
    // indistinguishable, allocate no recipient storage, and consume their
    // signed origin sequence as terminal rejections.
    let invalid_capability = c
        .post(format!("{a}/api/v1/chat/media/deliveries"))
        .bearer_auth(alice_token)
        .json(&offer(
            "50000000-0000-4000-8000-000000000006",
            &bob,
            &[0x73; 16],
        ))
        .send()
        .unwrap();
    assert_eq!(invalid_capability.status().as_u16(), 404);
    let invalid_body = invalid_capability.text().unwrap();
    let unknown_recipient = c
        .post(format!("{a}/api/v1/chat/media/deliveries"))
        .bearer_auth(alice_token)
        .json(&offer(
            "50000000-0000-4000-8000-000000000007",
            &missing,
            &capability,
        ))
        .send()
        .unwrap();
    assert_eq!(unknown_recipient.status().as_u16(), 404);
    assert_eq!(unknown_recipient.text().unwrap(), invalid_body);
    assert_eq!(
        c.get(format!("{b}/api/v1/chat/media/objects/{attachment_id}"))
            .bearer_auth(bob_token)
            .send()
            .unwrap()
            .status()
            .as_u16(),
        404
    );

    let bob_id = admin_user_id(c, b, admin_b, BOB_USERNAME);
    set_user_quota(c, b, admin_b, &bob_id, 1);
    let full = json_response(
        c.post(format!("{a}/api/v1/chat/media/deliveries"))
            .bearer_auth(alice_token)
            .json(&offer(
                "50000000-0000-4000-8000-000000000008",
                &bob,
                &capability,
            ))
            .send()
            .unwrap(),
        "destination Chat-media quota rejection",
    );
    assert_eq!(full["status"], "storageFull");
    assert!(full["storageReferenceId"].is_null());

    // Restoring quota and retrying the exact immutable object with a fresh
    // operation must pull it again and produce a usable reference. This is a
    // regression gate for blob/DB cleanup after the post-pull quota recheck.
    set_user_quota(c, b, admin_b, &bob_id, 10 * 1024 * 1024 * 1024);
    let recovered = json_response(
        c.post(format!("{a}/api/v1/chat/media/deliveries"))
            .bearer_auth(alice_token)
            .json(&offer(
                "50000000-0000-4000-8000-000000000009",
                &bob,
                &capability,
            ))
            .send()
            .unwrap(),
        "Chat-media delivery after quota recovery",
    );
    assert_eq!(recovered["status"], "stored");
    let downloaded = c
        .get(format!("{b}/api/v1/chat/media/objects/{attachment_id}"))
        .bearer_auth(bob_token)
        .send()
        .unwrap();
    assert_eq!(downloaded.status().as_u16(), 200);
    assert_eq!(downloaded.bytes().unwrap().as_ref(), object.as_slice());

    assert_eq!(
        c.delete(format!("{b}/api/v1/chat/media/references/{attachment_id}"))
            .bearer_auth(bob_token)
            .send()
            .unwrap()
            .status()
            .as_u16(),
        204
    );
    assert_eq!(
        c.delete(format!("{a}/api/v1/chat/media/objects/{attachment_id}"))
            .bearer_auth(alice_token)
            .send()
            .unwrap()
            .status()
            .as_u16(),
        204
    );

    media_closing_sequence_from_v1(c, a, b, alice_token, bob_token, &bob, &capability);
}

/// A media offer v1 refused without recording it, as the outbox migration
/// leaves it (docs/plans/federation-outbox.md): pending again at A as
/// `closingSequence` under its own sequence N, while B's mark stayed at
/// N-1. Here it is an offer that has expired since: B now refuses it and
/// records the refusal at N, and the real offer behind it is stored under
/// N+1, so nothing waits on N. Needs both servers' databases
/// (`KUTUP_FEDERATION_DB_A`, `KUTUP_FEDERATION_DB_B`).
fn media_closing_sequence_from_v1(
    c: &Client,
    a: &str,
    b: &str,
    alice_token: &str,
    bob_token: &str,
    bob: &AccountRef,
    capability: &[u8; 16],
) {
    let (Ok(db_a), Ok(db_b)) = (
        std::env::var("KUTUP_FEDERATION_DB_A"),
        std::env::var("KUTUP_FEDERATION_DB_B"),
    ) else {
        eprintln!("KUTUP_FEDERATION_DB_A / _B unset; skipping the media closing-sequence case");
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let pool_a = runtime.block_on(sqlx::PgPool::connect(&db_a)).unwrap();
    let pool_b = runtime.block_on(sqlx::PgPool::connect(&db_b)).unwrap();
    let alice_id = json_response(
        c.get(format!("{a}/api/v1/account"))
            .bearer_auth(alice_token)
            .send()
            .unwrap(),
        "Alice's account",
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mark: i64 = runtime
        .block_on(
            sqlx::query_scalar(
                "SELECT last_sequence FROM federation_inbound_state
                 WHERE kind = 'media' AND origin = 'a.test'",
            )
            .fetch_one(&pool_b),
        )
        .unwrap();
    let next: i64 = runtime
        .block_on(
            sqlx::query_scalar(
                "SELECT next_sequence FROM federation_sequences
                 WHERE kind = 'media' AND destination = 'b.test'",
            )
            .fetch_one(&pool_a),
        )
        .unwrap();
    assert_eq!(next, mark + 1, "A and B agree before the case");
    // A queued row this server can no longer read (a retired format, a
    // damaged payload): it must not stall the destination's queue. Its
    // sequence is withdrawn (stream control) and it is settled.
    let old_operation = "50000000-0000-4000-8000-000000000014";
    let transaction = json!({ "version": 99, "notATransaction": true });
    runtime
        .block_on(async {
            let mut tx = pool_a.begin().await?;
            sqlx::query(
                "INSERT INTO federation_outbox
                     (kind, destination, sequence, idempotency_key, sender_account_id,
                      recipient_account_id, payload, state)
                 VALUES ('media', 'b.test', $1, $2, $3::uuid, $4::uuid,
                         jsonb_build_object('transaction', $5::jsonb, 'operationId', $6::text),
                         'pending')",
            )
            .bind(next)
            .bind(format!("{alice_id}:{old_operation}"))
            .bind(&alice_id)
            .bind(&bob.account_id)
            .bind(&transaction)
            .bind(old_operation)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE federation_sequences SET next_sequence = $1
                 WHERE kind = 'media' AND destination = 'b.test'",
            )
            .bind(next + 1)
            .execute(&mut *tx)
            .await?;
            tx.commit().await
        })
        .unwrap();

    // A real offer behind it: it waits for N, then is stored under N+1.
    let attachment_id = "50000000-0000-4000-8000-000000000016";
    let retrieval_token = [0x75; 32];
    let context = ChatMediaObjectContextV1::new(attachment_id).unwrap();
    let object = seal_media(b"behind-a-v1-refusal", &[0x76; 32], context).unwrap();
    let (digest, _) =
        upload_chat_media(c, a, alice_token, attachment_id, &retrieval_token, &object);
    let offer = json!({
        "version": 1,
        "originDomain": "a.test",
        "destinationDomain": "b.test",
        "recipient": bob,
        "operationId": "50000000-0000-4000-8000-000000000017",
        "attachmentId": attachment_id,
        "suite": 2,
        "ciphertextBytes": object.len(),
        "ciphertextSha256": digest,
        "retrievalToken": b64(&retrieval_token),
        "deliveryCapability": b64(capability),
        "expiresAt": OffsetDateTime::now_utc().unix_timestamp() + 30 * 86_400,
    });
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        // Asking again wakes the destination's queue.
        let answer = json_response(
            c.post(format!("{a}/api/v1/chat/media/deliveries"))
                .bearer_auth(alice_token)
                .json(&offer)
                .send()
                .unwrap(),
            "an offer behind an undecodable row",
        );
        if answer["status"] == "stored" {
            break;
        }
        assert_eq!(answer["status"], "queued");
        assert!(
            Instant::now() < deadline,
            "the offer behind an undecodable row never went"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    let downloaded = c
        .get(format!("{b}/api/v1/chat/media/objects/{attachment_id}"))
        .bearer_auth(bob_token)
        .send()
        .unwrap();
    assert_eq!(downloaded.status().as_u16(), 200);
    // A's undecodable row settled; B used up N on its withdrawal and stored
    // the offer at N+1: no gap.
    let closed: (String, Option<String>) = runtime
        .block_on(
            sqlx::query_as(
                "SELECT state, error_class FROM federation_outbox
                 WHERE kind = 'media' AND destination = 'b.test' AND sequence = $1",
            )
            .bind(next)
            .fetch_one(&pool_a),
        )
        .unwrap();
    assert_eq!(
        closed,
        ("rejected".to_owned(), Some("undecodable".to_owned()))
    );
    let recorded: Vec<(i64, i16)> = runtime
        .block_on(
            sqlx::query_as(
                "SELECT sequence, status FROM federation_inbound
                 WHERE kind = 'media' AND origin = 'a.test' AND sequence >= $1
                 ORDER BY sequence",
            )
            .bind(next)
            .fetch_all(&pool_b),
        )
        .unwrap();
    assert_eq!(recorded, [(next, 200), (next + 1, 200)]);
    let last: i64 = runtime
        .block_on(
            sqlx::query_scalar(
                "SELECT last_sequence FROM federation_inbound_state
                 WHERE kind = 'media' AND origin = 'a.test'",
            )
            .fetch_one(&pool_b),
        )
        .unwrap();
    assert_eq!(last, next + 1, "B's media stream from A has no gap");
    println!("AN UNDECODABLE MEDIA ROW CLOSES ITS SEQUENCE");
}

/// A Chat attachment in the block format (KUTPCM2), as a client seals it.
fn seal_media(
    plaintext: &[u8],
    key: &[u8; 32],
    context: ChatMediaObjectContextV1,
) -> Result<Vec<u8>, kutup_crypto::error::CryptoError> {
    chat_media_blocks::seal_attachment(plaintext, key, context).map(|sealed| sealed.bytes)
}

/// Opens an attachment against its own manifest's digest: a client takes
/// the digest from the descriptor; this test has the bytes it sealed.
fn open_media(
    object: &[u8],
    key: &[u8; 32],
    context: ChatMediaObjectContextV1,
) -> Result<Vec<u8>, kutup_crypto::error::CryptoError> {
    let trailer_at = object.len() - kutup_crypto::blocks::TRAILER_LEN;
    let manifest_len = chat_media_blocks::CHAT_MEDIA_BLOCKS.parse_trailer(&object[trailer_at..])?;
    let digest =
        kutup_crypto::blocks::manifest_digest(&object[trailer_at - manifest_len..trailer_at]);
    chat_media_blocks::open_attachment(object, key, context, &digest)
        .map(|(plaintext, _)| plaintext.to_vec())
}

fn upload_chat_media(
    c: &Client,
    base: &str,
    token: &str,
    attachment_id: &str,
    retrieval_token: &[u8; 32],
    object: &[u8],
) -> (String, String) {
    let encoded_token = b64(retrieval_token);
    let metadata = format!(
        "attachmentId {},suite {},retrievalToken {}",
        metadata_value(attachment_id),
        metadata_value("2"),
        metadata_value(&encoded_token),
    );
    let create = c
        .post(format!("{base}/api/v1/chat/media/uploads"))
        .bearer_auth(token)
        .header("Tus-Resumable", "1.0.0")
        .header("Upload-Length", object.len())
        .header("Upload-Metadata", metadata)
        .send()
        .unwrap();
    let location = create
        .headers()
        .get("Location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(create.status().as_u16(), 201);
    let complete = c
        .patch(format!("{base}{location}"))
        .bearer_auth(token)
        .header("Tus-Resumable", "1.0.0")
        .header("Upload-Offset", "0")
        .header("Content-Type", "application/offset+octet-stream")
        .body(object.to_vec())
        .send()
        .unwrap();
    assert_eq!(complete.status().as_u16(), 204);
    let digest = complete
        .headers()
        .get("X-Kutup-Ciphertext-Sha256")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let reference = complete
        .headers()
        .get("X-Kutup-Storage-Reference-Id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    (digest, reference)
}

fn client() -> Client {
    let mut headers = reqwest::header::HeaderMap::new();
    // Sign in as an API client: refresh tokens come back in the body.
    headers.insert(
        "x-kutup-client",
        reqwest::header::HeaderValue::from_static("cli"),
    );
    crate::common::client_builder()
        .default_headers(headers)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

fn test_master_key(email: &str) -> [u8; 32] {
    let mut hasher = Hasher::new(Suite::V1);
    hasher.update(b"kutup/two-server-live/account-master/v1\0");
    hasher.update(email.as_bytes());
    hasher.finish().into()
}

/// The stored roots of the account seeded by `email`
/// (docs/plans/identity-root.md), the same each time, each from its own seed.
fn test_roots(email: &str) -> kutup_crypto::account_roots::AccountRoots {
    use kutup_crypto::account_roots as r;
    let seed = |kind: &str| test_master_key(&format!("{kind}:{email}"));
    r::AccountRoots {
        identity_generation: r::RootGeneration::FIRST,
        identity: r::IdentityRoot::from_bytes(seed("identity-root")),
        drive_generation: r::RootGeneration::FIRST,
        drive: r::DriveRoot::from_bytes(seed("drive-root")),
        pseudonym_generation: r::RootGeneration::FIRST,
        pseudonym: r::GroupPseudonymRoot::from_bytes(seed("pseudonym-root")),
        call_link_generation: r::RootGeneration::FIRST,
        call_link: r::CallLinkRoot::from_bytes(seed("call-link-root")),
        object_id_generation: r::RootGeneration::FIRST,
        object_id: r::ObjectIdKey::from_bytes(seed("object-id-key")),
    }
}

/// The key binding the account seeded by `email` registers with, the same
/// each time (docs/plans/account-identity.md): a UUID v4 from a hash.
fn test_binding(email: &str) -> String {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&test_master_key(&format!("binding:{email}"))[..16]);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string()
}

fn json_response(response: Response, context: &str) -> Value {
    let status = response.status();
    let body = response.text().unwrap();
    assert!(
        status.is_success(),
        "{context}: expected success, got {status}: {body}"
    );
    serde_json::from_str(&body)
        .unwrap_or_else(|error| panic!("{context}: invalid JSON ({error}): {body}"))
}

fn federation_control_plane(c: &Client, base: &str, admin: &str, context: &str) -> Value {
    json_response(
        c.get(format!("{base}/api/v1/admin/federation"))
            .bearer_auth(admin)
            .send()
            .unwrap(),
        context,
    )
}

fn federation_peer<'a>(control_plane: &'a Value, domain: &str) -> &'a Value {
    control_plane["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|peer| peer["domain"] == domain)
        .unwrap_or_else(|| panic!("missing federation peer {domain}"))
}

/// The registration (or setup) body of the account seeded by `email`: its
/// password registered with OPAQUE under the seeded key binding (with the
/// first sign-in's answer as `setup` when completing an admin-made account:
/// its setup token and account id), the master key sealed under the OPAQUE
/// export key, and the Drive key binding for the account's id (minted at a
/// sign-up's register/start).
fn registration_payload(
    c: &Client,
    base: &str,
    email: &str,
    username: &str,
    setup: Option<&Value>,
) -> Value {
    let setup_bearer = setup.map(|first| first["setupToken"].as_str().unwrap());
    let master_key = test_master_key(email);
    let binding = test_binding(email);
    let mut recovery_entropy = [0u8; 32];
    kutup_crypto::primitives::random(&mut recovery_entropy);

    let (opaque_record, opaque_server_key_id, export_key, started) =
        common::try_opaque_register_answer(c, base, PASSWORD, &binding, None, setup_bearer)
            .unwrap_or_else(|(status, body)| panic!("register/start: {status} {body}"));
    let account_id = match setup {
        Some(first) => first["accountId"].as_str().unwrap().to_owned(),
        None => started["accountId"].as_str().unwrap().to_owned(),
    };
    let person = AccountRef::new(&server_name(c, base), &account_id).unwrap();
    let recovery_proof =
        kutup_crypto::kdf::derive_recovery_auth_proof(&recovery_entropy, &binding).unwrap();
    let roots = test_roots(email);
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&roots.identity).unwrap();
    use kutup_crypto::account_record::{self, AccountRecordPurpose};
    let master_key_envelope = export_key
        .seal_master_key(
            &master_key,
            kutup_crypto::account_record::MasterKeyGeneration::FIRST,
            &binding,
        )
        .unwrap();
    let recovery_key_envelope = account_record::seal_b64(
        &master_key,
        &recovery_entropy,
        AccountRecordPurpose::RecoveryMasterKey,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &binding,
    )
    .unwrap();

    let mut payload = json!({
        "keyBinding": binding,
        "username": username,
        "opaqueRecord": opaque_record,
        "opaqueServerKeyId": opaque_server_key_id,
        "masterKeyEnvelope": master_key_envelope,
        "recoveryKeyEnvelope": recovery_key_envelope,
        "accountRoots": common::sealed_roots(&roots, &master_key, &binding),
        "driveXwingPublicKey": b64(&identity.drive_xwing_public_key()),
        "accountAuthorityPublicKey": b64(&identity.authority_public_key()),
        "accountAuthorityKeyId": identity.authority_key_id(),
        "accountIncarnationId": identity.incarnation_id(),
        "driveSigningPublicKey": b64(&identity.drive_signing_public_key()),
        "recoveryProof": b64(recovery_proof.as_slice()),
        "driveKeyBinding": b64(&kutup_crypto::drive_key_binding::sign(&identity, &person, 1).unwrap()),
    });
    if setup.is_none() {
        payload["accountId"] = json!(account_id);
        payload["accountIdProof"] = started["accountIdProof"].clone();
    }
    payload
}

fn register_account(c: &Client, base: &str, email: &str, username: &str) -> (String, String) {
    let payload = registration_payload(c, base, email, username, None);
    let public_key = payload["driveXwingPublicKey"].as_str().unwrap().to_owned();
    // Sign-up answers a session (the client sends `x-kutup-client: cli`);
    // the account then signs in afresh, as it always did here.
    let response = c
        .post(format!("{base}/api/v1/auth/register"))
        .json(&payload)
        .send()
        .unwrap();
    let registered = json_response(response, &format!("register {username}"));
    assert!(
        registered["accessToken"].is_string(),
        "register {username} answers a session: {registered}"
    );
    (login(c, base, username), public_key)
}

fn setup_admin(c: &Client, base: &str, email: &str, username: &str) -> String {
    // The bootstrap's temporary password signs in once, into setup; once
    // set up (a wrong password then for this account), its own signs in.
    let (status, first, _) = common::opaque_login(
        c,
        base,
        username,
        ADMIN_TEMP_PASSWORD,
        "session",
        None,
        None,
    );
    if !status.is_success() {
        return login(c, base, username);
    }
    assert_eq!(first["requiresSetup"], true, "bootstrap admin: {first}");
    let setup_token = first["setupToken"].as_str().unwrap();
    let setup_payload = registration_payload(c, base, email, username, Some(&first));
    let setup = json_response(
        c.post(format!("{base}/api/v1/auth/complete-setup"))
            .bearer_auth(setup_token)
            .json(&setup_payload)
            .send()
            .unwrap(),
        "bootstrap admin setup",
    );
    assert_eq!(setup["role"], "breakGlassAdmin");
    setup["accessToken"].as_str().unwrap().to_string()
}

fn update_feature_mode(c: &Client, base: &str, admin: &str, feature: &str, mode: &str) -> Value {
    update_feature_policy(c, base, admin, feature, mode, true)
}

fn update_feature_policy(
    c: &Client,
    base: &str,
    admin: &str,
    feature: &str,
    mode: &str,
    global_enabled: bool,
) -> Value {
    let response = json_response(
        c.put(format!("{base}/api/v1/admin/federation"))
            .bearer_auth(admin)
            .json(&json!({
                "globalEnabled": global_enabled,
                "feature": feature,
                "mode": mode,
                "minimumTrust": "tofu"
            }))
            .send()
            .unwrap(),
        "update federation mode",
    );
    response["features"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["feature"] == feature)
        .unwrap()
        .clone()
}

fn drive_remote_user(c: &Client, base: &str, token: &str) -> Response {
    c.get(format!(
        "{base}/api/v1/accounts/by-address/{BOB_USERNAME}@b.test"
    ))
    .bearer_auth(token)
    .send()
    .unwrap()
}

fn update_federation_mode(c: &Client, base: &str, admin: &str, mode: &str) -> Value {
    update_feature_mode(c, base, admin, "chat", mode)
}

fn upsert_federation_rule(
    c: &Client,
    base: &str,
    admin: &str,
    domain: &str,
    inbound: &str,
    outbound: &str,
) -> Value {
    upsert_feature_rule(c, base, admin, "chat", domain, inbound, outbound)
}

fn upsert_feature_rule(
    c: &Client,
    base: &str,
    admin: &str,
    feature: &str,
    domain: &str,
    inbound: &str,
    outbound: &str,
) -> Value {
    json_response(
        c.put(format!(
            "{base}/api/v1/admin/federation/rules/{feature}/{domain}"
        ))
        .bearer_auth(admin)
        .json(&json!({
            "inbound": inbound,
            "outbound": outbound,
            "trustRequirement": "inherit"
        }))
        .send()
        .unwrap(),
        "upsert federation rule",
    )
}

fn delete_federation_rule(c: &Client, base: &str, admin: &str, domain: &str) -> Value {
    delete_feature_rule(c, base, admin, "chat", domain)
}

fn delete_feature_rule(c: &Client, base: &str, admin: &str, feature: &str, domain: &str) -> Value {
    json_response(
        c.delete(format!(
            "{base}/api/v1/admin/federation/rules/{feature}/{domain}"
        ))
        .bearer_auth(admin)
        .send()
        .unwrap(),
        "delete federation rule",
    )
}

/// Signs `name` in with OPAQUE: its access token.
fn login(c: &Client, base: &str, name: &str) -> String {
    common::sign_in(c, base, name, PASSWORD)["accessToken"]
        .as_str()
        .unwrap_or_else(|| panic!("sign-in of {name} answers a session"))
        .to_string()
}

/// The Chat credential of the account seeded by `email`'s device `device`,
/// the same in every phase.
fn test_credential(email: &str, device: u32) -> [u8; 32] {
    test_master_key(&format!("chat-credential:{email}:{device}"))
}

/// The Chat side of the account seeded by `email`, signed in with `token`,
/// before its first device.
fn chat_account(c: &Client, base: &str, token: &str, email: &str) -> ChatAccount {
    let keys = AccountIdentityKeysV1::derive(&test_roots(email).identity).unwrap();
    ChatAccount::from_keys(account_of(c, base, token), token, &keys)
}

/// Alice's one Chat device, as the setup phase registered it.
fn alice_device() -> ChatDevice {
    ChatDevice {
        id: 1,
        registration_id: ALICE_REGISTRATION_ID,
        credential: test_credential(ALICE_EMAIL, 1),
    }
}

/// Bob's Chat device `id` (1, or his second device's), as the setup phase
/// registered it.
fn bob_device(id: u32) -> ChatDevice {
    let slot = if id == 1 { 1 } else { 2 };
    ChatDevice {
        id,
        registration_id: match slot {
            1 => BOB_REGISTRATION_ID_1,
            _ => BOB_REGISTRATION_ID_2,
        },
        credential: test_credential(BOB_EMAIL, slot),
    }
}

/// The id of Bob's second Chat device, as the server gave it when the setup
/// phase linked it (the account's next id, after the one the interrupted
/// registration took).
fn bob_second_device() -> u32 {
    recall("bobSecondDevice")
        .as_u64()
        .expect("the setup phase kept Bob's second device") as u32
}

fn envelope(device_id: u32, registration_id: u32, content: &[u8]) -> Value {
    json!({
        "deviceId": device_id,
        "registrationId": registration_id,
        "envelopeType": "message",
        "suite": 1,
        "content": b64(content)
    })
}

/// Kept for a later phase (`KUTUP_FEDERATION_STATE`, a file the gate
/// script makes): what it needs to know while a server is down.
fn remember(key: &str, value: Value) {
    let path = std::env::var("KUTUP_FEDERATION_STATE").expect("KUTUP_FEDERATION_STATE");
    let mut state: Value = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!({}));
    state[key] = value;
    std::fs::write(&path, state.to_string()).unwrap();
}

fn recall(key: &str) -> Value {
    let path = std::env::var("KUTUP_FEDERATION_STATE").expect("KUTUP_FEDERATION_STATE");
    let state: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    state[key].clone()
}

/// Bob's account, as the setup phase found it.
fn bob_account() -> AccountRef {
    serde_json::from_value(recall("bob")).expect("the setup phase kept Bob's account")
}

/// The signed-in account (server and permanent id), as Chat names it.
fn account_of(c: &Client, base: &str, token: &str) -> AccountRef {
    let me = json_response(
        c.get(format!("{base}/api/v1/account"))
            .bearer_auth(token)
            .send()
            .unwrap(),
        "own account",
    );
    AccountRef::new(
        me["server"].as_str().unwrap(),
        me["accountId"].as_str().unwrap(),
    )
    .unwrap()
}

/// A plain mismatch from before wire version 2, as the outbox migration
/// leaves it (docs/plans/federation-outbox.md): under v1 B never recorded
/// the mismatched sequence N (its mark stayed at N-1), and A's row moved to
/// `closingSequence` at N with its stale request. Alice's corrected resend
/// then closes N first (B records its 409 there), goes under N+1 and is
/// delivered, and so is the send after it: nothing waits on N. Needs both
/// servers' databases (`KUTUP_FEDERATION_DB_A`, `KUTUP_FEDERATION_DB_B`).
fn closing_sequence_from_before_v2(
    c: &Client,
    a: &str,
    alice_token: &str,
    bob: &AccountRef,
    bob_2_id: u32,
) {
    let (Ok(db_a), Ok(db_b)) = (
        std::env::var("KUTUP_FEDERATION_DB_A"),
        std::env::var("KUTUP_FEDERATION_DB_B"),
    ) else {
        eprintln!("KUTUP_FEDERATION_DB_A / _B unset; skipping the closing-sequence case");
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let pool_a = runtime.block_on(sqlx::PgPool::connect(&db_a)).unwrap();
    let pool_b = runtime.block_on(sqlx::PgPool::connect(&db_b)).unwrap();
    let alice_id = json_response(
        c.get(format!("{a}/api/v1/account"))
            .bearer_auth(alice_token)
            .send()
            .unwrap(),
        "Alice's account",
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // B's mark for A's plain stream, and A's next sequence to B: in step.
    let mark: i64 = runtime
        .block_on(
            sqlx::query_scalar(
                "SELECT last_sequence FROM federation_inbound_state
                 WHERE kind = 'chat' AND origin = 'a.test'",
            )
            .fetch_one(&pool_b),
        )
        .unwrap();
    let next: i64 = runtime
        .block_on(
            sqlx::query_scalar(
                "SELECT next_sequence FROM federation_sequences
                 WHERE kind = 'chat' AND destination = 'b.test'",
            )
            .fetch_one(&pool_a),
        )
        .unwrap();
    assert_eq!(next, mark + 1, "A and B agree before the case");
    // As the migration leaves a v1 mismatch: A's row closing N with its
    // stale request (one device of Bob's two), B's mark at N-1.
    let send_id = "10000000-0000-4000-8000-000000000013";
    let device = alice_device().id;
    let stale = json!({
        "senderDeviceId": device,
        "sendId": send_id,
        "envelopes": [envelope(1, BOB_REGISTRATION_ID_1, b"stale-from-v1")],
    });
    runtime
        .block_on(async {
            let mut tx = pool_a.begin().await?;
            sqlx::query(
                "INSERT INTO federation_outbox
                     (kind, destination, sequence, idempotency_key, sender_account_id,
                      recipient_account_id, payload, state, error_class)
                 VALUES ('chat', 'b.test', $1, $2, $3::uuid, $4::uuid,
                         jsonb_build_object('request', $5::jsonb, 'sender', $3::text),
                         'pending', 'closingSequence')",
            )
            .bind(next)
            .bind(format!("{alice_id}:{device}:{send_id}"))
            .bind(&alice_id)
            .bind(&bob.account_id)
            .bind(&stale)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE federation_sequences SET next_sequence = $1
                 WHERE kind = 'chat' AND destination = 'b.test'",
            )
            .bind(next + 1)
            .execute(&mut *tx)
            .await?;
            tx.commit().await
        })
        .unwrap();
    // The corrected resend: N closed, then delivered under N+1.
    let corrected = b"corrected-after-v1-mismatch";
    json_response(
        send(
            c,
            a,
            alice_token,
            bob,
            send_id,
            vec![
                envelope(1, BOB_REGISTRATION_ID_1, corrected),
                envelope(bob_2_id, BOB_REGISTRATION_ID_2, corrected),
            ],
        ),
        "the corrected resend of a v1 mismatch",
    );
    // And the send after it.
    let after = b"after-a-closed-v1-sequence";
    json_response(
        send(
            c,
            a,
            alice_token,
            bob,
            "10000000-0000-4000-8000-000000000014",
            vec![
                envelope(1, BOB_REGISTRATION_ID_1, after),
                envelope(bob_2_id, BOB_REGISTRATION_ID_2, after),
            ],
        ),
        "a send after a closed v1 sequence",
    );
    // B recorded its mismatch at N, and took N+1 and N+2.
    let answered: Vec<(i64, i16)> = runtime
        .block_on(
            sqlx::query_as(
                "SELECT sequence, status FROM federation_inbound
                 WHERE kind = 'chat' AND origin = 'a.test' AND sequence >= $1
                 ORDER BY sequence",
            )
            .bind(next)
            .fetch_all(&pool_b),
        )
        .unwrap();
    assert_eq!(answered, [(next, 409), (next + 1, 200), (next + 2, 200)]);
}

fn send(
    c: &Client,
    base: &str,
    token: &str,
    recipient: &AccountRef,
    send_id: &str,
    envelopes: Vec<Value>,
) -> Response {
    let sender = alice_device();
    sender
        .auth(c.post(format!(
            "{base}/api/v1/chat/accounts/{}/messages?server={}",
            recipient.account_id, recipient.server
        )))
        .bearer_auth(token)
        .json(&json!({
            "senderDeviceId": sender.id,
            "sendId": send_id,
            "envelopes": envelopes
        }))
        .send()
        .unwrap()
}

fn mailbox(c: &Client, base: &str, token: &str, device_id: u32) -> Vec<Value> {
    let page = json_response(
        bob_device(device_id)
            .auth(c.get(format!(
                "{base}/api/v1/chat/messages?deviceId={device_id}&limit=100"
            )))
            .bearer_auth(token)
            .send()
            .unwrap(),
        "drain mailbox",
    );
    page["envelopes"].as_array().unwrap().clone()
}

fn assert_content_once(messages: &[Value], content: &[u8]) {
    let encoded = b64(content);
    assert_eq!(
        messages
            .iter()
            .filter(|message| message["content"] == encoded)
            .count(),
        1,
        "ciphertext must appear exactly once"
    );
}

/// A new file's multipart upload: `ciphertext` is revision `revision` of
/// it, committed inline (metadata revision 1, its content record under
/// `file_key`).
fn drive_upload_body(
    boundary: &str,
    file_id: &str,
    metadata_envelope: &str,
    file_key_envelope: &str,
    file_key: &[u8; 32],
    revision: &str,
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    // Every file carries its name hash (the server refuses one without).
    let name_hash = common::test_name_hash(file_id);
    let revision_content = common::sealed_revision_content(file_id, file_key, revision, 1);
    for (name, value) in [
        ("fileId", file_id),
        ("nameHash", name_hash.as_str()),
        ("metadataEnvelope", metadata_envelope),
        ("metadataRevision", "1"),
        ("fileKeyEnvelope", file_key_envelope),
        ("revisionId", revision),
        ("revisionContentEnvelope", revision_content.as_str()),
    ] {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"ciphertext\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(ciphertext);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

/// An album's record across servers (docs/plans/photos-tags-album-details.md):
/// Alice on A sets her album's cover and order and shares it with Bob on B,
/// whose server relays the sealed record and the items' added times.
fn album_record_across_servers(c: &Client, a: &str, b: &str, alice_token: &str, bob_token: &str) {
    use kutup_crypto::album_record::{
        decode_album_record, encode_album_record, AlbumOrder, AlbumRecordV1,
    };
    let alice_roots = test_roots(ALICE_EMAIL);
    let alice_identity = AccountIdentityKeysV1::derive(&alice_roots.identity).unwrap();
    let owner = json_response(
        c.get(format!("{a}/api/v1/account"))
            .bearer_auth(alice_token)
            .send()
            .unwrap(),
        "album owner",
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let album_id = Uuid::new_v4().to_string();
    let album_key = [0x5a; 32];
    let created = c
        .post(format!("{a}/api/v1/photos/albums"))
        .bearer_auth(alice_token)
        .json(&json!({
            "id": album_id,
            "nameEnvelope": drive_envelope::seal_b64(
                b"Coast",
                &album_key,
                DriveEnvelopeContextV1::new(DriveEnvelopePurpose::CollectionName, 1, 1, &album_id, &owner).unwrap(),
            )
            .unwrap(),
            "ownerKeyEnvelope": drive_envelope::seal_under_drive_root(
                &album_key,
                &alice_roots.drive,
                DriveEnvelopeContextV1::owner_collection_key(&album_id, &owner, 1, alice_roots.drive_generation).unwrap(),
            )
            .unwrap(),
            "epochStatement": CollectionEpochStatementV1::create(&album_id, &owner, 1, None, &album_key, alice_identity.authority_signing_key())
                .unwrap()
                .encode_b64(),
        }))
        .send()
        .unwrap();
    assert!(
        created.status().is_success(),
        "create album: {}",
        created.status()
    );
    let cover = Uuid::new_v4().to_string();
    let record = encode_album_record(&AlbumRecordV1 {
        cover_file_id: Some(cover.clone()),
        order: AlbumOrder::Oldest,
        ..Default::default()
    })
    .unwrap();
    let context = DriveEnvelopeContextV1::album_record(&album_id, &owner, 1, 1).unwrap();
    let put = c
        .put(format!("{a}/api/v1/photos/albums/{album_id}/record"))
        .bearer_auth(alice_token)
        .json(&json!({
            "envelope": drive_envelope::seal_b64(&record, &album_key, context).unwrap(),
            "revision": 1,
            "keyEpoch": 1,
        }))
        .send()
        .unwrap();
    assert_eq!(put.status(), StatusCode::NO_CONTENT);

    let remote_user = json_response(drive_remote_user(c, a, alice_token), "album recipient");
    let alice_ref = AccountRef::new("a.test", &owner).unwrap();
    let bob_ref = AccountRef::new("b.test", remote_user["accountId"].as_str().unwrap()).unwrap();
    let named_share = NamedShareEnvelopeV1::seal(
        &album_key,
        &album_id,
        1,
        &alice_ref,
        &alice_identity.incarnation_id(),
        alice_identity.drive_signing_key(),
        &bob_ref,
        remote_user["accountIncarnationId"].as_str().unwrap(),
        &STANDARD
            .decode(remote_user["driveXwingPublicKey"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()
    .encode_b64()
    .unwrap();
    let share = json_response(
        c.post(format!(
            "{a}/api/v1/drive/collections/{album_id}/federated-shares"
        ))
        .bearer_auth(alice_token)
        .json(&json!({
            "recipientServer": "b.test",
            "recipientAccountId": bob_ref.account_id,
            "namedShareEnvelope": named_share,
            "canUpload": false,
            "canDelete": false,
            "uploadQuotaBytes": null
        }))
        .send()
        .unwrap(),
        "share the album across servers",
    );
    let accepted = json_response(
        c.post(format!("{b}/api/v1/drive/federation/folder-shares"))
            .bearer_auth(bob_token)
            .json(&json!({
                "server": "a.test",
                "capability": invite_capability(share["inviteUrl"].as_str().unwrap()),
            }))
            .send()
            .unwrap(),
        "accept the album",
    );
    let incoming = accepted["id"].as_str().unwrap();
    assert_eq!(accepted["collectionKind"], "album");

    // B relays the record, still sealed; Bob opens it with the album key.
    let relayed = json_response(
        c.get(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming}/album-record"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap(),
        "the album's record across servers",
    );
    assert_eq!(relayed["revision"], 1);
    assert_eq!(relayed["keyEpoch"], 1);
    let opened =
        drive_envelope::open_b64(relayed["envelope"].as_str().unwrap(), &album_key, context)
            .unwrap();
    let opened = decode_album_record(&opened).unwrap();
    assert_eq!(opened.cover_file_id.as_deref(), Some(cover.as_str()));
    assert_eq!(opened.order, AlbumOrder::Oldest);
    // An album with nothing in it lists no items, through the same share.
    let items = json_response(
        c.get(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming}/album"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap(),
        "the album's items across servers",
    );
    assert_eq!(items, json!([]));

    // The album goes, and its share with it: B relays that it is gone, and
    // no outgoing Drive share is left for the checks after Drive.
    let deleted = c
        .delete(format!("{a}/api/v1/photos/albums/{album_id}"))
        .bearer_auth(alice_token)
        .send()
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
    let gone = c
        .get(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming}/album-record"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap();
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
}

fn drive_round_trip(
    c: &Client,
    a: &str,
    b: &str,
    alice_token: &str,
    bob_token: &str,
    admins: (&str, &str),
) {
    let alice_roots = test_roots(ALICE_EMAIL);
    let alice_identity = AccountIdentityKeysV1::derive(&test_roots(ALICE_EMAIL).identity).unwrap();
    let bob_identity = AccountIdentityKeysV1::derive(&test_roots(BOB_EMAIL).identity).unwrap();
    let alice_me = json_response(
        c.get(format!("{a}/api/v1/account"))
            .bearer_auth(alice_token)
            .send()
            .unwrap(),
        "get Drive collection owner",
    );
    let owner_account_id = alice_me["id"].as_str().unwrap();
    let collection_id = uuid::Uuid::new_v4().to_string();
    let collection_key = [0x45; 32];
    let owner_key_context = DriveEnvelopeContextV1::owner_collection_key(
        &collection_id,
        owner_account_id,
        1,
        alice_roots.drive_generation,
    )
    .unwrap();
    let name_context = DriveEnvelopeContextV1::new(
        DriveEnvelopePurpose::CollectionName,
        1,
        1,
        &collection_id,
        owner_account_id,
    )
    .unwrap();
    let owner_key_envelope = drive_envelope::seal_under_drive_root(
        &collection_key,
        &alice_roots.drive,
        owner_key_context,
    )
    .unwrap();
    let name_envelope =
        drive_envelope::seal_b64(b"Federated V2 collection", &collection_key, name_context)
            .unwrap();
    let epoch_statement = CollectionEpochStatementV1::create(
        &collection_id,
        owner_account_id,
        1,
        None,
        &collection_key,
        alice_identity.authority_signing_key(),
    )
    .unwrap();
    let epoch_statement_hash = epoch_statement.statement_hash();
    let created = json_response(
        c.post(format!("{a}/api/v1/drive/collections"))
            .bearer_auth(alice_token)
            .json(&json!({
                "id": collection_id,
                "nameEnvelope": name_envelope,
                "ownerKeyEnvelope": owner_key_envelope,
                "epochStatement": epoch_statement.encode_b64(),
                "nameHash": collection_id.replace('-', "").repeat(2),
                "nameHashGeneration": alice_roots.drive_generation.get()
            }))
            .send()
            .unwrap(),
        "create Drive collection",
    );
    assert_eq!(created["id"], collection_id);
    let collection = json_response(
        c.get(format!("{a}/api/v1/drive/collections/{collection_id}"))
            .bearer_auth(alice_token)
            .send()
            .unwrap(),
        "read owned Drive collection",
    );
    assert_eq!(collection["keyEpoch"], 1);
    assert_eq!(collection["nameRevision"], 1);
    assert_eq!(collection["epochStatementHash"], epoch_statement_hash);
    assert_eq!(
        drive_envelope::open_under_drive_root(
            collection["ownerKeyEnvelope"].as_str().unwrap(),
            &alice_roots.drive,
            owner_key_context,
        )
        .unwrap()
        .to_vec(),
        collection_key
    );
    assert_eq!(
        drive_envelope::open_b64(
            collection["nameEnvelope"].as_str().unwrap(),
            &collection_key,
            name_context,
        )
        .unwrap(),
        b"Federated V2 collection"
    );

    // Public links reuse the same typed Drive envelope implementation while
    // keeping the random link key exclusively in the URL fragment.
    let link_key = [0x4c; 32];
    let public_link_context = DriveEnvelopeContextV1::new(
        DriveEnvelopePurpose::PublicLinkCollectionKey,
        1,
        1,
        &collection_id,
        owner_account_id,
    )
    .unwrap();
    let public_link_envelope =
        drive_envelope::seal_b64(&collection_key, &link_key, public_link_context).unwrap();
    let public_link_id = uuid::Uuid::new_v4().to_string();
    let public_link = json_response(
        c.post(format!("{a}/api/v1/drive/public-links/"))
            .bearer_auth(alice_token)
            .json(&json!({
                "id": public_link_id,
                "shareType": "collection",
                "targetId": collection_id,
                "collectionKeyEnvelope": public_link_envelope,
                "ownerLinkKeyEnvelope": drive_envelope::seal_under_drive_root(
                    &link_key,
                    &alice_roots.drive,
                    DriveEnvelopeContextV1::owner_link_key(
                        &public_link_id,
                        owner_account_id,
                        alice_roots.drive_generation,
                    )
                    .unwrap(),
                )
                .unwrap(),
            }))
            .send()
            .unwrap(),
        "create public Drive share",
    );
    let public_link_token = public_link["token"].as_str().unwrap();
    let public_link_record = json_response(
        c.get(format!("{a}/api/v1/drive/public-links/{public_link_token}"))
            .send()
            .unwrap(),
        "read public Drive share",
    );
    assert_eq!(public_link_record["targetId"], collection_id);
    assert_eq!(public_link_record["ownerAccountId"], owner_account_id);
    assert_eq!(public_link_record["collectionKeyEpoch"], 1);
    assert_eq!(
        drive_envelope::open_b64(
            public_link_record["collectionKeyEnvelope"]
                .as_str()
                .unwrap(),
            &link_key,
            public_link_context,
        )
        .unwrap(),
        collection_key
    );
    let stale_public_envelope = drive_envelope::seal_b64(
        &collection_key,
        &link_key,
        DriveEnvelopeContextV1::new(
            DriveEnvelopePurpose::PublicLinkCollectionKey,
            2,
            1,
            &collection_id,
            owner_account_id,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        c.post(format!("{a}/api/v1/drive/public-links/"))
            .bearer_auth(alice_token)
            .json(&json!({
                "shareType": "collection",
                "targetId": collection_id,
                "collectionKeyEnvelope": stale_public_envelope,
            }))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        400
    );

    let remote_user = json_response(
        drive_remote_user(c, a, alice_token),
        "signed Drive remote user lookup",
    );
    assert_eq!(remote_user["username"], BOB_USERNAME);
    assert_eq!(remote_user["server"], "b.test");
    assert_eq!(remote_user["account"], "bobfed@b.test");
    assert_eq!(
        remote_user["driveXwingPublicKey"],
        b64(&bob_identity.drive_xwing_public_key())
    );
    assert_eq!(
        remote_user["driveSigningPublicKey"],
        b64(&bob_identity.drive_signing_public_key())
    );
    assert_eq!(
        remote_user["accountAuthorityPublicKey"],
        b64(&bob_identity.authority_public_key())
    );
    assert_eq!(
        remote_user["accountIncarnationId"],
        bob_identity.incarnation_id()
    );
    // The two people, as every share names them: server and account id.
    let alice_ref = AccountRef::new("a.test", owner_account_id).unwrap();
    let bob_ref = AccountRef::new("b.test", remote_user["accountId"].as_str().unwrap()).unwrap();
    // The same account by its id, asked of B through A (federation, never
    // a URL from the query): the address now and the same keys.
    let by_id = json_response(
        c.get(format!("{a}/api/v1/accounts/{}", bob_ref.account_id))
            .query(&[("server", "b.test")])
            .bearer_auth(alice_token)
            .send()
            .unwrap(),
        "Drive account by id across servers",
    );
    assert_eq!(by_id["server"], "b.test");
    assert_eq!(by_id["accountId"], bob_ref.account_id.as_str());
    assert_eq!(by_id["account"], "bobfed@b.test");
    assert_eq!(by_id["driveKeyBinding"], remote_user["driveKeyBinding"]);
    let nobody = Uuid::new_v4();
    assert_eq!(
        c.get(format!("{a}/api/v1/accounts/{nobody}"))
            .query(&[("server", "b.test")])
            .bearer_auth(alice_token)
            .send()
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let recipient_hpke = STANDARD
        .decode(remote_user["driveXwingPublicKey"].as_str().unwrap())
        .unwrap();
    let named_share = NamedShareEnvelopeV1::seal(
        &collection_key,
        &collection_id,
        1,
        &alice_ref,
        &alice_identity.incarnation_id(),
        alice_identity.drive_signing_key(),
        &bob_ref,
        remote_user["accountIncarnationId"].as_str().unwrap(),
        &recipient_hpke,
    )
    .unwrap()
    .encode_b64()
    .unwrap();

    let share = json_response(
        c.post(format!(
            "{a}/api/v1/drive/collections/{collection_id}/federated-shares"
        ))
        .bearer_auth(alice_token)
        .json(&json!({
            "recipientServer": "b.test",
            "recipientAccountId": bob_ref.account_id,
            "namedShareEnvelope": named_share,
            "canUpload": true,
            "canDelete": true,
            "uploadQuotaBytes": 1048576
        }))
        .send()
        .unwrap(),
        "create federated Drive share",
    );
    let invite_url = share["inviteUrl"].as_str().unwrap();
    assert!(!invite_url.contains("/invite/"));
    let invite = url::Url::parse(invite_url).unwrap();
    assert_eq!(invite.path(), "/invite");
    let invite_values: std::collections::HashMap<_, _> =
        url::form_urlencoded::parse(invite.fragment().unwrap().as_bytes())
            .into_owned()
            .collect();
    assert_eq!(invite_values["server"], "a.test");
    let capability = &invite_values["capability"];
    assert!(capability.len() >= 32);

    let accepted = json_response(
        c.post(format!("{b}/api/v1/drive/federation/folder-shares"))
            .bearer_auth(bob_token)
            .json(&json!({"server": "a.test", "capability": capability}))
            .send()
            .unwrap(),
        "accept federated Drive share",
    );
    assert_eq!(accepted["remoteDomain"], "a.test");
    let incoming_id = accepted["id"].as_str().unwrap();

    let incoming = json_response(
        c.get(format!("{b}/api/v1/drive/federation/folder-shares"))
            .bearer_auth(bob_token)
            .send()
            .unwrap(),
        "list incoming Drive shares",
    );
    assert_eq!(incoming.as_array().unwrap().len(), 1);
    assert!(incoming[0].get("capability").is_none());
    assert!(incoming[0].get("remoteCapability").is_none());
    assert_eq!(incoming[0]["remoteCollectionId"], collection_id);
    assert_eq!(incoming[0]["epochStatementHash"], epoch_statement_hash);
    let accepted_share =
        NamedShareEnvelopeV1::decode_b64(incoming[0]["namedShareEnvelope"].as_str().unwrap())
            .unwrap();
    assert_eq!(
        accepted_share
            .open(
                &collection_id,
                1,
                &alice_ref,
                &alice_identity.incarnation_id(),
                &alice_identity.drive_signing_public_key(),
                &bob_ref,
                &bob_identity.incarnation_id(),
                bob_identity.drive_xwing_private_key(),
            )
            .unwrap(),
        collection_key
    );
    let accepted_epoch =
        CollectionEpochStatementV1::decode_b64(incoming[0]["epochStatement"].as_str().unwrap())
            .unwrap();
    accepted_epoch
        .verify_authority(&alice_identity.authority_public_key())
        .unwrap();
    accepted_epoch
        .verify_current_binding(&collection_id, owner_account_id, 1)
        .unwrap();
    accepted_epoch
        .verify_collection_key(&collection_key)
        .unwrap();
    assert_eq!(accepted_epoch.statement_hash(), epoch_statement_hash);
    drive_profile_key_exchange(
        c,
        a,
        b,
        alice_token,
        bob_token,
        (&alice_ref, &alice_identity),
        (&bob_ref, &bob_identity),
    );
    assert_eq!(
        drive_envelope::open_b64(
            incoming[0]["nameEnvelope"].as_str().unwrap(),
            &collection_key,
            DriveEnvelopeContextV1::new(
                DriveEnvelopePurpose::CollectionName,
                1,
                1,
                &collection_id,
                owner_account_id,
            )
            .unwrap(),
        )
        .unwrap(),
        b"Federated V2 collection"
    );

    let empty = json_response(
        c.get(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/files"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap(),
        "list empty remote Drive share",
    );
    assert!(empty.as_array().unwrap().is_empty());

    let boundary = "kutup-drive-live-boundary";
    let plaintext = b"phase-d-encrypted-drive-object";
    let proposed_file_id = uuid::Uuid::new_v4().to_string();
    let file_key = [0x46; 32];
    let file_key_envelope = drive_envelope::seal_b64(
        &file_key,
        &collection_key,
        DriveEnvelopeContextV1::file_key(&proposed_file_id, &collection_id, 1, 1).unwrap(),
    )
    .unwrap();
    let metadata_plaintext = br#"{"name":"federated.txt","mimeType":"text/plain","size":31}"#;
    let metadata_envelope = drive_envelope::seal_b64(
        metadata_plaintext,
        &file_key,
        DriveEnvelopeContextV1::file_metadata(&proposed_file_id, 1, 1).unwrap(),
    )
    .unwrap();
    let revision = common::uuid();
    let ciphertext = common::block_blob(&proposed_file_id, &file_key, &revision, 1, plaintext);
    let upload_body = drive_upload_body(
        boundary,
        &proposed_file_id,
        &metadata_envelope,
        &file_key_envelope,
        &file_key,
        &revision,
        &ciphertext,
    );
    // Each call names itself, with how long it took, so a hang says which.
    let upload = |body: Vec<u8>, what: &str| {
        let started = std::time::Instant::now();
        let response = c
            .post(format!(
                "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/files"
            ))
            .bearer_auth(bob_token)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .unwrap_or_else(|error| {
                panic!(
                    "federated Drive upload ({what}) after {:?}: {error}",
                    started.elapsed()
                )
            });
        eprintln!(
            "federated Drive upload ({what}): {} in {:?}",
            response.status(),
            started.elapsed()
        );
        response
    };
    let relocated = drive_upload_body(
        boundary,
        &uuid::Uuid::new_v4().to_string(),
        &metadata_envelope,
        &file_key_envelope,
        &file_key,
        &revision,
        &ciphertext,
    );
    assert_eq!(
        upload(relocated, "relocated file id").status().as_u16(),
        400
    );
    let blob_relocation_id = uuid::Uuid::new_v4().to_string();
    let blob_relocation_file_key = drive_envelope::seal_b64(
        &file_key,
        &collection_key,
        DriveEnvelopeContextV1::file_key(&blob_relocation_id, &collection_id, 1, 1).unwrap(),
    )
    .unwrap();
    let blob_relocation_metadata = drive_envelope::seal_b64(
        metadata_plaintext,
        &file_key,
        DriveEnvelopeContextV1::file_metadata(&blob_relocation_id, 1, 1).unwrap(),
    )
    .unwrap();
    let relocated_blob = drive_upload_body(
        boundary,
        &blob_relocation_id,
        &blob_relocation_metadata,
        &blob_relocation_file_key,
        &file_key,
        &revision,
        &ciphertext,
    );
    assert_eq!(
        upload(relocated_blob, "relocated blob").status().as_u16(),
        400
    );
    let first_upload = json_response(
        upload(upload_body.clone(), "first upload"),
        "federated Drive upload",
    );
    let retried_upload = json_response(
        upload(upload_body, "idempotent retry"),
        "idempotent Drive upload retry",
    );
    assert_eq!(first_upload["id"], retried_upload["id"]);
    let file_id = first_upload["id"].as_str().unwrap();
    assert_eq!(file_id, proposed_file_id);

    let files = json_response(
        c.get(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/files"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap(),
        "list populated remote Drive share",
    );
    assert_eq!(files.as_array().unwrap().len(), 1);
    assert_eq!(files[0]["id"], file_id);
    assert_eq!(files[0]["metadataEnvelope"], metadata_envelope);
    assert_eq!(files[0]["fileKeyEnvelope"], file_key_envelope);
    assert_eq!(files[0]["keyEpoch"], 1);
    assert_eq!(files[0]["metadataRevision"], 1);
    assert_eq!(
        drive_envelope::open_b64(
            files[0]["fileKeyEnvelope"].as_str().unwrap(),
            &collection_key,
            DriveEnvelopeContextV1::file_key(file_id, &collection_id, 1, 1).unwrap(),
        )
        .unwrap(),
        file_key,
    );
    assert_eq!(
        drive_envelope::open_b64(
            files[0]["metadataEnvelope"].as_str().unwrap(),
            &file_key,
            DriveEnvelopeContextV1::file_metadata(file_id, 1, 1).unwrap(),
        )
        .unwrap(),
        metadata_plaintext,
    );

    let download = c
        .get(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/files/{file_id}/content"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap();
    assert_eq!(download.status().as_u16(), 200);
    let etag = download
        .headers()
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .expect("the owner's ETag is relayed");
    assert_eq!(download.bytes().unwrap().as_ref(), ciphertext.as_slice());

    // Ranged reads across servers (docs/plans/drive-block-format.md §3): the
    // range goes in the signed query, the owner signs the part, and the
    // relay checks it is the one asked.
    let ranged_of = |file_id: &str, range: &str, if_range: Option<&str>| {
        let mut request = c
            .get(format!(
                "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/files/{file_id}/content"
            ))
            .bearer_auth(bob_token)
            .header("Range", range);
        if let Some(tag) = if_range {
            request = request.header("If-Range", tag);
        }
        request.send().unwrap()
    };
    let ranged = |range: &str, if_range: Option<&str>| ranged_of(file_id, range, if_range);
    let total = ciphertext.len();
    let part = ranged("bytes=3-9", None);
    assert_eq!(part.status().as_u16(), 206);
    assert_eq!(
        part.headers()["content-range"].to_str().unwrap(),
        format!("bytes 3-9/{total}")
    );
    assert_eq!(part.bytes().unwrap().as_ref(), &ciphertext[3..10]);
    let tail = ranged("bytes=-5", Some(&etag));
    assert_eq!(tail.status().as_u16(), 206);
    assert_eq!(tail.bytes().unwrap().as_ref(), &ciphertext[total - 5..]);
    let other = ranged(
        "bytes=0-1",
        Some("\"00000000-0000-4000-8000-000000000000\""),
    );
    assert_eq!(
        other.status().as_u16(),
        200,
        "a range of other content reads whole"
    );
    assert_eq!(other.bytes().unwrap().as_ref(), ciphertext.as_slice());
    let past = ranged(&format!("bytes={total}-"), None);
    assert_eq!(past.status().as_u16(), 416);

    // A file larger than one part, read through peers whose part limits
    // differ: the relay cuts the range to its own limit before it signs it,
    // takes a suffix's last part, and takes a whole answer back when its
    // If-Range names other content.
    let part_limit = |base: &str, admin: &str, bytes: i64| {
        let r = c
            .put(format!("{base}/api/v1/admin/settings"))
            .bearer_auth(admin)
            .json(&json!({ "driveStreamResponseMaxBytes": bytes }))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "part limit {bytes} on {base}");
    };
    let (admin_a, admin_b) = admins;
    let relay_part = 4_718_592usize;
    part_limit(a, admin_a, 16 * 1024 * 1024);
    part_limit(b, admin_b, relay_part as i64);
    let big_id = uuid::Uuid::new_v4().to_string();
    let big_plain: Vec<u8> = (0..10 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let big_revision = common::uuid();
    let big = common::block_blob(&big_id, &file_key, &big_revision, 1, &big_plain);
    let big_upload = drive_upload_body(
        boundary,
        &big_id,
        &drive_envelope::seal_b64(
            metadata_plaintext,
            &file_key,
            DriveEnvelopeContextV1::file_metadata(&big_id, 1, 1).unwrap(),
        )
        .unwrap(),
        &drive_envelope::seal_b64(
            &file_key,
            &collection_key,
            DriveEnvelopeContextV1::file_key(&big_id, &collection_id, 1, 1).unwrap(),
        )
        .unwrap(),
        &file_key,
        &big_revision,
        &big,
    );
    // Past the share's 1 MiB upload quota: the owner stores it on her own
    // server, in the shared folder.
    let mut owner_upload = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"collectionId\"\r\n\r\n{collection_id}\r\n"
    )
    .into_bytes();
    owner_upload.extend_from_slice(&big_upload);
    json_response(
        c.post(format!("{a}/api/v1/drive/files"))
            .bearer_auth(alice_token)
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(owner_upload)
            .send()
            .unwrap(),
        "large Drive upload by the owner",
    );
    let big_total = big.len();
    let first = ranged_of(&big_id, "bytes=0-", None);
    assert_eq!(
        first.status().as_u16(),
        206,
        "an open range through a smaller relay"
    );
    assert_eq!(
        first.headers()["content-range"].to_str().unwrap(),
        format!("bytes 0-{}/{big_total}", relay_part - 1)
    );
    assert_eq!(first.bytes().unwrap().as_ref(), &big[..relay_part]);
    let end = ranged_of(&big_id, "bytes=-6000000", None);
    assert_eq!(end.status().as_u16(), 206, "a suffix longer than one part");
    assert_eq!(
        end.headers()["content-range"].to_str().unwrap(),
        format!(
            "bytes {}-{}/{big_total}",
            big_total - relay_part,
            big_total - 1
        )
    );
    assert_eq!(
        end.bytes().unwrap().as_ref(),
        &big[big_total - relay_part..]
    );
    let stale = ranged_of(
        &big_id,
        "bytes=0-1",
        Some("\"00000000-0000-4000-8000-000000000000\""),
    );
    assert_eq!(stale.status().as_u16(), 200, "a stale If-Range reads whole");
    assert_eq!(stale.bytes().unwrap().len(), big_total);
    part_limit(a, admin_a, 5 * 1024 * 1024);
    part_limit(b, admin_b, 5 * 1024 * 1024);

    let delete = || {
        c.delete(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/files/{file_id}"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap()
    };
    assert_eq!(delete().status().as_u16(), 204);
    assert_eq!(delete().status().as_u16(), 204);

    // --- Rotation (docs/plans/drive-share-revocation.md): the owner moves
    // the folder to a new key and keeps Bob; Bob's server follows it only
    // along the signed history. Then the owner removes Bob. ---
    let rotation_ctx = |purpose, epoch, revision| {
        DriveEnvelopeContextV1::new(purpose, epoch, revision, &collection_id, owner_account_id)
            .unwrap()
    };
    let access = json_response(
        c.get(format!(
            "{a}/api/v1/drive/collections/{collection_id}/access"
        ))
        .bearer_auth(alice_token)
        .send()
        .unwrap(),
        "folder access",
    );
    let fed_share = &access["federatedShares"][0];
    let fed_share_id = fed_share["id"].as_str().unwrap().to_string();
    assert_eq!(
        fed_share["recipientIncarnationId"],
        bob_identity.incarnation_id()
    );
    let name_revision = json_response(
        c.get(format!("{a}/api/v1/drive/collections/{collection_id}"))
            .bearer_auth(alice_token)
            .send()
            .unwrap(),
        "read folder",
    )["nameRevision"]
        .as_u64()
        .unwrap();
    let bob_share_at = |key: &[u8; 32], epoch: u32| {
        NamedShareEnvelopeV1::seal(
            key,
            &collection_id,
            epoch,
            &alice_ref,
            &alice_identity.incarnation_id(),
            alice_identity.drive_signing_key(),
            &bob_ref,
            &bob_identity.incarnation_id(),
            &bob_identity.drive_xwing_public_key(),
        )
        .unwrap()
        .encode_b64()
        .unwrap()
    };
    let rotation = |epoch: u32,
                    previous_key: &[u8; 32],
                    key: &[u8; 32],
                    previous_hash: &str,
                    revision: u64,
                    keep_bob: bool|
     -> (CollectionEpochStatementV1, u16) {
        let statement = CollectionEpochStatementV1::create(
            &collection_id,
            owner_account_id,
            epoch,
            Some(previous_hash),
            key,
            alice_identity.authority_signing_key(),
        )
        .unwrap();
        let status = c
            .post(format!("{a}/api/v1/drive/collections/{collection_id}/rotate"))
            .bearer_auth(alice_token)
            .json(&json!({
                "fromEpoch": epoch - 1,
                "epochStatement": statement.encode_b64(),
                "ownerKeyEnvelope": drive_envelope::seal_under_drive_root(key, &alice_roots.drive,
                    DriveEnvelopeContextV1::owner_collection_key(&collection_id, owner_account_id, epoch,
                        alice_roots.drive_generation).unwrap()).unwrap(),
                "previousKeyEnvelope": kutup_crypto::collection_keyring::seal_previous_key(
                    previous_key, key, &collection_id, owner_account_id, epoch).unwrap(),
                "nameEnvelope": drive_envelope::seal_b64(b"Federated V2 collection", key,
                    rotation_ctx(DriveEnvelopePurpose::CollectionName, epoch, revision)).unwrap(),
                "publicLinks": [{
                    "id": public_link_id,
                    "collectionKeyEnvelope": drive_envelope::seal_b64(key, &link_key,
                        rotation_ctx(DriveEnvelopePurpose::PublicLinkCollectionKey, epoch, 1)).unwrap(),
                }],
                "federatedShares": if keep_bob {
                    json!([{ "id": fed_share_id, "namedShareEnvelope": bob_share_at(key, epoch) }])
                } else {
                    json!([])
                },
                "removed": { "federatedShares": if keep_bob { json!([]) } else { json!([fed_share_id]) } },
            }))
            .send()
            .unwrap()
            .status()
            .as_u16();
        (statement, status)
    };
    let key2 = [0x52; 32];
    let (statement2, status) = rotation(
        2,
        &collection_key,
        &key2,
        &epoch_statement_hash,
        name_revision + 1,
        true,
    );
    assert_eq!(status, 200, "rotate keeping the federated recipient");

    // Bob's server follows: the refreshed share opens to the new key.
    let refreshed = json_response(
        c.post(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/refresh"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap(),
        "refresh federated share",
    );
    assert_eq!(refreshed["keyEpoch"], 2);
    assert_eq!(refreshed["epochStatementHash"], statement2.statement_hash());
    let opened =
        NamedShareEnvelopeV1::decode_b64(refreshed["namedShareEnvelope"].as_str().unwrap())
            .unwrap()
            .open(
                &collection_id,
                2,
                &alice_ref,
                &alice_identity.incarnation_id(),
                &alice_identity.drive_signing_public_key(),
                &bob_ref,
                &bob_identity.incarnation_id(),
                bob_identity.drive_xwing_private_key(),
            )
            .unwrap();
    assert_eq!(opened.as_slice(), key2.as_slice());
    // And its history, relayed from the owner's server, unlocks the old key.
    let chain = json_response(
        c.get(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/epochs"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap(),
        "federated folder key history",
    );
    let links: Vec<kutup_crypto::collection_keyring::EpochLinkV1> = chain
        .as_array()
        .unwrap()
        .iter()
        .map(|l| kutup_crypto::collection_keyring::EpochLinkV1 {
            epoch: l["epoch"].as_u64().unwrap() as u32,
            statement: l["epochStatement"].as_str().unwrap().to_string(),
            previous_key_envelope: l["previousKeyEnvelope"].as_str().map(str::to_string),
        })
        .collect();
    let keys = kutup_crypto::collection_keyring::unlock(
        &key2,
        &collection_id,
        owner_account_id,
        &alice_identity.authority_public_key(),
        &links,
    )
    .unwrap();
    assert_eq!(keys[0].as_slice(), collection_key.as_slice());

    // The owner removes Bob: his server can no longer follow or list.
    let key3 = [0x53; 32];
    let (_, status) = rotation(
        3,
        &key2,
        &key3,
        &statement2.statement_hash(),
        name_revision + 2,
        false,
    );
    assert_eq!(status, 200, "rotate removing the federated recipient");
    let refresh_after = c
        .post(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/refresh"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap()
        .status()
        .as_u16();
    assert!(
        refresh_after >= 400,
        "a removed recipient cannot refresh ({refresh_after})"
    );
    let list_after = c
        .get(format!(
            "{b}/api/v1/drive/federation/folder-shares/{incoming_id}/files"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap()
        .status()
        .as_u16();
    assert!(
        list_after >= 400,
        "a removed recipient cannot list ({list_after})"
    );

    let raw_url_share = c
        .post(format!(
            "{a}/api/v1/drive/collections/{collection_id}/federated-shares"
        ))
        .bearer_auth(alice_token)
        .json(&json!({
            "recipientServer": "http://b.test",
            "recipientAccountId": Uuid::new_v4().to_string(),
            "namedShareEnvelope": "not-reached-because-the-domain-is-invalid",
            "canUpload": false,
            "canDelete": false
        }))
        .send()
        .unwrap();
    assert_eq!(raw_url_share.status().as_u16(), 400);
    assert_eq!(
        c.get(format!("{a}/api/fed/v2/drive/folder-shares/invite"))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    for legacy in [
        "/api/fed/v2/users?username=bobfed",
        "/api/fed/v2/invites/legacy-token",
        "/api/fed/v2/shares/legacy-token/files",
        "/api/fed-proxy/incoming",
    ] {
        assert_eq!(
            c.get(format!("{a}{legacy}"))
                .send()
                .unwrap()
                .status()
                .as_u16(),
            404,
            "legacy route {legacy} must be absent"
        );
    }
}

/// People who share a folder across servers hand each other their profile
/// keys (docs/plans/unified-profile.md): each way, only between them, and
/// only as themselves.
fn drive_profile_key_exchange(
    c: &Client,
    a: &str,
    b: &str,
    alice_token: &str,
    bob_token: &str,
    (alice_ref, alice): (&AccountRef, &AccountIdentityKeysV1),
    (bob_ref, bob): (&AccountRef, &AccountIdentityKeysV1),
) {
    let alice_to_bob = ProfileKeyParties {
        sender: alice_ref,
        sender_incarnation_id: &alice.incarnation_id(),
        recipient: bob_ref,
        recipient_incarnation_id: &bob.incarnation_id(),
    };
    let bob_to_alice = ProfileKeyParties {
        sender: bob_ref,
        sender_incarnation_id: &bob.incarnation_id(),
        recipient: alice_ref,
        recipient_incarnation_id: &alice.incarnation_id(),
    };
    let alice_key = [0x61; 32];
    let bob_key = [0x62; 32];
    let alice_version = "a1".repeat(32);
    let bob_version = "b2".repeat(32);
    let seal = |key: &[u8; 32],
                parties: &ProfileKeyParties<'_>,
                from: &AccountIdentityKeysV1,
                to: &AccountIdentityKeysV1| {
        ProfileKeyEnvelopeV1::seal(
            key,
            parties,
            from.drive_signing_key(),
            &to.drive_xwing_public_key(),
        )
        .unwrap()
        .encode_b64()
        .unwrap()
    };
    // To a person by their server and account id.
    let put = |base: &str, token: &str, recipient: &AccountRef, envelope: &str, version: &str| {
        c.put(format!("{base}/api/v1/drive/profile-keys"))
            .bearer_auth(token)
            .json(&json!({
                "recipientServer": recipient.server,
                "recipientAccountId": recipient.account_id,
                "envelope": envelope,
                "profileVersion": version,
            }))
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    let person = |base: &str, token: &str, who: &AccountRef| -> Value {
        let people = json_response(
            c.get(format!("{base}/api/v1/drive/people"))
                .bearer_auth(token)
                .send()
                .unwrap(),
            "list Drive people",
        );
        people["people"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| {
                p["server"] == who.server.as_str() && p["accountId"] == who.account_id.as_str()
            })
            .cloned()
            .unwrap_or_else(|| panic!("{who} is not among the people shared with: {people}"))
    };

    // Owner to member, across servers.
    let alice_envelope = seal(&alice_key, &alice_to_bob, alice, bob);
    assert_eq!(
        put(a, alice_token, bob_ref, &alice_envelope, &alice_version),
        204
    );
    let bob_sees = person(b, bob_token, alice_ref);
    assert_eq!(bob_sees["local"], false);
    // The address is a label beside the account, never its key.
    assert!(bob_sees["account"]
        .as_str()
        .is_some_and(|account| account.ends_with(&format!("@{}", alice_ref.server))));
    let received =
        ProfileKeyEnvelopeV1::decode_b64(bob_sees["receivedEnvelope"].as_str().unwrap()).unwrap();
    assert_eq!(
        received
            .open(
                &alice_to_bob,
                &alice.drive_signing_public_key(),
                bob.drive_xwing_private_key()
            )
            .unwrap(),
        alice_key
    );
    assert_eq!(
        person(a, alice_token, bob_ref)["sentProfileVersion"],
        alice_version
    );

    // Member to owner.
    let bob_envelope = seal(&bob_key, &bob_to_alice, bob, alice);
    assert_eq!(
        put(b, bob_token, alice_ref, &bob_envelope, &bob_version),
        204
    );
    let alice_sees = person(a, alice_token, bob_ref);
    let received =
        ProfileKeyEnvelopeV1::decode_b64(alice_sees["receivedEnvelope"].as_str().unwrap()).unwrap();
    assert_eq!(
        received
            .open(
                &bob_to_alice,
                &bob.drive_signing_public_key(),
                alice.drive_xwing_private_key()
            )
            .unwrap(),
        bob_key
    );

    // Not to someone they share nothing with, and never in someone else's name.
    let nobody = AccountRef::new("b.test", &Uuid::new_v4().to_string()).unwrap();
    let stranger = ProfileKeyParties {
        recipient: &nobody,
        ..alice_to_bob
    };
    assert_eq!(
        put(
            a,
            alice_token,
            &nobody,
            &seal(&alice_key, &stranger, alice, bob),
            &alice_version
        ),
        404
    );
    let forged = seal(&bob_key, &bob_to_alice, bob, alice);
    assert_eq!(put(a, alice_token, bob_ref, &forged, &alice_version), 400);
}

/// A live-location stream on A, read by an account of B through its own
/// server (docs/plans/maps.md): only with the read capability, only the
/// latest update, never an older one in place of a newer one.
fn live_location_across_servers(c: &Client, a: &str, b: &str, alice_token: &str, bob_token: &str) {
    use kutup_crypto::live_location::{self, LiveLocationPoint};
    let stream_id = "0102030405060708090a0b0c0d0e0f10";
    let key = [0x42u8; 32];
    let write = STANDARD.encode([0x57u8; 32]);
    let read = STANDARD.encode([0x52u8; 32]);
    let expires = OffsetDateTime::now_utc().unix_timestamp() * 1000 + 3_600_000;
    assert_eq!(
        c.post(format!("{a}/api/v1/chat/live-locations"))
            .bearer_auth(alice_token)
            .json(&json!({"streamId": stream_id, "writeSecret": write, "readCapability": read, "expiresAtMs": expires}))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let point = |lat: f64| LiveLocationPoint {
        lat,
        lon: 29.0,
        accuracy_m: 10,
        at_ms: 1_790_000_000_000,
    };
    let put = |counter: u64, lat: f64, secret: &str| {
        let update =
            live_location::seal(&key, &hex::decode(stream_id).unwrap(), counter, &point(lat))
                .unwrap();
        c.put(format!("{a}/api/v1/chat/live-locations/{stream_id}"))
            .bearer_auth(alice_token)
            .header("x-kutup-live-write", secret)
            .json(&json!({"update": STANDARD.encode(update)}))
            .send()
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(put(1, 41.0, &write), 204);
    assert_eq!(put(1, 42.0, &write), 409, "not newer");
    assert_eq!(
        put(2, 42.0, &STANDARD.encode([1u8; 32])),
        404,
        "wrong write secret"
    );
    let read_from_b = |capability: &str| {
        c.get(format!(
            "{b}/api/v1/chat/live-locations/{stream_id}?server=a.test"
        ))
        .bearer_auth(bob_token)
        .header("x-kutup-live-read", capability)
        .send()
        .unwrap()
    };
    let response = read_from_b(&read);
    assert_eq!(response.status().as_u16(), 200);
    let body: Value = response.json().unwrap();
    let update = STANDARD.decode(body["update"].as_str().unwrap()).unwrap();
    let (counter, got) =
        live_location::open(&key, &hex::decode(stream_id).unwrap(), &update).unwrap();
    assert_eq!((counter, got.lat), (1, 41.0));
    assert_eq!(
        read_from_b(&STANDARD.encode([9u8; 32])).status().as_u16(),
        404,
        "wrong read capability"
    );
    assert_eq!(
        c.delete(format!("{a}/api/v1/chat/live-locations/{stream_id}"))
            .bearer_auth(alice_token)
            .header("x-kutup-live-write", &write)
            .send()
            .unwrap()
            .status()
            .as_u16(),
        204
    );
    assert_eq!(read_from_b(&read).status().as_u16(), 404, "ended");
}

fn setup_phase(c: &Client, a: &str, b: &str) {
    let discovery_a = json_response(
        c.get(format!("{a}/.well-known/kutup/federation.json"))
            .send()
            .unwrap(),
        "server A discovery",
    );
    let discovery_b = json_response(
        c.get(format!("{b}/.well-known/kutup/federation.json"))
            .send()
            .unwrap(),
        "server B discovery",
    );
    assert_eq!(discovery_a["server"], "a.test");
    assert_eq!(discovery_a["apiBase"], "http://a.test");
    assert_eq!(discovery_b["server"], "b.test");
    assert_eq!(discovery_b["apiBase"], "http://b.test");
    assert_eq!(discovery_a["fedVersion"], 2);
    assert_eq!(discovery_b["fedVersion"], 2);
    assert!(discovery_a["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "drive.v1"));
    let identity_a = json_response(
        c.get(format!("{a}/.well-known/kutup/federation/identity/0.json"))
            .send()
            .unwrap(),
        "server A immutable identity history",
    );
    let identity_b = json_response(
        c.get(format!("{b}/.well-known/kutup/federation/identity/0.json"))
            .send()
            .unwrap(),
        "server B immutable identity history",
    );
    assert_eq!(identity_a, discovery_a["identity"]);
    assert_eq!(identity_b, discovery_b["identity"]);
    assert_ne!(
        discovery_a["identity"]["key"],
        discovery_b["identity"]["key"]
    );

    let admin_a = setup_admin(c, a, ADMIN_A_EMAIL, "admina");
    let admin_b = setup_admin(c, b, ADMIN_B_EMAIL, "adminb");
    let initial_policy = json_response(
        c.get(format!("{a}/api/v1/admin/federation"))
            .bearer_auth(&admin_a)
            .send()
            .unwrap(),
        "get initial federation policy",
    );
    assert_eq!(initial_policy["configured"], true);
    assert_eq!(initial_policy["serverName"], "a.test");
    assert_eq!(initial_policy["features"][0]["feature"], "chat");
    assert_eq!(initial_policy["features"][0]["mode"], "allowlist");
    update_federation_mode(c, a, &admin_a, "open");
    update_federation_mode(c, b, &admin_b, "open");
    for base in [a, b] {
        let settings = json_response(
            c.get(format!("{base}/api/v1/auth/settings"))
                .send()
                .unwrap(),
            "advertised group capability",
        );
        assert_eq!(settings["chat"]["pairwiseGroups"], true);
        assert!(
            settings["chat"].get("mlsGroups").is_none(),
            "MLS groups are gone"
        );
    }
    update_feature_mode(c, a, &admin_a, "drive", "open");
    update_feature_mode(c, b, &admin_b, "drive", "open");

    let (alice_token, _alice_drive_public) = register_account(c, a, ALICE_EMAIL, ALICE_USERNAME);
    let (bob_token, _bob_drive_public) = register_account(c, b, BOB_EMAIL, BOB_USERNAME);
    drive_round_trip(c, a, b, &alice_token, &bob_token, (&admin_a, &admin_b));
    album_record_across_servers(c, a, b, &alice_token, &bob_token);
    live_location_across_servers(c, a, b, &alice_token, &bob_token);

    // Drive is deliberately the first feature to contact B. Capture the one
    // shared identity pin before Chat uses the same federation stack.
    let after_drive = federation_control_plane(c, a, &admin_a, "control plane after Drive");
    assert_eq!(after_drive["operational"]["peerTotal"], 1);
    // The round trip ends by removing Bob: no outgoing Drive share remains.
    assert_eq!(after_drive["operational"]["driveOutgoingShares"], 0);
    let drive_peer = federation_peer(&after_drive, "b.test");
    assert_eq!(drive_peer["trust"], "tofu");
    assert_eq!(drive_peer["diagnostics"]["driveOutgoingShares"], 0);
    let shared_fingerprint = drive_peer["fingerprint"].as_str().unwrap().to_owned();
    let shared_first_seen = drive_peer["firstSeenAt"].as_str().unwrap().to_owned();
    let drive_evidence = json_response(
        c.get(format!("{a}/api/v1/admin/federation/peers/b.test/evidence"))
            .bearer_auth(&admin_a)
            .send()
            .unwrap(),
        "immutable identity evidence after Drive first contact",
    );
    assert_eq!(drive_evidence["domain"], "b.test");
    assert_eq!(drive_evidence["trust"], "tofu");
    assert_eq!(drive_evidence["documents"].as_array().unwrap().len(), 1);
    assert_eq!(drive_evidence["documents"][0]["acceptance"], "accepted");
    assert_eq!(
        drive_evidence["documents"][0]["document"],
        discovery_b["identity"]
    );
    assert_eq!(
        drive_evidence["documents"][0]["documentHash"],
        drive_evidence["currentDocumentHash"]
    );

    let mut alice_chat = chat_account(c, a, &alice_token, ALICE_EMAIL);
    let alice = alice_device();
    alice_chat.reregister_as(c, a, alice.registration_id, alice.credential);
    let mut bob_chat = chat_account(c, b, &bob_token, BOB_EMAIL);
    let bob_1 = bob_device(1);
    bob_chat.reregister_as(c, b, bob_1.registration_id, bob_1.credential);
    assert_eq!(
        bob_chat.link_unlisted(c, b, &bob_1).id,
        2,
        "interrupted registration occupies a pending device id"
    );
    // The next manifest lists device 1 alone. The unlisted row is younger
    // than the listing grace, so it stays pending (its frames and messages
    // refused) and off the device list.
    bob_chat.publish(c, b, &bob_1);
    let bob_devices_after_manifest = json_response(
        c.get(format!("{b}/api/v1/chat/devices"))
            .bearer_auth(&bob_token)
            .send()
            .unwrap(),
        "device list after interrupted-registration recovery",
    );
    assert_eq!(
        bob_devices_after_manifest["devices"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(bob_devices_after_manifest["devices"][0]["deviceId"], 1);

    // The local server signs this lookup, B authenticates A through discovery,
    // and replay-safe remote reads do not consume B's one-time prekeys.
    let remote_address = account_of(c, b, &bob_token);
    remember("bob", json!(remote_address));
    let fetch = || {
        json_response(
            c.get(format!(
                "{a}/api/v1/chat/accounts/{}/keys?server=b.test",
                remote_address.account_id
            ))
            .bearer_auth(&alice_token)
            .send()
            .unwrap(),
            "remote bundle fetch",
        )
    };
    let bundles_first = fetch();
    let bundles_second = fetch();
    assert_eq!(bundles_first, bundles_second);
    assert_eq!(bundles_first["account"], json!(remote_address));
    assert_eq!(bundles_first["devices"][0]["deviceId"], 1);
    assert!(bundles_first["devices"][0].get("oneTimePreKey").is_none());

    // Chat must reuse Drive's peer row and immutable evidence rather than
    // creating a feature-owned trust record or silently replacing the pin.
    let after_chat = federation_control_plane(c, a, &admin_a, "control plane after Chat");
    assert_eq!(after_chat["operational"]["peerTotal"], 1);
    let chat_peer = federation_peer(&after_chat, "b.test");
    assert_eq!(chat_peer["fingerprint"], shared_fingerprint);
    assert_eq!(chat_peer["firstSeenAt"], shared_first_seen);
    let chat_evidence = json_response(
        c.get(format!("{a}/api/v1/admin/federation/peers/b.test/evidence"))
            .bearer_auth(&admin_a)
            .send()
            .unwrap(),
        "immutable identity evidence after Chat reuse",
    );
    assert_eq!(chat_evidence, drive_evidence);

    let bulk_retry = json_response(
        c.post(format!("{a}/api/v1/admin/federation/peers/retry"))
            .bearer_auth(&admin_a)
            .json(&json!({"domains": ["b.test", "b.test"]}))
            .send()
            .unwrap(),
        "bounded deduplicated federation peer retry",
    );
    assert_eq!(bulk_retry["results"].as_array().unwrap().len(), 1);
    assert_eq!(bulk_retry["results"][0]["domain"], "b.test");
    assert_eq!(bulk_retry["results"][0]["refreshed"], true);
    assert!(bulk_retry["results"][0]["error"].is_null());

    let filtered_activity = json_response(
        c.get(format!(
            "{a}/api/v1/admin/activity?actionPrefix=federation.&domain=b.test&limit=100"
        ))
        .bearer_auth(&admin_a)
        .send()
        .unwrap(),
        "domain-filtered federation audit activity",
    );
    let filtered_entries = filtered_activity["entries"].as_array().unwrap();
    assert!(!filtered_entries.is_empty());
    assert!(filtered_entries
        .iter()
        .all(|entry| entry["action"].as_str().unwrap().starts_with("federation.")));
    assert!(filtered_entries
        .iter()
        .any(|entry| entry["action"] == "federation.retryPeers"));

    let audit_export = c
        .get(format!(
            "{a}/api/v1/admin/activity/export?actionPrefix=federation.&domain=b.test&limit=100"
        ))
        .bearer_auth(&admin_a)
        .send()
        .unwrap();
    assert_eq!(audit_export.status().as_u16(), 200);
    assert!(audit_export
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/csv"));
    let audit_csv = audit_export.text().unwrap();
    assert!(audit_csv.contains("federation.retryPeers"));
    assert!(audit_csv.contains("b.test"));
    assert!(!audit_csv.contains("capability"));

    // The global emergency stop withdraws the public federation surface and
    // denies both features. Preserved identity evidence remains inspectable
    // only through the authenticated local administration surface.
    update_feature_policy(c, a, &admin_a, "chat", "open", false);
    assert_eq!(
        c.get(format!("{a}/.well-known/kutup/federation.json"))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    assert_eq!(
        c.get(format!("{a}/.well-known/kutup/federation/identity/0.json"))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    let stopped_evidence = json_response(
        c.get(format!("{a}/api/v1/admin/federation/peers/b.test/evidence"))
            .bearer_auth(&admin_a)
            .send()
            .unwrap(),
        "preserved peer evidence during global stop",
    );
    assert_eq!(stopped_evidence, drive_evidence);
    assert_eq!(
        c.get(format!(
            "{a}/api/v1/chat/accounts/{}/keys?server=b.test",
            remote_address.account_id
        ))
        .bearer_auth(&alice_token)
        .send()
        .unwrap()
        .status()
        .as_u16(),
        403
    );
    assert_eq!(drive_remote_user(c, a, &alice_token).status().as_u16(), 403);
    update_feature_policy(c, a, &admin_a, "chat", "open", true);

    // Drive independently traverses the same four policy modes and
    // directional rules that Chat exercises below.
    assert_eq!(
        update_feature_mode(c, a, &admin_a, "drive", "disabled")["mode"],
        "disabled"
    );
    assert_eq!(drive_remote_user(c, a, &alice_token).status().as_u16(), 403);
    fetch(); // Disabling Drive cannot disable Chat.

    assert_eq!(
        update_feature_mode(c, a, &admin_a, "drive", "allowlist")["mode"],
        "allowlist"
    );
    assert_eq!(drive_remote_user(c, a, &alice_token).status().as_u16(), 403);
    upsert_feature_rule(c, a, &admin_a, "drive", "b.test", "inherit", "allow");
    json_response(
        drive_remote_user(c, a, &alice_token),
        "allowlisted Drive lookup",
    );

    upsert_feature_rule(c, a, &admin_a, "drive", "b.test", "allow", "block");
    assert_eq!(
        update_feature_mode(c, a, &admin_a, "drive", "open")["mode"],
        "open"
    );
    json_response(
        drive_remote_user(c, a, &alice_token),
        "open Drive lookup ignores saved block",
    );
    assert_eq!(
        update_feature_mode(c, a, &admin_a, "drive", "blocklist")["mode"],
        "blocklist"
    );
    assert_eq!(drive_remote_user(c, a, &alice_token).status().as_u16(), 403);
    upsert_feature_rule(c, a, &admin_a, "drive", "b.test", "inherit", "inherit");
    json_response(
        drive_remote_user(c, a, &alice_token),
        "unblocked Drive lookup",
    );

    update_feature_mode(c, b, &admin_b, "drive", "blocklist");
    upsert_feature_rule(c, b, &admin_b, "drive", "a.test", "block", "inherit");
    assert_eq!(drive_remote_user(c, a, &alice_token).status().as_u16(), 502);
    upsert_feature_rule(c, b, &admin_b, "drive", "a.test", "allow", "inherit");
    json_response(
        drive_remote_user(c, a, &alice_token),
        "inbound-allowed Drive lookup",
    );
    delete_feature_rule(c, a, &admin_a, "drive", "b.test");
    delete_feature_rule(c, b, &admin_b, "drive", "a.test");
    update_feature_mode(c, a, &admin_a, "drive", "open");
    update_feature_mode(c, b, &admin_b, "drive", "open");

    // The four modes and directional rules are enforced before discovery or
    // delivery. Rules remain durable and their admission actions are ignored
    // only in the explicitly open mode.
    assert_eq!(
        update_federation_mode(c, a, &admin_a, "disabled")["mode"],
        "disabled"
    );
    let drive_only_discovery = json_response(
        c.get(format!("{a}/.well-known/kutup/federation.json"))
            .send()
            .unwrap(),
        "Drive-only discovery",
    );
    assert!(drive_only_discovery["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "drive.v1"));
    assert!(!drive_only_discovery["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "chat.v2"));
    assert_eq!(
        c.get(format!("{a}/.well-known/kutup/federation/identity/0.json"))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let disabled_capabilities = json_response(
        c.get(format!("{a}/api/v1/auth/settings")).send().unwrap(),
        "disabled federation capabilities",
    );
    assert_eq!(disabled_capabilities["chat"]["federation"], false);
    // Groups among local accounts outlive a closed federation: admission
    // decides only which other servers members may come from.
    assert_eq!(disabled_capabilities["chat"]["pairwiseGroups"], true);
    json_response(
        drive_remote_user(c, a, &alice_token),
        "Drive remains enabled while Chat is disabled",
    );
    assert_eq!(
        c.get(format!(
            "{a}/api/v1/chat/accounts/{}/keys?server=b.test",
            remote_address.account_id
        ))
        .bearer_auth(&alice_token)
        .send()
        .unwrap()
        .status()
        .as_u16(),
        403
    );

    assert_eq!(
        update_federation_mode(c, a, &admin_a, "allowlist")["mode"],
        "allowlist"
    );
    let reenabled_capabilities = json_response(
        c.get(format!("{a}/api/v1/auth/settings")).send().unwrap(),
        "re-enabled group capability",
    );
    assert_eq!(reenabled_capabilities["chat"]["pairwiseGroups"], true);
    assert_eq!(
        c.get(format!(
            "{a}/api/v1/chat/accounts/{}/keys?server=b.test",
            remote_address.account_id
        ))
        .bearer_auth(&alice_token)
        .send()
        .unwrap()
        .status()
        .as_u16(),
        403
    );
    upsert_federation_rule(c, a, &admin_a, "b.test", "inherit", "allow");
    fetch();

    upsert_federation_rule(c, a, &admin_a, "b.test", "allow", "block");
    assert_eq!(
        update_federation_mode(c, a, &admin_a, "open")["mode"],
        "open"
    );
    fetch(); // Open mode deliberately ignores the saved block.
    assert_eq!(
        update_federation_mode(c, a, &admin_a, "blocklist")["mode"],
        "blocklist"
    );
    assert_eq!(
        c.get(format!(
            "{a}/api/v1/chat/accounts/{}/keys?server=b.test",
            remote_address.account_id
        ))
        .bearer_auth(&alice_token)
        .send()
        .unwrap()
        .status()
        .as_u16(),
        403
    );
    upsert_federation_rule(c, a, &admin_a, "b.test", "inherit", "inherit");
    fetch();

    assert_eq!(
        update_federation_mode(c, b, &admin_b, "blocklist")["mode"],
        "blocklist"
    );
    upsert_federation_rule(c, b, &admin_b, "a.test", "block", "inherit");
    assert_eq!(
        c.get(format!(
            "{a}/api/v1/chat/accounts/{}/keys?server=b.test",
            remote_address.account_id
        ))
        .bearer_auth(&alice_token)
        .send()
        .unwrap()
        .status()
        .as_u16(),
        502
    );
    upsert_federation_rule(c, b, &admin_b, "a.test", "allow", "inherit");
    fetch();

    delete_federation_rule(c, a, &admin_a, "b.test");
    delete_federation_rule(c, b, &admin_b, "a.test");
    update_federation_mode(c, a, &admin_a, "open");
    update_federation_mode(c, b, &admin_b, "open");

    let activity = json_response(
        c.get(format!("{a}/api/v1/admin/activity?limit=20"))
            .bearer_auth(&admin_a)
            .send()
            .unwrap(),
        "federation policy audit activity",
    );
    assert!(activity["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["action"] == "federation.updatePolicy"));
    assert!(activity["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["action"] == "federation.setRule"));

    let typed_first: AccountPreKeyBundlesResponse =
        serde_json::from_value(bundles_first.clone()).unwrap();
    typed_first.check_against_manifest().unwrap();
    assert_eq!(typed_first.account, remote_address);
    assert_eq!(typed_first.identity_key, bob_chat.identity_key());

    let direct_content = b"federated-direct";
    let direct_id = "10000000-0000-4000-8000-000000000001";
    let response = json_response(
        send(
            c,
            a,
            &alice_token,
            &remote_address,
            direct_id,
            vec![envelope(1, BOB_REGISTRATION_ID_1, direct_content)],
        ),
        "federated direct send",
    );
    assert_eq!(response["stored"], 1);
    assert_eq!(response["deduplicated"], false);

    let retry = json_response(
        send(
            c,
            a,
            &alice_token,
            &remote_address,
            direct_id,
            vec![envelope(1, BOB_REGISTRATION_ID_1, direct_content)],
        ),
        "idempotent federated retry",
    );
    assert_eq!(retry["deduplicated"], true);
    let bob_device_1 = mailbox(c, b, &bob_token, 1);
    assert_content_once(&bob_device_1, direct_content);
    let direct = bob_device_1
        .iter()
        .find(|message| message["content"] == b64(direct_content))
        .unwrap();
    assert_eq!(direct["sender"], json!(account_of(c, a, &alice_token)));

    let bob_2_id = bob_chat
        .link_as(
            c,
            b,
            &bob_1,
            BOB_REGISTRATION_ID_2,
            test_credential(BOB_EMAIL, 2),
        )
        .id;
    assert_ne!(bob_2_id, 1);
    remember("bobSecondDevice", json!(bob_2_id));
    let bob_manifest_v2 = bob_chat.head.clone().unwrap();
    let refreshed_bundles = json_response(
        c.get(format!(
            "{a}/api/v1/chat/accounts/{}/keys?server=b.test",
            remote_address.account_id
        ))
        .bearer_auth(&alice_token)
        .send()
        .unwrap(),
        "remote bundle manifest refresh",
    );
    let typed_refreshed: AccountPreKeyBundlesResponse =
        serde_json::from_value(refreshed_bundles).unwrap();
    typed_refreshed.check_against_manifest().unwrap();
    assert_eq!(typed_refreshed.manifest, bob_manifest_v2);
    assert_eq!(typed_refreshed.devices.len(), 2);

    // Materialize enough complete, signed account history to cross the
    // protocol's 64-entry page boundary. Fetch it through A's same-origin
    // route, which in turn uses the signed federation route on B. Both pages
    // must describe one immutable checkpoint snapshot and an exact chain.
    let mut latest_manifest = bob_manifest_v2;
    while latest_manifest.sequence < 66 {
        latest_manifest = bob_chat.publish(c, b, &bob_1);
    }
    let history_url = format!(
        "{a}/api/v1/chat/accounts/{}/manifest-history?server=b.test",
        remote_address.account_id
    );
    let first_page: AccountManifestHistoryPageV3 = serde_json::from_value(json_response(
        c.get(&history_url)
            .bearer_auth(&alice_token)
            .query(&[
                ("fromSequence", "1"),
                ("toSequence", "66"),
                ("pageFromSequence", "1"),
            ])
            .send()
            .unwrap(),
        "first federated manifest-history page",
    ))
    .unwrap();
    assert_eq!(first_page.manifests.len(), 64);
    first_page.validate().unwrap();
    assert_eq!(first_page.next_sequence, Some(65));
    let second_page: AccountManifestHistoryPageV3 = serde_json::from_value(json_response(
        c.get(&history_url)
            .bearer_auth(&alice_token)
            .query(&[
                ("fromSequence", "1"),
                ("toSequence", "66"),
                ("pageFromSequence", "65"),
            ])
            .send()
            .unwrap(),
        "second federated manifest-history page",
    ))
    .unwrap();
    assert_eq!(second_page.manifests.len(), 2);
    assert_eq!(*second_page.manifests.last().unwrap(), latest_manifest);
    assert!(second_page.next_sequence.is_none());
    second_page.validate().unwrap();

    let mismatch_id = "10000000-0000-4000-8000-000000000002";
    let mismatch = send(
        c,
        a,
        &alice_token,
        &remote_address,
        mismatch_id,
        vec![envelope(1, BOB_REGISTRATION_ID_1, b"stale-device-set")],
    );
    assert_eq!(mismatch.status().as_u16(), 409);
    let mismatch: Value = mismatch.json().unwrap();
    assert_eq!(mismatch["missingDevices"], json!([bob_2_id]));

    // The mismatch is final (docs/plans/federation-outbox.md): it used its
    // sequence up at B, so a later send to B goes at once, before the first
    // is corrected, and the same stale content again gets the same answer.
    let behind = b"behind-an-uncorrected-mismatch";
    json_response(
        send(
            c,
            a,
            &alice_token,
            &remote_address,
            "10000000-0000-4000-8000-000000000012",
            vec![
                envelope(1, BOB_REGISTRATION_ID_1, behind),
                envelope(bob_2_id, BOB_REGISTRATION_ID_2, behind),
            ],
        ),
        "a send behind an uncorrected mismatch",
    );
    assert_content_once(&mailbox(c, b, &bob_token, 1), behind);
    assert_content_once(&mailbox(c, b, &bob_token, bob_2_id), behind);
    let again = send(
        c,
        a,
        &alice_token,
        &remote_address,
        mismatch_id,
        vec![envelope(1, BOB_REGISTRATION_ID_1, b"stale-device-set")],
    );
    assert_eq!(again.status().as_u16(), 409);
    assert_eq!(
        again.json::<Value>().unwrap()["missingDevices"],
        json!([bob_2_id])
    );

    closing_sequence_from_before_v2(c, a, &alice_token, &remote_address, bob_2_id);

    let refreshed_content = b"refreshed-device-set";
    json_response(
        send(
            c,
            a,
            &alice_token,
            &remote_address,
            mismatch_id,
            vec![
                envelope(1, BOB_REGISTRATION_ID_1, refreshed_content),
                envelope(bob_2_id, BOB_REGISTRATION_ID_2, refreshed_content),
            ],
        ),
        "retry after remote device mismatch",
    );
    assert_content_once(&mailbox(c, b, &bob_token, 1), refreshed_content);
    assert_content_once(&mailbox(c, b, &bob_token, bob_2_id), refreshed_content);

    // Unknown recipients consume their sequence as a terminal rejection. A
    // later valid send must not be poisoned behind that outbox entry.
    let unavailable = send(
        c,
        a,
        &alice_token,
        // An account id nobody has on B.
        &AccountRef::new("b.test", "00000000-0000-4000-8000-00000000dead").unwrap(),
        "10000000-0000-4000-8000-000000000003",
        vec![envelope(1, 999, b"unavailable")],
    );
    assert_eq!(unavailable.status().as_u16(), 404);

    let after_rejection = b"after-terminal-rejection";
    json_response(
        send(
            c,
            a,
            &alice_token,
            &remote_address,
            "10000000-0000-4000-8000-000000000004",
            vec![
                envelope(1, BOB_REGISTRATION_ID_1, after_rejection),
                envelope(bob_2_id, BOB_REGISTRATION_ID_2, after_rejection),
            ],
        ),
        "valid send after terminal rejection",
    );
    assert_content_once(&mailbox(c, b, &bob_token, 1), after_rejection);
    assert_content_once(&mailbox(c, b, &bob_token, bob_2_id), after_rejection);

    chat_media_round_trip(c, a, b, &alice_token, &bob_token, &admin_b);
    remote_editor_past_max_age(c, a, b, &admin_a);

    let unsigned = c
        .get(format!(
            "{b}/api/fed/v2/chat/accounts/{}/keys",
            account_of(c, b, &bob_token).account_id
        ))
        .send()
        .unwrap();
    assert_eq!(unsigned.status().as_u16(), 401);
}

/// Minimal control-plane bootstrap for focused browser debugging. The complete
/// `setup` phase remains the release gate; this phase avoids replaying its
/// manifest-range and Drive scenarios when iterating on Playwright failures.
fn browser_setup_phase(c: &Client, a: &str, b: &str) {
    let admin_a = setup_admin(c, a, ADMIN_A_EMAIL, "admina");
    let admin_b = setup_admin(c, b, ADMIN_B_EMAIL, "adminb");
    update_federation_mode(c, a, &admin_a, "open");
    update_federation_mode(c, b, &admin_b, "open");
    // Drive too, for sharing folders and files across the two servers.
    update_feature_mode(c, a, &admin_a, "drive", "open");
    update_feature_mode(c, b, &admin_b, "drive", "open");
}

/// Group call tokens and group invite links across servers: an account of B
/// reaches a call and a link mailbox hosted on A through its own server.
fn calls_phase(c: &Client, a: &str, b: &str) {
    let admin_a = setup_admin(c, a, ADMIN_A_EMAIL, "admina");
    let admin_b = setup_admin(c, b, ADMIN_B_EMAIL, "adminb");
    update_federation_mode(c, a, &admin_a, "open");
    update_federation_mode(c, b, &admin_b, "open");
    update_feature_mode(c, a, &admin_a, "chat", "open");
    update_feature_mode(c, b, &admin_b, "chat", "open");
    let settings_a = json_response(
        c.get(format!("{a}/api/v1/auth/settings")).send().unwrap(),
        "A settings",
    );
    let settings_b = json_response(
        c.get(format!("{b}/api/v1/auth/settings")).send().unwrap(),
        "B settings",
    );
    assert_eq!(
        settings_a["chat"]["groupCalls"], true,
        "A hosts group calls"
    );
    assert_eq!(settings_b["chat"]["groupCalls"], false, "B has no SFU");
    let (cara, _) = register_account(c, a, "calls-cara@example.test", "callscara");
    let (dora, _) = register_account(c, b, "calls-dora@example.test", "callsdora");

    // A call hosted on A, joined by an account of B: B forwards, A mints.
    let room = "0123456789abcdef0123456789abcdef";
    let tag = "fedcba9876543210fedcba9876543210";
    let token_request = |base: &str, token: &str, host: &str, room: &str| {
        c.post(format!("{base}/api/v1/chat/group-calls/token"))
            .bearer_auth(token)
            .json(&json!({"host": host, "roomId": room, "participantId": tag}))
            .send()
            .unwrap()
    };
    let answer = json_response(
        token_request(b, &dora, "a.test", room),
        "federated call token",
    );
    assert_eq!(answer["url"], "ws://sfu.a.test");
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.required_spec_claims.clear();
    let claims = jsonwebtoken::decode::<Value>(
        answer["token"].as_str().unwrap(),
        &jsonwebtoken::DecodingKey::from_secret(b"federation-sfu-secret-at-least-32-characters"),
        &validation,
    )
    .unwrap()
    .claims;
    assert_eq!(claims["iss"], "federation-sfu-key");
    assert_eq!(claims["sub"], tag);
    assert_eq!(claims["video"]["room"], room);
    assert_eq!(claims["video"]["roomJoin"], true);
    // The host's own account gets one directly.
    assert_eq!(
        json_response(token_request(a, &cara, "a.test", room), "local call token")["url"],
        "ws://sfu.a.test"
    );
    // B hosts no calls, whoever asks; a malformed room is refused.
    assert_eq!(
        token_request(b, &dora, "b.test", room).status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        token_request(a, &cara, "b.test", room).status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        token_request(b, &dora, "a.test", "NOT-A-ROOM").status(),
        StatusCode::BAD_REQUEST
    );
    println!("GROUP CALL TOKENS ACROSS SERVERS VERIFIED");
}

/// The queued plain send of an account on A whose federation went off
/// before B came back (docs/plans/server-personal-data.md, the switch).
const WITHDRAWN_ROW_ID: &str = "10000000-0000-4000-8000-0000000000aa";

/// While B is down: an account on A queues a plain send to Bob ahead of
/// Alice's, then turns its federation off. Made in A's database (the account
/// needs no Chat device for it): A's outbox is all the withdrawal reads.
fn queue_withdrawn_send(a_db: &str) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let pool = runtime.block_on(sqlx::PgPool::connect(a_db)).unwrap();
    runtime.block_on(async {
        let user = uuid::Uuid::new_v4();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO accounts (id, username, identity_suite, drive_key_binding_epoch, master_key_generation) VALUES ($1, $2, 2, 1, 1)")
            .bind(user)
            .bind(format!("withdrawn{}", &user.simple().to_string()[..10]))
            .execute(&mut *tx)
            .await
            .unwrap();
        // Federation off: the account's own entitlement (docs/plans/w7-schema.md §5).
        sqlx::query(
            "INSERT INTO account_entitlements (account_id, key, value, source)
             VALUES ($1, 'server.federation', 0, 'account')",
        )
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
        let sequence: i64 = sqlx::query_scalar(
            "INSERT INTO federation_sequences (kind, destination, next_sequence)
             VALUES ('chat', 'b.test', 2)
             ON CONFLICT (kind, destination) DO UPDATE SET
                 next_sequence = federation_sequences.next_sequence + 1
             RETURNING next_sequence - 1",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let bob: uuid::Uuid = bob_account().account_id.parse().unwrap();
        sqlx::query(
            "INSERT INTO federation_outbox (id, kind, destination, sequence, idempotency_key,
                 sender_account_id, recipient_account_id, payload)
             VALUES ($1, 'chat', 'b.test', $2, $3, $4, $5, $6)",
        )
        .bind(uuid::Uuid::parse_str(WITHDRAWN_ROW_ID).unwrap())
        .bind(sequence)
        .bind(format!("{user}:1:withdrawn"))
        .bind(user)
        .bind(bob)
        .bind(json!({ "sender": user, "request": { "envelopes": [] } }))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    });
}

fn queue_phase(c: &Client, a: &str) {
    // Ahead of Alice's queued send: one that must never leave.
    if let Ok(a_db) = std::env::var("KUTUP_FEDERATION_DB_A") {
        queue_withdrawn_send(&a_db);
    }
    let alice_token = login(c, a, ALICE_USERNAME);
    let response = send(
        c,
        a,
        &alice_token,
        &bob_account(),
        "10000000-0000-4000-8000-000000000005",
        vec![
            envelope(1, BOB_REGISTRATION_ID_1, b"queued-during-outage"),
            envelope(
                bob_second_device(),
                BOB_REGISTRATION_ID_2,
                b"queued-during-outage",
            ),
        ],
    );
    assert_eq!(response.status().as_u16(), 503);

    let attachment_key = [0x61; 32];
    let retrieval_token = [0x62; 32];
    let context = ChatMediaObjectContextV1::new(QUEUED_MEDIA_ATTACHMENT_ID).unwrap();
    let object = seal_media(QUEUED_MEDIA_PLAINTEXT, &attachment_key, context).unwrap();
    let (digest, _) = upload_chat_media(
        c,
        a,
        &alice_token,
        QUEUED_MEDIA_ATTACHMENT_ID,
        &retrieval_token,
        &object,
    );
    let offer = |attachment_id: &str,
                 operation_id: &str,
                 object: &[u8],
                 digest: &str,
                 token: &[u8; 32],
                 expires_in: i64| {
        json!({
            "version": 1,
            "originDomain": "a.test",
            "destinationDomain": "b.test",
            "recipient": bob_account(),
            "operationId": operation_id,
            "attachmentId": attachment_id,
            "suite": 2,
            "ciphertextBytes": object.len(),
            "ciphertextSha256": digest,
            "retrievalToken": b64(token),
            "deliveryCapability": b64(&[0x6a; 16]),
            "expiresAt": OffsetDateTime::now_utc().unix_timestamp() + expires_in,
        })
    };
    let first = offer(
        QUEUED_MEDIA_ATTACHMENT_ID,
        QUEUED_MEDIA_OPERATION_ID,
        &object,
        &digest,
        &retrieval_token,
        30 * 86_400,
    );
    let queued = json_response(
        c.post(format!("{a}/api/v1/chat/media/deliveries"))
            .bearer_auth(&alice_token)
            .json(&first)
            .send()
            .unwrap(),
        "queue federated Chat-media delivery while destination is offline",
    );
    assert_eq!(queued["operationId"], QUEUED_MEDIA_OPERATION_ID);
    assert_eq!(queued["status"], "queued");
    assert!(queued["storageReferenceId"].is_null());

    // Behind it: an offer that expires while B is down (B refuses it for
    // good when it arrives), then a valid one, which must not be stuck
    // behind that refusal (docs/plans/federation-outbox.md).
    let mut offers = vec![first];
    for (attachment_id, operation_id, plaintext, expires_in) in [
        (
            EXPIRING_MEDIA_ATTACHMENT_ID,
            EXPIRING_MEDIA_OPERATION_ID,
            b"chat-media-expiring-in-the-queue".as_slice(),
            3,
        ),
        (
            BEHIND_MEDIA_ATTACHMENT_ID,
            BEHIND_MEDIA_OPERATION_ID,
            BEHIND_MEDIA_PLAINTEXT,
            30 * 86_400,
        ),
    ] {
        let token = [0x63; 32];
        let context = ChatMediaObjectContextV1::new(attachment_id).unwrap();
        let object = seal_media(plaintext, &[0x61; 32], context).unwrap();
        let (digest, _) = upload_chat_media(c, a, &alice_token, attachment_id, &token, &object);
        let body = offer(
            attachment_id,
            operation_id,
            &object,
            &digest,
            &token,
            expires_in,
        );
        let answer = json_response(
            c.post(format!("{a}/api/v1/chat/media/deliveries"))
                .bearer_auth(&alice_token)
                .json(&body)
                .send()
                .unwrap(),
            "queue a Chat-media delivery behind another",
        );
        assert_eq!(answer["status"], "queued");
        offers.push(body);
    }
    std::fs::write(queued_offers_path(), serde_json::to_vec(&offers).unwrap()).unwrap();
    // The short offer expires before B can take it.
    std::thread::sleep(Duration::from_secs(4));
}

/// The offers queued while B was down, once B is back: the expired one is
/// refused for good, the one behind it still stored, and each operation
/// asked again gets its stored answer (a new expiry changes nothing).
fn verify_queued_media_answers(c: &Client, a: &str, b: &str, alice_token: &str, bob_token: &str) {
    // Each waits its turn behind the one before, with the outage's backoff.
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let response = c
            .get(format!(
                "{b}/api/v1/chat/media/objects/{BEHIND_MEDIA_ATTACHMENT_ID}"
            ))
            .bearer_auth(bob_token)
            .send()
            .unwrap();
        if response.status().is_success() {
            let context = ChatMediaObjectContextV1::new(BEHIND_MEDIA_ATTACHMENT_ID).unwrap();
            let plaintext = open_media(&response.bytes().unwrap(), &[0x61; 32], context).unwrap();
            assert_eq!(plaintext, BEHIND_MEDIA_PLAINTEXT);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "a Chat-media offer behind a refused one was never stored"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(
        c.get(format!(
            "{b}/api/v1/chat/media/objects/{EXPIRING_MEDIA_ATTACHMENT_ID}"
        ))
        .bearer_auth(bob_token)
        .send()
        .unwrap()
        .status()
        .as_u16(),
        404
    );
    let offers: Vec<Value> =
        serde_json::from_slice(&std::fs::read(queued_offers_path()).unwrap()).unwrap();
    for (index, mut offer) in offers.into_iter().enumerate() {
        offer["expiresAt"] = json!(OffsetDateTime::now_utc().unix_timestamp() + 20 * 86_400);
        let repeat = c
            .post(format!("{a}/api/v1/chat/media/deliveries"))
            .bearer_auth(alice_token)
            .json(&offer)
            .send()
            .unwrap();
        if index == 1 {
            // Refused for good: the stored refusal, not `queued`.
            assert_eq!(repeat.status().as_u16(), 422, "the expired offer's repeat");
        } else {
            assert_eq!(repeat.status().as_u16(), 200, "offer {index} repeated");
            let answer: Value = repeat.json().unwrap();
            assert_eq!(answer["status"], "stored", "offer {index} repeated");
            assert!(answer["storageReferenceId"].is_string());
        }
    }
    let _ = std::fs::remove_file(queued_offers_path());
    println!("QUEUED MEDIA REFUSAL AND REPEATS VERIFIED");
}

/// A's pending and settled plain sends to B, for a failure's message.
fn outbox_to_b() -> String {
    let Ok(db_a) = std::env::var("KUTUP_FEDERATION_DB_A") else {
        return "(no database)".into();
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let pool = sqlx::PgPool::connect(&db_a).await.unwrap();
        type Row = (uuid::Uuid, i64, String, i32, Option<String>, Option<String>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, sequence, state, attempts, error_class, last_error
                   FROM federation_outbox WHERE kind = 'chat' AND destination = 'b.test'
                  ORDER BY sequence DESC LIMIT 5",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        format!("{rows:?}")
    })
}

fn verify_retry_phase(c: &Client, a: &str, b: &str) {
    let bob_token = login(c, b, BOB_USERNAME);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let first = mailbox(c, b, &bob_token, 1);
        let second = mailbox(c, b, &bob_token, bob_second_device());
        let encoded = b64(b"queued-during-outage");
        if first.iter().any(|message| message["content"] == encoded)
            && second.iter().any(|message| message["content"] == encoded)
        {
            assert_content_once(&first, b"queued-during-outage");
            assert_content_once(&second, b"queued-during-outage");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "durably queued federation send was not retried; A's queue to B: {}",
            outbox_to_b()
        );
        std::thread::sleep(Duration::from_millis(500));
    }

    // Alice's send went behind the off account's: that one was withdrawn,
    // never sent; B used its sequence up and went on with no gap.
    if let (Ok(db_a), Ok(db_b)) = (
        std::env::var("KUTUP_FEDERATION_DB_A"),
        std::env::var("KUTUP_FEDERATION_DB_B"),
    ) {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let (settled, used_up) = runtime.block_on(async {
            let pool_a = sqlx::PgPool::connect(&db_a).await.unwrap();
            let pool_b = sqlx::PgPool::connect(&db_b).await.unwrap();
            let settled: (String, Option<String>, Option<serde_json::Value>) = sqlx::query_as(
                "SELECT state, error_class, answer FROM federation_outbox WHERE id = $1",
            )
            .bind(uuid::Uuid::parse_str(WITHDRAWN_ROW_ID).unwrap())
            .fetch_one(&pool_a)
            .await
            .unwrap();
            let used_up: Option<serde_json::Value> = sqlx::query_scalar(
                "SELECT answer FROM federation_inbound
                  WHERE kind = 'chat' AND origin = 'a.test' AND transaction_id = $1",
            )
            .bind(WITHDRAWN_ROW_ID)
            .fetch_optional(&pool_b)
            .await
            .unwrap();
            (settled, used_up)
        });
        assert_eq!(
            (settled.0.as_str(), settled.1.as_deref()),
            ("rejected", Some("federationOff")),
            "the off account's queued send is withdrawn: {:?}",
            settled.2
        );
        assert_eq!(
            used_up.as_ref().map(|answer| answer["withdrawn"].clone()),
            Some(json!(true)),
            "B used the withdrawn sequence up"
        );
    }

    let media_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let response = c
            .get(format!(
                "{b}/api/v1/chat/media/objects/{QUEUED_MEDIA_ATTACHMENT_ID}"
            ))
            .bearer_auth(&bob_token)
            .send()
            .unwrap();
        if response.status().is_success() {
            let ciphertext = response.bytes().unwrap();
            let context = ChatMediaObjectContextV1::new(QUEUED_MEDIA_ATTACHMENT_ID).unwrap();
            let plaintext = open_media(&ciphertext, &[0x61; 32], context).unwrap();
            assert_eq!(plaintext, QUEUED_MEDIA_PLAINTEXT);
            break;
        }
        assert_eq!(response.status().as_u16(), 404);
        assert!(
            Instant::now() < media_deadline,
            "durably queued Chat-media object was not retried"
        );
        std::thread::sleep(Duration::from_millis(500));
    }

    let alice_token = login(c, a, ALICE_USERNAME);
    verify_queued_media_answers(c, a, b, &alice_token, &bob_token);

    let follow_up = b"after-origin-restart";
    json_response(
        send(
            c,
            a,
            &alice_token,
            &bob_account(),
            "10000000-0000-4000-8000-000000000006",
            vec![
                envelope(1, BOB_REGISTRATION_ID_1, follow_up),
                envelope(bob_second_device(), BOB_REGISTRATION_ID_2, follow_up),
            ],
        ),
        "send after durable retry",
    );
    assert_content_once(&mailbox(c, b, &bob_token, 1), follow_up);
    assert_content_once(&mailbox(c, b, &bob_token, bob_second_device()), follow_up);
}

/// Renames across servers (docs/plans/username-renames.md, R2): an account
/// on A renames; B, which knew it by its old name, learns where it went from
/// A's chain (announced, or fetched), verified; and a lookup of the old name
/// through B is `409 renamed` with that chain, never A's 502. (The script
/// then checks A's announce outbox emptied and B kept the chain.)
fn renames_phase(c: &Client, a: &str, b: &str) {
    let email = "renames-alice@example.test";
    let old = "ren_alice";
    let new = "ren_alicia";
    let (token_a, _) = register_account(c, a, email, old);
    let (token_b, _) = register_account(c, b, "renames-bob@example.test", "ren_bob");
    let domain_a = server_name(c, a);
    let drive_user = |name: &str| {
        c.get(format!("{b}/api/v1/accounts/by-address/{name}@{domain_a}"))
            .bearer_auth(&token_b)
            .send()
            .unwrap()
    };
    // B finds Alice by her name, and in another spelling as stored.
    let found = json_response(drive_user(old), "drive user before");
    assert_eq!(found["account"], format!("{old}@{domain_a}"));
    let found = json_response(drive_user("renalice"), "drive user, another spelling");
    assert_eq!(found["account"], format!("{old}@{domain_a}"));

    // Alice renames on A, her new address's key with it.
    let master_key = test_master_key(email);
    let me = json_response(
        c.get(format!("{a}/api/v1/account"))
            .bearer_auth(&token_a)
            .send()
            .unwrap(),
        "me",
    );
    let alice = common::User {
        id: me["id"].as_str().unwrap_or_default().to_owned(),
        binding: test_binding(email),
        username: old.into(),
        password: PASSWORD.into(),
        recovery_entropy: [0; 32],
        token: token_a.clone(),
        identity: kutup_crypto::identity::AccountIdentityKeysV1::derive(
            &test_roots(email).identity,
        )
        .unwrap(),
        master_key,
        roots: test_roots(email),
        person: AccountRef::new(&domain_a, me["accountId"].as_str().unwrap()).unwrap(),
        account: format!("{old}@{domain_a}"),
    };
    let renamed = common::rename_account(c, a, &alice, new, false);
    assert!(renamed.status.is_success(), "rename: {}", renamed.body);

    // B learns the chain: verified, the current address A's, every address on A.
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    let chains = loop {
        let chains = json_response(
            c.get(format!(
                "{b}/api/v1/accounts/by-address/{old}@{domain_a}/renames"
            ))
            .bearer_auth(&token_b)
            .send()
            .unwrap(),
            "renames on B",
        );
        if chains["chains"].as_array().is_some_and(|c| !c.is_empty()) {
            break chains;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "B never learned: {chains}"
        );
        std::thread::sleep(Duration::from_secs(2));
    };
    assert_eq!(chains["version"], 1);
    let entry = &chains["chains"][0];
    assert_eq!(entry["current"], format!("{new}@{domain_a}"));
    assert_eq!(
        entry["incarnationId"],
        json!(alice.identity.incarnation_id())
    );
    let statements: Vec<kutup_crypto::account_rename::AccountRenameV1> =
        serde_json::from_value(entry["chain"].clone()).unwrap();
    let view = kutup_crypto::account_rename::verify_chain(
        &alice.identity.authority_public_key(),
        alice.id.parse().unwrap(),
        &statements,
    )
    .unwrap();
    assert_eq!(view.current, format!("{new}@{domain_a}"));

    // Looking up the old name through B: where the account went, relayed.
    let r = drive_user(old);
    assert_eq!(r.status().as_u16(), 409);
    let relayed: Value = r.json().unwrap();
    assert_eq!(relayed["code"], "renamed", "{relayed}");
    assert_eq!(
        relayed["renames"]["chains"][0]["current"],
        format!("{new}@{domain_a}")
    );
    // And the new name is found.
    let found = json_response(drive_user(new), "drive user after");
    assert_eq!(found["account"], format!("{new}@{domain_a}"));
}

/// A two-server account as the common helpers take it, from its seeded keys.
fn federated_user(
    c: &Client,
    base: &str,
    email: &str,
    username: &str,
    token: &str,
) -> common::User {
    let me = json_response(
        c.get(format!("{base}/api/v1/account"))
            .bearer_auth(token)
            .send()
            .unwrap(),
        "me",
    );
    let master_key = test_master_key(email);
    common::User {
        id: me["id"].as_str().unwrap().to_owned(),
        binding: test_binding(email),
        username: username.into(),
        password: PASSWORD.into(),
        recovery_entropy: [0; 32],
        token: token.to_owned(),
        identity: kutup_crypto::identity::AccountIdentityKeysV1::derive(
            &test_roots(email).identity,
        )
        .unwrap(),
        master_key,
        roots: test_roots(email),
        person: AccountRef::new(
            me["server"].as_str().unwrap(),
            me["accountId"].as_str().unwrap(),
        )
        .unwrap(),
        account: format!("{username}@{}", me["server"].as_str().unwrap()),
    }
}

/// An editor on another server keeps editing a file past the home's
/// `remoteManifestMaxAgeSeconds`: once its cached head of the editor's
/// account is that old, the home reads the head again before it takes a
/// frame. The head hasn't changed, so the device still counts and its frames
/// are kept (a frame on a refreshed, unchanged head is never dropped). A
/// frame the editor's account didn't sign (another key, or a device it
/// doesn't list) is never kept, though the editor's own server relays it.
fn remote_editor_past_max_age(c: &Client, a: &str, b: &str, admin_a: &str) {
    use futures_util::{SinkExt, StreamExt};
    use kutup_crypto::envelope::{self, kind, CollabFrameContextV3, Frame};
    use kutup_crypto::named_share::FileShareEnvelopeV1;
    let (owner_email, bob_email) = ("age-owner@example.test", "age-bob@example.test");
    let (owner_token, _) = register_account(c, a, owner_email, "age_owner");
    let (bob_token, _) = register_account(c, b, bob_email, "age_bob");
    let owner = federated_user(c, a, owner_email, "age_owner", &owner_token);
    let bob = federated_user(c, b, bob_email, "age_bob", &bob_token);
    let folder = common::create_folder(c, a, &owner);
    let file = common::seal_file(&folder, &Uuid::new_v4().to_string(), b"edited from B");
    assert!(common::upload(c, a, &owner.token, &folder, &file)
        .status()
        .is_success());
    let envelope = FileShareEnvelopeV1::seal(
        &file.key,
        &file.id,
        1,
        &owner.person,
        &owner.identity.incarnation_id(),
        owner.identity.drive_signing_key(),
        &bob.person,
        &bob.identity.incarnation_id(),
        &bob.identity.drive_xwing_public_key(),
    )
    .unwrap()
    .encode_b64()
    .unwrap();
    let invite = json_response(
        c.post(format!(
            "{a}/api/v1/drive/files/{}/federated-shares",
            file.id
        ))
        .bearer_auth(&owner.token)
        .json(&json!({
            "recipientServer": bob.person.server,
            "recipientAccountId": bob.person.account_id,
            "shareEnvelope": envelope,
            "canEdit": true,
        }))
        .send()
        .unwrap(),
        "share the file to edit",
    );
    let accepted = json_response(
        c.post(format!("{b}/api/v1/drive/federation/file-shares"))
            .bearer_auth(&bob.token)
            .json(&json!({
                "server": owner.person.server,
                "capability": invite_capability(invite["inviteUrl"].as_str().unwrap()),
            }))
            .send()
            .unwrap(),
        "accept the file to edit",
    );
    let incoming = accepted["id"].as_str().unwrap().to_owned();
    let device = common::register_device(c, b, &bob);
    let set_max_age = |seconds: Option<i64>| {
        let r = c
            .put(format!("{a}/api/v1/admin/settings"))
            .bearer_auth(admin_a)
            .json(&json!({ "remoteManifestMaxAgeSeconds": seconds.unwrap_or(300) }))
            .send()
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "remote manifest max age");
    };
    set_max_age(Some(60));

    // A frame of Bob's, as `device_id` and signed with `seed`.
    let frame = |sequence: u64, device_id: u32, seed: &[u8; 32]| {
        let context = CollabFrameContextV3::new(
            kind::YJS_UPDATE,
            1,
            1,
            &file.id,
            device_id,
            device.manifest_sequence,
            sequence,
        )
        .unwrap();
        let packed = envelope::seal_unsigned(b"an edit from B", &file.key, context).unwrap();
        envelope::sign(&Frame::unpack(&packed).unwrap(), &device.account, seed).unwrap()
    };
    // One frame through B's bridge; true once A kept it (`stored`).
    let kept = |bytes: Vec<u8>| {
        let ticket = json_response(
            c.post(format!("{b}/api/v1/account/devices/tickets"))
                .bearer_auth(&bob.token)
                .header(kutup_chat_proto::DEVICE_HEADER, device.header())
                .send()
                .unwrap(),
            "device ticket",
        );
        let url = format!(
            "{}/api/v1/drive/federation/file-shares/{incoming}/collab/ws?ticket={}",
            b.replacen("http", "ws", 1),
            ticket["ticket"].as_str().unwrap()
        );
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                use tokio_tungstenite::tungstenite::Message;
                let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
                socket.send(Message::Binary(bytes)).await.unwrap();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
                loop {
                    match tokio::time::timeout_at(deadline, socket.next()).await {
                        Ok(Some(Ok(Message::Text(text)))) if text.contains("\"stored\"") => {
                            return true
                        }
                        Ok(Some(Ok(_))) => {}
                        _ => return false,
                    }
                }
            })
    };
    assert!(
        kept(frame(1, device.id, &device.seed)),
        "the first frame from B is kept"
    );
    // Forged: a valid signature by a key Bob's account doesn't list, and a
    // device it doesn't list. Neither is kept.
    let other_key = [0x5a; 32];
    assert!(
        !kept(frame(2, device.id, &other_key)),
        "a frame signed by another key is not kept"
    );
    assert!(
        // A valid device id (1-127) that Bob's account doesn't list.
        !kept(frame(3, 127, &device.seed)),
        "a frame from a device Bob's account doesn't list is not kept"
    );
    println!("FEDERATED FORGED FRAMES ARE NOT KEPT");
    // Past the max age: the home reads the unchanged head again, and the
    // still-listed device's frame is kept.
    std::thread::sleep(Duration::from_secs(61));
    let after = kept(frame(4, device.id, &device.seed));
    set_max_age(None);
    assert!(after, "a listed device's frame is kept past the max age");
}

/// The capability in an invite link's fragment.
fn invite_capability(invite_url: &str) -> String {
    let invite = url::Url::parse(invite_url).unwrap();
    url::form_urlencoded::parse(invite.fragment().unwrap().as_bytes())
        .find(|(key, _)| key == "capability")
        .map(|(_, value)| value.into_owned())
        .unwrap()
}

/// Shares follow accounts, not names (docs/plans/account-ids.md): a folder
/// and a file shared across servers keep opening, and profile keys keep
/// passing, while both people rename; a name freed and taken by someone new
/// inherits none of it.
fn account_ids_phase(c: &Client, a: &str, b: &str) {
    use kutup_crypto::named_share::FileShareEnvelopeV1;
    let (owner_email, bob_email) = ("aid-owner@example.test", "aid-bob@example.test");
    let (owner_token, _) = register_account(c, a, owner_email, "aid_owner");
    let (bob_token, _) = register_account(c, b, bob_email, "aid_bob");
    let mut owner = federated_user(c, a, owner_email, "aid_owner", &owner_token);
    let mut bob = federated_user(c, b, bob_email, "aid_bob", &bob_token);
    let (domain_a, domain_b) = (owner.person.server.clone(), bob.person.server.clone());

    // The owner finds Bob by his name: his account and keys.
    let found = json_response(
        c.get(format!("{a}/api/v1/accounts/by-address/aid_bob@{domain_b}"))
            .bearer_auth(&owner.token)
            .send()
            .unwrap(),
        "find Bob",
    );
    assert_eq!(found["accountId"], bob.person.account_id.as_str());
    let bob_hpke = bob.identity.drive_xwing_public_key();

    // A folder and a file in it, each shared with Bob's account.
    let folder = common::create_folder(c, a, &owner);
    let named = NamedShareEnvelopeV1::seal(
        &folder.key,
        &folder.id,
        1,
        &owner.person,
        &owner.identity.incarnation_id(),
        owner.identity.drive_signing_key(),
        &bob.person,
        &bob.identity.incarnation_id(),
        &bob_hpke,
    )
    .unwrap()
    .encode_b64()
    .unwrap();
    let share_folder = |envelope: &str| {
        c.post(format!(
            "{a}/api/v1/drive/collections/{}/federated-shares",
            folder.id
        ))
        .bearer_auth(&owner.token)
        .json(&json!({
            "recipientServer": domain_b,
            "recipientAccountId": bob.person.account_id,
            "namedShareEnvelope": envelope,
            "canUpload": false,
            "canDelete": false,
            "uploadQuotaBytes": null,
        }))
        .send()
        .unwrap()
    };
    let folder_invite = json_response(share_folder(&named), "share the folder");
    let folder_capability = invite_capability(folder_invite["inviteUrl"].as_str().unwrap());
    let sealed = common::seal_file(&folder, &Uuid::new_v4().to_string(), b"shared by account");
    let uploaded = common::upload(c, a, &owner.token, &folder, &sealed);
    assert!(
        uploaded.status().is_success(),
        "upload: {}",
        uploaded.status()
    );
    let file_envelope = FileShareEnvelopeV1::seal(
        &sealed.key,
        &sealed.id,
        1,
        &owner.person,
        &owner.identity.incarnation_id(),
        owner.identity.drive_signing_key(),
        &bob.person,
        &bob.identity.incarnation_id(),
        &bob_hpke,
    )
    .unwrap()
    .encode_b64()
    .unwrap();
    let file_invite = json_response(
        c.post(format!(
            "{a}/api/v1/drive/files/{}/federated-shares",
            sealed.id
        ))
        .bearer_auth(&owner.token)
        .json(&json!({
            "recipientServer": domain_b,
            "recipientAccountId": bob.person.account_id,
            "shareEnvelope": file_envelope,
            "canEdit": false,
        }))
        .send()
        .unwrap(),
        "share the file",
    );
    let file_capability = invite_capability(file_invite["inviteUrl"].as_str().unwrap());
    // The listed recipient is the name Bob's server answers, not the client's.
    let access = json_response(
        c.get(format!("{a}/api/v1/drive/collections/{}/access", folder.id))
            .bearer_auth(&owner.token)
            .send()
            .unwrap(),
        "folder access",
    );
    assert_eq!(access["federatedShares"][0]["recipientUsername"], "aid_bob");
    assert_eq!(
        access["federatedShares"][0]["recipientAccountId"],
        bob.person.account_id.as_str()
    );

    // Bob renames before he accepts: the invites are for his account.
    let renamed = common::rename_account(c, b, &bob, "aid_bobby", false);
    assert!(
        renamed.status.is_success(),
        "Bob's rename: {}",
        renamed.body
    );
    bob.username = "aid_bobby".into();
    let accepted = json_response(
        c.post(format!("{b}/api/v1/drive/federation/folder-shares"))
            .bearer_auth(&bob.token)
            .json(&json!({ "server": domain_a, "capability": folder_capability }))
            .send()
            .unwrap(),
        "accept the folder after Bob's rename",
    );
    let incoming_folder = accepted["id"].as_str().unwrap().to_owned();
    let accepted_file = json_response(
        c.post(format!("{b}/api/v1/drive/federation/file-shares"))
            .bearer_auth(&bob.token)
            .json(&json!({ "server": domain_a, "capability": file_capability }))
            .send()
            .unwrap(),
        "accept the file after Bob's rename",
    );
    let incoming_file = accepted_file["id"].as_str().unwrap().to_owned();

    // The owner renames too: both still open, read again from A.
    let renamed = common::rename_account(c, a, &owner, "aid_owner2", false);
    assert!(
        renamed.status.is_success(),
        "owner's rename: {}",
        renamed.body
    );
    owner.username = "aid_owner2".into();
    let incoming = json_response(
        c.get(format!("{b}/api/v1/drive/federation/folder-shares"))
            .bearer_auth(&bob.token)
            .send()
            .unwrap(),
        "Bob's shares after both renames",
    );
    let row = incoming
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == incoming_folder.as_str())
        .expect("the folder share is still there");
    let opened = NamedShareEnvelopeV1::decode_b64(row["namedShareEnvelope"].as_str().unwrap())
        .unwrap()
        .open(
            &folder.id,
            1,
            &owner.person,
            &owner.identity.incarnation_id(),
            &owner.identity.drive_signing_public_key(),
            &bob.person,
            &bob.identity.incarnation_id(),
            bob.identity.drive_xwing_private_key(),
        )
        .unwrap();
    assert_eq!(opened.as_slice(), folder.key);
    let file_now = json_response(
        c.get(format!(
            "{b}/api/v1/drive/federation/file-shares/{incoming_file}"
        ))
        .bearer_auth(&bob.token)
        .send()
        .unwrap(),
        "Bob's file after both renames",
    );
    let opened = FileShareEnvelopeV1::decode_b64(file_now["shareEnvelope"].as_str().unwrap())
        .unwrap()
        .open(
            &sealed.id,
            1,
            &owner.person,
            &owner.identity.incarnation_id(),
            &owner.identity.drive_signing_public_key(),
            &bob.person,
            &bob.identity.incarnation_id(),
            bob.identity.drive_xwing_private_key(),
        )
        .unwrap();
    assert_eq!(opened.as_slice(), sealed.key);

    // Profile keys pass between the two accounts after both renames.
    drive_profile_key_exchange(
        c,
        a,
        b,
        &owner.token,
        &bob.token,
        (&owner.person, &owner.identity),
        (&bob.person, &bob.identity),
    );

    // An invite Bob has not accepted yet, then his old name freed and taken
    // by someone new on B.
    let pending = json_response(share_folder(&named), "a second invite for Bob");
    let pending_capability = invite_capability(pending["inviteUrl"].as_str().unwrap());
    let admin_b = setup_admin(c, b, ADMIN_B_EMAIL, "adminb");
    let freed = c
        .post(format!("{b}/api/v1/admin/names/aid_bob/free"))
        .bearer_auth(&admin_b)
        .send()
        .unwrap();
    assert_eq!(freed.status().as_u16(), 204, "free Bob's old name");
    let carol_email = "aid-carol@example.test";
    let (carol_token, _) = register_account(c, b, carol_email, "aid_bob");
    let carol = federated_user(c, b, carol_email, "aid_bob", &carol_token);
    assert_ne!(carol.person, bob.person, "a freed name is a new account");
    // She has none of Bob's shares, profile keys or invites.
    let carol_shares = json_response(
        c.get(format!("{b}/api/v1/drive/federation/folder-shares"))
            .bearer_auth(&carol.token)
            .send()
            .unwrap(),
        "Carol's shares",
    );
    assert_eq!(carol_shares, json!([]), "{carol_shares}");
    let carol_files = json_response(
        c.get(format!("{b}/api/v1/drive/federation/file-shares"))
            .bearer_auth(&carol.token)
            .send()
            .unwrap(),
        "Carol's files",
    );
    assert_eq!(carol_files, json!([]), "{carol_files}");
    let carol_people = json_response(
        c.get(format!("{b}/api/v1/drive/people"))
            .bearer_auth(&carol.token)
            .send()
            .unwrap(),
        "Carol's people",
    );
    assert_eq!(carol_people["people"], json!([]), "{carol_people}");
    let taken = c
        .post(format!("{b}/api/v1/drive/federation/folder-shares"))
        .bearer_auth(&carol.token)
        .json(&json!({ "server": domain_a, "capability": pending_capability }))
        .send()
        .unwrap();
    assert!(
        taken.status().is_client_error(),
        "Carol accepted Bob's invite: {}",
        taken.status()
    );
    // The owner's share still names Bob's account; the name now leads to Carol.
    let access = json_response(
        c.get(format!("{a}/api/v1/drive/collections/{}/access", folder.id))
            .bearer_auth(&owner.token)
            .send()
            .unwrap(),
        "folder access after the name moved",
    );
    assert!(access["federatedShares"]
        .as_array()
        .unwrap()
        .iter()
        .all(|share| share["recipientAccountId"] == bob.person.account_id.as_str()));
    let now_found = json_response(
        c.get(format!("{a}/api/v1/accounts/by-address/aid_bob@{domain_b}"))
            .bearer_auth(&owner.token)
            .send()
            .unwrap(),
        "find aid_bob again",
    );
    assert_eq!(now_found["accountId"], carol.person.account_id.as_str());
    // Bob, by his id, is still Bob, under his new name. A fetched Bob for
    // the shares, before he renamed, and keeps that answer half a minute;
    // B announces the rename as it commits, and the announce drops it. The
    // wait is for that delivery only, well inside the half minute.
    let by_id = || {
        json_response(
            c.get(format!("{a}/api/v1/accounts/{}", bob.person.account_id))
                .query(&[("server", domain_b.as_str())])
                .bearer_auth(&owner.token)
                .send()
                .unwrap(),
            "Bob by id",
        )
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut found = by_id();
    while found["account"] != format!("aid_bobby@{domain_b}") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(250));
        found = by_id();
    }
    assert_eq!(found["account"], format!("aid_bobby@{domain_b}"), "{found}");
    assert_eq!(found["accountId"], bob.person.account_id.as_str());
}

#[test]
fn chat_federation_live() {
    let Ok(phase) = std::env::var("KUTUP_FEDERATION_PHASE") else {
        eprintln!("KUTUP_FEDERATION_PHASE unset — skipping two-server live test");
        return;
    };
    let a = std::env::var("KUTUP_FEDERATION_SERVER_A").unwrap();
    let b = std::env::var("KUTUP_FEDERATION_SERVER_B").unwrap();
    let c = client();

    match phase.as_str() {
        "setup" => setup_phase(&c, &a, &b),
        "browser-setup" => browser_setup_phase(&c, &a, &b),
        "queue" => queue_phase(&c, &a),
        "verify-retry" => verify_retry_phase(&c, &a, &b),
        "calls" => calls_phase(&c, &a, &b),
        "renames" => renames_phase(&c, &a, &b),
        "account-ids" => account_ids_phase(&c, &a, &b),
        _ => panic!("unknown KUTUP_FEDERATION_PHASE: {phase}"),
    }
}
