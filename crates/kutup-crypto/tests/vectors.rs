//! Checked-in canonical vectors for Kutup-owned cryptographic formats. The
//! browser WASM bridge and native clients consume this same Rust implementation.
// Vector tests compute expected values with reference implementations,
// independently of kutup_crypto::primitives.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use base64::Engine;
use serde::Deserialize;

use kutup_crypto::{
    account_record::{self, AccountRecordPurpose},
    account_roots::{DriveRoot, RootGeneration},
    asset,
    drive_envelope::{self, DriveEnvelopeContextV1, DriveEnvelopePurpose},
    envelope,
    identity::AccountIdentityKeysV1,
    kdf,
    local_state::{self, LocalStatePurpose},
};

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("valid base64")
}

#[derive(Deserialize)]
struct CryptoVectors {
    #[serde(rename = "recoveryAuth")]
    recovery_auth: RecoveryAuthVec,
    #[serde(rename = "accountIdentity")]
    account_identity: AccountIdentityVec,
    #[serde(rename = "accountRecord")]
    account_record: AccountRecordVec,
    #[serde(rename = "driveEnvelope")]
    drive_envelope: DriveEnvelopeVec,
    asset: AssetVec,
    thumbnail: ThumbnailVec,
    #[serde(rename = "collectionKeyring")]
    collection_keyring: KeyringVec,
    #[serde(rename = "fileKeyring")]
    file_keyring: FileKeyringVec,
    #[serde(rename = "liveLocation")]
    live_location: LiveLocationVec,
    #[serde(rename = "fileMetadata")]
    file_metadata: FileMetadataVec,
    #[serde(rename = "photosLibrary")]
    photos_library: PhotosLibraryVec,
    #[serde(rename = "albumRecord")]
    album_record: AlbumRecordVec,
    #[serde(rename = "collabFrame")]
    collab_frame: CollabFrameVec,
    #[serde(rename = "localState")]
    local_state: LocalStateVecs,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileMetadataVec {
    canonical: Vec<FileMetadataCase>,
    invalid: Vec<String>,
    newer: Vec<String>,
    content_hash: ContentHashVec,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PhotosLibraryVec {
    master_key: String,
    binding: String,
    /// The record's id, unpadded base64url of its 32 bytes.
    record_id: String,
    first: PhotosLibraryRecordVec,
    second: PhotosLibraryRecordVec,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AlbumRecordVec {
    album_key: String,
    album_id: String,
    owner_id: String,
    epoch: u32,
    revision: u64,
    plaintext: String,
    nonce: String,
    envelope: String,
    invalid: Vec<String>,
    newer: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PhotosLibraryRecordVec {
    revision: u64,
    plaintext: String,
    nonce: String,
    envelope: String,
}

#[derive(Deserialize)]
struct FileMetadataCase {
    input: String,
    output: String,
}

#[derive(Deserialize)]
struct ContentHashVec {
    chunks: Vec<String>,
    hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveLocationVec {
    key: String,
    stream_id: String,
    counter: u64,
    nonce: String,
    point: LiveLocationPointVec,
    envelope: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LiveLocationPointVec {
    lat: f64,
    lon: f64,
    accuracy_m: u32,
    at_ms: u64,
}

#[derive(Deserialize)]
struct LocalStateVecs {
    key: String,
    #[serde(rename = "sessionFork")]
    session_fork: LocalStateVec,
    #[serde(rename = "webSession")]
    web_session: LocalStateVec,
    #[serde(rename = "manifestPins")]
    manifest_pins: ManifestPinsVec,
}

#[derive(Deserialize)]
struct ManifestPinsVec {
    #[serde(rename = "masterKey")]
    master_key: String,
    profile: String,
    nonce: String,
    plaintext: String,
    envelope: String,
}

#[derive(Deserialize)]
struct LocalStateVec {
    profile: String,
    nonce: String,
    plaintext: String,
    envelope: String,
}

#[derive(Deserialize)]
struct RecoveryAuthVec {
    entropy: String,
    binding: String,
    expected: String,
}
#[derive(Deserialize)]
struct AccountIdentityVec {
    #[serde(rename = "masterKey")]
    master_key: String,
    #[serde(rename = "authorityPublicKey")]
    authority_public_key: String,
    #[serde(rename = "authorityKeyId")]
    authority_key_id: String,
    #[serde(rename = "incarnationId")]
    incarnation_id: String,
    #[serde(rename = "driveXwingPublicKey")]
    drive_xwing_public_key: String,
    #[serde(rename = "driveXwingPrivateKey")]
    drive_xwing_private_key: String,
    #[serde(rename = "driveSigningPublicKey")]
    drive_signing_public_key: String,
}
#[derive(Deserialize)]
struct AccountRecordVec {
    plaintext: String,
    key: String,
    purpose: u16,
    binding: String,
    #[serde(rename = "objectId", default)]
    object_id: String,
    /// The AEAD key derived for this envelope.
    #[serde(rename = "aeadKey", default)]
    aead_key: String,
    nonce: String,
    envelope: String,
}
#[derive(Deserialize)]
struct DriveEnvelopeVec {
    plaintext: String,
    #[serde(rename = "rootKey")]
    root_key: String,
    purpose: u8,
    epoch: u32,
    revision: u64,
    #[serde(rename = "objectId")]
    object_id: String,
    #[serde(rename = "parentId")]
    parent_id: String,
    nonce: String,
    envelope: String,
    /// Well-encrypted envelopes whose padding is wrong: refused on open.
    #[serde(rename = "invalidPadding")]
    invalid_padding: Vec<String>,
    /// Envelopes whose sealed length the policy refuses before decryption.
    #[serde(rename = "invalidSealedLength")]
    invalid_sealed_length: Vec<String>,
    /// A plaintext of `len` bytes seals to `sealed_len` bytes, or is refused.
    limits: Vec<DriveEnvelopeLimit>,
}
#[derive(Deserialize)]
struct DriveEnvelopeLimit {
    purpose: u8,
    len: usize,
    #[serde(rename = "sealedLen")]
    sealed_len: Option<usize>,
}
#[derive(Deserialize)]
struct AssetVec {
    #[serde(rename = "fileKey")]
    file_key: String,
    #[serde(rename = "fileId")]
    file_id: String,
    #[serde(rename = "assetId")]
    asset_id: String,
    generation: u32,
    nonce: String,
    plaintext: String,
    envelope: String,
}
#[derive(Deserialize)]
struct ThumbnailVec {
    #[serde(rename = "fileKey")]
    file_key: String,
    #[serde(rename = "fileId")]
    file_id: String,
    #[serde(rename = "revisionId")]
    revision_id: String,
    generation: u32,
    variant: String,
    nonce: String,
    format: String,
    width: u16,
    height: u16,
    image: String,
    envelope: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyringVec {
    collection_id: String,
    owner_account_id: String,
    authority_public_key: String,
    keys: Vec<String>,
    chain: Vec<KeyringLinkVec>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyringLinkVec {
    epoch: u32,
    statement: String,
    previous_key_envelope: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileKeyringVec {
    file_id: String,
    keys: Vec<String>,
    chain: Vec<FileKeyLinkVec>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileKeyLinkVec {
    generation: u32,
    previous_key_envelope: String,
}
#[derive(Deserialize)]
struct CollabFrameVec {
    #[serde(rename = "fileKey")]
    file_key: String,
    #[serde(rename = "signingSeed")]
    signing_seed: String,
    #[serde(rename = "signingPublicKey")]
    signing_public_key: String,
    kind: u8,
    #[serde(rename = "keyGeneration")]
    key_generation: u32,
    #[serde(rename = "docKeyId")]
    doc_key_id: u32,
    #[serde(rename = "fileId")]
    file_id: String,
    /// The sender account, beside the frame (`aci:<uuid>@<server>`).
    #[serde(rename = "senderAccount")]
    sender_account: String,
    #[serde(rename = "deviceId")]
    device_id: u32,
    #[serde(rename = "manifestSequence")]
    manifest_sequence: u64,
    sequence: u64,
    nonce: String,
    plaintext: String,
    frame: String,
}

fn load_crypto() -> CryptoVectors {
    let raw = include_str!("vectors/crypto.json");
    serde_json::from_str(raw).expect("parse crypto.json")
}

#[test]
fn recovery_auth_proof_vector() {
    let v = load_crypto().recovery_auth;
    let proof = kdf::derive_recovery_auth_proof(&b64(&v.entropy), &v.binding).unwrap();
    assert_eq!(proof.as_slice(), &b64(&v.expected));
}

#[test]
fn account_identity_vector() {
    let vector = load_crypto().account_identity;
    let master_key: [u8; 32] = b64(&vector.master_key).try_into().unwrap();
    let identity = AccountIdentityKeysV1::derive(
        &kutup_crypto::account_roots::IdentityRoot::from_bytes(master_key),
    )
    .unwrap();
    assert_eq!(
        identity.authority_public_key().as_slice(),
        b64(&vector.authority_public_key)
    );
    assert_eq!(identity.authority_key_id(), vector.authority_key_id);
    assert_eq!(identity.incarnation_id(), vector.incarnation_id);
    assert_eq!(
        identity.drive_xwing_public_key().as_slice(),
        b64(&vector.drive_xwing_public_key)
    );
    assert_eq!(
        identity.drive_xwing_private_key().as_slice(),
        b64(&vector.drive_xwing_private_key)
    );
    assert_eq!(
        identity.drive_signing_public_key().as_slice(),
        b64(&vector.drive_signing_public_key)
    );
}

#[test]
fn account_record_vector() {
    let vector = load_crypto().account_record;
    let purpose = AccountRecordPurpose::try_from(vector.purpose).unwrap();
    // A key binding, an object, a key derived for them.
    let object = b64(&vector.object_id);
    let envelope = account_record::seal_suite(
        account_record::AccountRecordSuiteId::V1,
        &b64(&vector.plaintext),
        &b64(&vector.key),
        purpose,
        kutup_crypto::account_record::MasterKeyGeneration::FIRST,
        &vector.binding,
        &object,
        purpose.policy().mutable.then_some(1),
        &b64(&vector.nonce),
    )
    .unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD.encode(&envelope),
        vector.envelope
    );
    assert_eq!(
        account_record::open_revision(
            &envelope,
            &b64(&vector.key),
            purpose,
            &vector.binding,
            &object
        )
        .unwrap(),
        (b64(&vector.plaintext), 1)
    );
    // The per-envelope key, pinned.
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .encode(account_record::aead_key_for_vectors(&b64(&vector.key), &envelope).unwrap()),
        vector.aead_key
    );
    // Refused: another object, binding or purpose; an unknown suite; the
    // object id in the header changed.
    let key = b64(&vector.key);
    let refused = |envelope: &[u8], purpose, binding: &str, object: &[u8]| {
        account_record::open_revision(envelope, &key, purpose, binding, object).is_err()
    };
    assert!(refused(&envelope, purpose, &vector.binding, &[0; 16]));
    assert!(refused(
        &envelope,
        purpose,
        "1b6b5e0c-4c1e-4b8e-9c2d-6a1f3e5d7c9b",
        &object
    ));
    assert!(refused(
        &envelope,
        AccountRecordPurpose::PasswordMasterKey,
        &vector.binding,
        &object
    ));
    let mut downgraded = envelope.clone();
    downgraded[9] = 2;
    assert!(refused(&downgraded, purpose, &vector.binding, &object));
    assert!(refused(&downgraded, purpose, &vector.binding, &[]));
    let object_at = 18 + vector.binding.len() + 1;
    let mut moved = envelope.clone();
    moved[object_at] ^= 0x01;
    let mut moved_object = object.clone();
    moved_object[0] ^= 0x01;
    assert!(refused(&moved, purpose, &vector.binding, &moved_object));
}

#[test]
fn drive_envelope_vector() {
    let vector = load_crypto().drive_envelope;
    let context = DriveEnvelopeContextV1::new(
        DriveEnvelopePurpose::try_from(vector.purpose).unwrap(),
        vector.epoch,
        vector.revision,
        &vector.object_id,
        &vector.parent_id,
    )
    .unwrap();
    let envelope = drive_envelope::seal_with_nonce(
        &b64(&vector.plaintext),
        &b64(&vector.root_key),
        context,
        &b64(&vector.nonce),
    )
    .unwrap();
    assert_eq!(envelope, b64(&vector.envelope));
    assert_eq!(
        drive_envelope::open(&envelope, &b64(&vector.root_key), context).unwrap(),
        b64(&vector.plaintext)
    );
    for bad in &vector.invalid_padding {
        assert!(drive_envelope::open(&b64(bad), &b64(&vector.root_key), context).is_err());
    }
    for bad in &vector.invalid_sealed_length {
        assert!(drive_envelope::validate(&b64(bad), context).is_err());
        assert!(drive_envelope::open(&b64(bad), &b64(&vector.root_key), context).is_err());
    }
    for limit in &vector.limits {
        let context = DriveEnvelopeContextV1::new(
            DriveEnvelopePurpose::try_from(limit.purpose).unwrap(),
            vector.epoch,
            vector.revision,
            &vector.object_id,
            &vector.parent_id,
        )
        .unwrap();
        let sealed = drive_envelope::seal(&vec![b'a'; limit.len], &b64(&vector.root_key), context);
        match limit.sealed_len {
            Some(len) => {
                let sealed = sealed.unwrap();
                assert_eq!(
                    sealed.len(),
                    len,
                    "purpose {} len {}",
                    limit.purpose,
                    limit.len
                );
                assert_eq!(
                    drive_envelope::open(&sealed, &b64(&vector.root_key), context)
                        .unwrap()
                        .len(),
                    limit.len
                );
            }
            None => assert!(
                sealed.is_err(),
                "purpose {} len {}",
                limit.purpose,
                limit.len
            ),
        }
    }
}

#[test]
fn whiteboard_asset_matches_canonical_vector() {
    let v = load_crypto().asset;
    let context =
        DriveEnvelopeContextV1::whiteboard_asset(&v.file_id, &v.asset_id, v.generation).unwrap();
    let envelope = drive_envelope::seal_with_nonce(
        &b64(&v.plaintext),
        &b64(&v.file_key),
        context,
        &b64(&v.nonce),
    )
    .unwrap();
    assert_eq!(envelope, b64(&v.envelope));
    let dec = asset::decrypt_asset(
        &envelope,
        &v.file_id,
        &v.asset_id,
        v.generation,
        &b64(&v.file_key),
    )
    .unwrap();
    assert_eq!(dec, b64(&v.plaintext), "asset plaintext mismatch");
}

// --- Rust-only round-trips that complement the Go-cross vectors -------------

#[test]
fn asset_tamper_and_aad_fail() {
    let file_key = [0xCDu8; 32];
    let file_id = "11111111-1111-4111-8111-111111111111";
    let other_file_id = "33333333-3333-4333-8333-333333333333";
    let blob = asset::encrypt_asset(b"payload", file_id, "asset", 1, &file_key).unwrap();
    assert!(asset::decrypt_asset(&blob, file_id, "other", 1, &file_key).is_err());
    assert!(asset::decrypt_asset(&blob, other_file_id, "asset", 1, &file_key).is_err());
    assert!(asset::decrypt_asset(&blob, file_id, "asset", 2, &file_key).is_err());
    // Tampered ciphertext fails.
    let mut bad = blob.clone();
    let n = bad.len();
    bad[n - 1] ^= 0xff;
    assert!(asset::decrypt_asset(&bad, file_id, "asset", 1, &file_key).is_err());
}

// --- envelope -------------------------------------------------------------

#[test]
fn collaboration_frame_matches_canonical_vector() {
    let v = load_crypto().collab_frame;
    let context = envelope::CollabFrameContextV3::new(
        v.kind,
        v.key_generation,
        v.doc_key_id,
        &v.file_id,
        v.device_id,
        v.manifest_sequence,
        v.sequence,
    )
    .unwrap();
    let sender: kutup_crypto::account_ref::AccountRef = v.sender_account.parse().unwrap();
    let unsigned = envelope::seal_unsigned_with_nonce(
        &b64(&v.plaintext),
        &b64(&v.file_key),
        context,
        &b64(&v.nonce),
    )
    .unwrap();
    let signed = envelope::sign(
        &envelope::Frame::unpack(&unsigned).unwrap(),
        &sender,
        &b64(&v.signing_seed),
    )
    .unwrap();
    assert_eq!(signed, b64(&v.frame));
    envelope::verify(&signed, &sender, &b64(&v.signing_public_key)).unwrap();
    let (parsed, plaintext) =
        envelope::open(&signed, &b64(&v.file_key), &v.file_id, v.key_generation).unwrap();
    assert_eq!(parsed.context(), context);
    assert_eq!(plaintext, b64(&v.plaintext));

    let mut tampered = signed;
    tampered[100] ^= 0x01;
    assert!(envelope::verify(&tampered, &sender, &b64(&v.signing_public_key)).is_err());
}

#[test]
fn local_state_fork_and_web_session_match_canonical_vectors() {
    let v = load_crypto().local_state;
    let key = b64(&v.key);
    for (vec, purpose) in [
        (&v.session_fork, LocalStatePurpose::SessionFork),
        (&v.web_session, LocalStatePurpose::WebSession),
    ] {
        let nonce: [u8; 24] = b64(&vec.nonce).try_into().expect("24-byte nonce");
        let sealed =
            local_state::seal_with_nonce(&b64(&vec.plaintext), &key, purpose, &vec.profile, &nonce)
                .unwrap();
        assert_eq!(sealed, b64(&vec.envelope), "{purpose:?} envelope mismatch");
        let opened = local_state::open(&sealed, &key, purpose, &vec.profile).unwrap();
        assert_eq!(opened, b64(&vec.plaintext));
    }
}

/// A web app's manifest pins, sealed under the key its master key derives:
/// another account's master key, another profile or purpose opens nothing.
#[test]
fn manifest_pins_match_the_canonical_vector() {
    let v = load_crypto().local_state.manifest_pins;
    let master: [u8; 32] = b64(&v.master_key).try_into().expect("32-byte master key");
    let key = local_state::manifest_pins_key(&master).unwrap();
    let nonce: [u8; 24] = b64(&v.nonce).try_into().expect("24-byte nonce");
    let sealed = local_state::seal_with_nonce(
        &b64(&v.plaintext),
        key.as_slice(),
        LocalStatePurpose::ManifestPins,
        &v.profile,
        &nonce,
    )
    .unwrap();
    assert_eq!(sealed, b64(&v.envelope));
    let opened = local_state::open(
        &sealed,
        key.as_slice(),
        LocalStatePurpose::ManifestPins,
        &v.profile,
    )
    .unwrap();
    assert_eq!(opened, b64(&v.plaintext));
    let other = local_state::manifest_pins_key(&[0x41; 32]).unwrap();
    assert!(local_state::open(
        &sealed,
        other.as_slice(),
        LocalStatePurpose::ManifestPins,
        &v.profile
    )
    .is_err());
    assert!(local_state::open(
        &sealed,
        key.as_slice(),
        LocalStatePurpose::ManifestPins,
        "web-drive:x"
    )
    .is_err());
    assert!(local_state::open(
        &sealed,
        key.as_slice(),
        LocalStatePurpose::WebSession,
        &v.profile
    )
    .is_err());
}

#[test]
fn local_state_payloads_are_bound_to_purpose_and_profile() {
    let v = load_crypto().local_state;
    let key = b64(&v.key);
    let fork = b64(&v.session_fork.envelope);
    // A fork payload minted for drive opens neither as chat's nor as a
    // persisted web session.
    assert!(local_state::open(&fork, &key, LocalStatePurpose::SessionFork, "web-chat").is_err());
    assert!(local_state::open(&fork, &key, LocalStatePurpose::WebSession, "web-drive").is_err());
    let mut tampered = fork.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(
        local_state::open(&tampered, &key, LocalStatePurpose::SessionFork, "web-drive").is_err()
    );
}

#[test]
fn thumbnail_matches_canonical_vector() {
    use kutup_crypto::thumbnail::{self, Thumbnail, ThumbnailFormat, ThumbnailVariant};
    let v = load_crypto().thumbnail;
    let variant = ThumbnailVariant::try_from(v.variant.as_str()).unwrap();
    assert_eq!(v.format, "jpeg");
    let expected = Thumbnail {
        format: ThumbnailFormat::Jpeg,
        width: v.width,
        height: v.height,
        image: b64(&v.image),
    };
    let envelope = thumbnail::seal_with_nonce(
        &expected,
        variant,
        &b64(&v.file_key),
        &v.file_id,
        &v.revision_id,
        v.generation,
        &b64(&v.nonce),
    )
    .unwrap();
    assert_eq!(envelope, b64(&v.envelope));
    thumbnail::validate(&envelope, variant, &v.file_id, &v.revision_id, v.generation).unwrap();
    let opened = thumbnail::open(
        &envelope,
        variant,
        &b64(&v.file_key),
        &v.file_id,
        &v.revision_id,
        v.generation,
    )
    .unwrap();
    assert_eq!(opened, expected);
    assert!(thumbnail::open(
        &envelope,
        ThumbnailVariant::Large,
        &b64(&v.file_key),
        &v.file_id,
        &v.revision_id,
        v.generation
    )
    .is_err());
    // A thumbnail of another revision of the file.
    assert!(thumbnail::validate(
        &envelope,
        variant,
        &v.file_id,
        "44444444-4444-4444-8444-444444444444",
        v.generation
    )
    .is_err());
}

#[test]
fn collection_keyring_matches_canonical_vector() {
    use kutup_crypto::collection_keyring::{self, EpochLinkV1};
    let v = load_crypto().collection_keyring;
    let chain: Vec<EpochLinkV1> = v
        .chain
        .iter()
        .map(|l| EpochLinkV1 {
            epoch: l.epoch,
            statement: l.statement.clone(),
            previous_key_envelope: l.previous_key_envelope.clone(),
        })
        .collect();
    let current = b64(v.keys.last().unwrap());
    let keys = collection_keyring::unlock(
        &current,
        &v.collection_id,
        &v.owner_account_id,
        &b64(&v.authority_public_key),
        &chain,
    )
    .unwrap();
    assert_eq!(keys.len(), v.keys.len());
    for (got, want) in keys.iter().zip(&v.keys) {
        assert_eq!(got.as_slice(), b64(want).as_slice());
    }
    // An earlier key (a removed member's) does not unlock the history.
    assert!(collection_keyring::unlock(
        &b64(&v.keys[1]),
        &v.collection_id,
        &v.owner_account_id,
        &b64(&v.authority_public_key),
        &chain,
    )
    .is_err());
}

#[test]
fn file_keyring_matches_canonical_vector() {
    use kutup_crypto::file_keyring::{self, FileKeyLinkV1};
    let v = load_crypto().file_keyring;
    let chain: Vec<FileKeyLinkV1> = v
        .chain
        .iter()
        .map(|l| FileKeyLinkV1 {
            generation: l.generation,
            previous_key_envelope: l.previous_key_envelope.clone(),
        })
        .collect();
    let generation = v.keys.len() as u32;
    let current = b64(v.keys.last().unwrap());
    for (index, want) in v.keys.iter().enumerate() {
        let key = file_keyring::key_at(&current, &v.file_id, generation, &chain, index as u32 + 1)
            .unwrap();
        assert_eq!(key.as_slice(), b64(want).as_slice());
    }
    // An earlier key (a removed member's) does not open the newer links.
    assert!(file_keyring::key_at(&b64(&v.keys[1]), &v.file_id, generation, &chain, 1).is_err());
}

/// Prints the vectors that bind Drive file values to their file and key
/// generation, for `tests/vectors/crypto.json`:
/// `cargo test -p kutup-crypto --test vectors print_file_bound_vectors -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_file_bound_vectors() {
    let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let file_id = "11111111-1111-4111-8111-111111111111";

    let asset_key = [0x41u8; 32];
    let asset_plain = b"data:image/png;base64,iVBORw0KGgo=";
    let asset_nonce = [0x44u8; 24];
    let asset = serde_json::json!({
        "fileKey": e(&asset_key),
        "fileId": file_id,
        "assetId": "asset-abc",
        "generation": 3,
        "nonce": e(&asset_nonce),
        "plaintext": e(asset_plain),
        "envelope": e(&drive_envelope::seal_with_nonce(
            asset_plain,
            &asset_key,
            DriveEnvelopeContextV1::whiteboard_asset(file_id, "asset-abc", 3).unwrap(),
            &asset_nonce,
        ).unwrap()),
    });

    let keys = [[0x71u8; 32], [0x72u8; 32], [0x73u8; 32]];
    let chain: Vec<_> = (2..=3u32)
        .map(|generation| {
            serde_json::json!({
                "generation": generation,
                "previousKeyEnvelope": e(&drive_envelope::seal_with_nonce(
                    &keys[generation as usize - 2],
                    &keys[generation as usize - 1],
                    DriveEnvelopeContextV1::previous_file_key(file_id, generation).unwrap(),
                    &[0x50u8 + generation as u8; 24],
                ).unwrap()),
            })
        })
        .collect();
    let keyring = serde_json::json!({
        "fileId": file_id,
        "keys": keys.iter().map(|k| e(k)).collect::<Vec<_>>(),
        "chain": chain,
    });

    let frame_key = [0x41u8; 32];
    let seed = [0x55u8; 32];
    let plaintext = b"canonical collaboration update";
    let nonce = [0x66u8; 24];
    let sender_account = "aci:0b6b5e0c-4c1e-4b8e-9c2d-6a1f3e5d7c9b@example.test";
    let sender: kutup_crypto::account_ref::AccountRef = sender_account.parse().unwrap();
    let context = envelope::CollabFrameContextV3::new(1, 3, 7, file_id, 42, 5, 9).unwrap();
    let unsigned =
        envelope::seal_unsigned_with_nonce(plaintext, &frame_key, context, &nonce).unwrap();
    let signed =
        envelope::sign(&envelope::Frame::unpack(&unsigned).unwrap(), &sender, &seed).unwrap();
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let frame = serde_json::json!({
        "fileKey": e(&frame_key),
        "signingSeed": e(&seed),
        "signingPublicKey": e(&public),
        "kind": 1,
        "keyGeneration": 3,
        "docKeyId": 7,
        "fileId": file_id,
        "senderAccount": sender_account,
        "deviceId": 42,
        "manifestSequence": 5,
        "sequence": 9,
        "nonce": e(&nonce),
        "plaintext": e(plaintext),
        "frame": e(&signed),
    });

    println!(
        "{}",
        serde_json::json!({
            "asset": asset,
            "fileKeyring": keyring,
            "collabFrame": frame,
        })
    );
}

#[test]
fn live_location_update_matches_canonical_vector() {
    use kutup_crypto::live_location::{self, LiveLocationPoint};
    let v = load_crypto().live_location;
    let key = b64(&v.key);
    let stream_id = hex::decode(&v.stream_id).expect("hex stream id");
    let nonce: [u8; 24] = b64(&v.nonce).try_into().expect("24-byte nonce");
    let point = LiveLocationPoint {
        lat: v.point.lat,
        lon: v.point.lon,
        accuracy_m: v.point.accuracy_m,
        at_ms: v.point.at_ms,
    };
    let envelope = b64(&v.envelope);
    assert_eq!(
        live_location::seal_with_nonce(&key, &stream_id, v.counter, &point, &nonce).unwrap(),
        envelope
    );
    assert_eq!(
        live_location::open(&key, &stream_id, &envelope).unwrap(),
        (v.counter, point)
    );
    assert_eq!(live_location::counter_of(&envelope).unwrap(), v.counter);
}

#[test]
fn file_metadata_matches_canonical_vector() {
    use kutup_crypto::file_metadata::{self, ContentHasher};
    let v = load_crypto().file_metadata;
    for case in &v.canonical {
        let parsed = file_metadata::decode(case.input.as_bytes()).unwrap();
        assert_eq!(
            std::str::from_utf8(&file_metadata::encode(&parsed).unwrap()).unwrap(),
            case.output
        );
        assert_eq!(
            file_metadata::decode(case.output.as_bytes()).unwrap(),
            parsed
        );
    }
    for bad in &v.invalid {
        assert!(
            !file_metadata::decode(bad.as_bytes())
                .unwrap_err()
                .is_newer(),
            "{bad}"
        );
    }
    for newer in &v.newer {
        let error = file_metadata::decode(newer.as_bytes()).unwrap_err();
        assert!(error.is_newer(), "{newer}");
        assert!(error
            .to_string()
            .starts_with(kutup_crypto::error::NEWER_FORMAT_PREFIX));
    }
    let mut hasher = ContentHasher::new();
    for chunk in &v.content_hash.chunks {
        hasher.update(&b64(chunk));
    }
    assert_eq!(hasher.finish(), v.content_hash.hash);
}

fn photos_library_record_id(v: &PhotosLibraryVec) -> [u8; 32] {
    use base64::Engine as _;
    let id = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&v.record_id)
        .unwrap();
    assert_eq!(
        kutup_crypto::account_records::RecordScope::PhotosLibrary
            .object(&v.record_id)
            .unwrap(),
        id
    );
    id.try_into().unwrap()
}

#[test]
fn photos_library_matches_canonical_vector() {
    use kutup_crypto::photos_library;
    let v = load_crypto().photos_library;
    let key: [u8; 32] = b64(&v.master_key).try_into().unwrap();
    let id = photos_library_record_id(&v);
    let first = kutup_crypto::account_record::MasterKeyGeneration::FIRST;
    for record in [&v.first, &v.second] {
        let sealed = photos_library::seal_with_nonce(
            record.plaintext.as_bytes(),
            &key,
            first,
            &v.binding,
            &id,
            record.revision,
            &b64(&record.nonce).try_into().unwrap(),
        )
        .unwrap();
        assert_eq!(sealed, b64(&record.envelope));
        let (opened, revision) = photos_library::open(&sealed, &key, &v.binding, &id).unwrap();
        assert_eq!(revision, record.revision);
        assert_eq!(opened, record.plaintext.as_bytes());
        photos_library::decode_library(&opened).unwrap();
    }
}

fn album_record_context(
    v: &AlbumRecordVec,
) -> kutup_crypto::drive_envelope::DriveEnvelopeContextV1 {
    kutup_crypto::drive_envelope::DriveEnvelopeContextV1::new(
        kutup_crypto::drive_envelope::DriveEnvelopePurpose::AlbumRecord,
        v.epoch,
        v.revision,
        &v.album_id,
        &v.owner_id,
    )
    .unwrap()
}

fn seal_album_record_vector(v: &AlbumRecordVec) -> Vec<u8> {
    kutup_crypto::drive_envelope::seal_with_nonce(
        v.plaintext.as_bytes(),
        &b64(&v.album_key),
        album_record_context(v),
        &b64(&v.nonce),
    )
    .unwrap()
}

#[test]
fn album_record_matches_canonical_vector() {
    use kutup_crypto::{album_record, drive_envelope};
    let v = load_crypto().album_record;
    let sealed = seal_album_record_vector(&v);
    assert_eq!(sealed, b64(&v.envelope));
    let opened =
        drive_envelope::open(&sealed, &b64(&v.album_key), album_record_context(&v)).unwrap();
    assert_eq!(opened, v.plaintext.as_bytes());
    let record = album_record::decode_album_record(&opened).unwrap();
    assert_eq!(album_record::encode_album_record(&record).unwrap(), opened);
    for bad in &v.invalid {
        assert!(
            !album_record::decode_album_record(bad.as_bytes())
                .unwrap_err()
                .is_newer(),
            "{bad}"
        );
    }
    for newer in &v.newer {
        assert!(
            album_record::decode_album_record(newer.as_bytes())
                .unwrap_err()
                .is_newer(),
            "{newer}"
        );
    }
}

/// Prints the `albumRecord` envelope:
/// `cargo test -p kutup-crypto --test vectors print_album_record_vector -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_album_record_vector() {
    use base64::Engine as _;
    let v = load_crypto().album_record;
    println!(
        "envelope {}",
        base64::engine::general_purpose::STANDARD.encode(seal_album_record_vector(&v))
    );
}

/// Prints the `photosLibrary` envelopes for the plaintexts and nonces in
/// `tests/vectors/crypto.json`:
/// `cargo test -p kutup-crypto --test vectors print_photos_library_vectors -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_photos_library_vectors() {
    use base64::Engine as _;
    use kutup_crypto::photos_library;
    let v = load_crypto().photos_library;
    let key: [u8; 32] = b64(&v.master_key).try_into().unwrap();
    let id = photos_library_record_id(&v);
    let first = kutup_crypto::account_record::MasterKeyGeneration::FIRST;
    for record in [&v.first, &v.second] {
        let sealed = photos_library::seal_with_nonce(
            record.plaintext.as_bytes(),
            &key,
            first,
            &v.binding,
            &id,
            record.revision,
            &b64(&record.nonce).try_into().unwrap(),
        )
        .unwrap();
        println!(
            "revision {} envelope {}",
            record.revision,
            base64::engine::general_purpose::STANDARD.encode(&sealed),
        );
    }
}

/// Prints the `driveNames` vectors for `tests/vectors/crypto.json`:
/// `cargo test -p kutup-crypto --test vectors print_drive_names_vectors -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_drive_names_vectors() {
    use kutup_crypto::drive_names;
    let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let first = [0x61u8; 32];
    let collection_id = "11111111-1111-4111-8111-111111111111";
    let hash_key = drive_names::folder_hash_key(&first, collection_id).unwrap();
    let names: Vec<_> = [
        "Report.pdf",
        "report.PDF",
        "Caf\u{e9}.txt",
        "Cafe\u{301}.txt",
        "ISTANBUL.md",
        "İstanbul.md",
        "şeker.txt",
        // Turkish dotless ı stays itself; capital I folds to i: different names.
        "ılık.txt",
        "ILIK.txt",
        // Capital sigma folds to final ς at the true end of a word, and to σ
        // where a letter follows (".txt" counts: the dot is case-ignorable).
        "ΟΔΟΣ.txt",
        "οδος.txt",
        "οδοσ.txt",
        "ΟΔΟΣ",
        "οδος",
        "οδοσ",
    ]
    .iter()
    .map(|name| {
        serde_json::json!({
            "name": name,
            "canonical": drive_names::canonical_name(name),
            "hash": drive_names::name_hash(&hash_key, name).unwrap(),
        })
    })
    .collect();
    let digest = drive_names::content_sha256(b"kutup");
    let v = serde_json::json!({
        "description": "Folder hash key, name and content hashes (kutup-crypto/src/drive_names.rs).",
        "firstFolderKey": e(&first),
        "collectionId": collection_id,
        "hashKey": e(&hash_key),
        "driveRoot": e(&[0x62u8; 32]),
        "topLevelHashKey": e(&drive_names::top_level_hash_key(&DriveRoot::from_bytes([0x62u8; 32])).unwrap()),
        "names": names,
        "content": { "plaintext": e(b"kutup"), "sha256": e(&digest), "hash": drive_names::content_hash(&hash_key, &digest).unwrap() },
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

#[test]
fn drive_names_vector() {
    use kutup_crypto::drive_names;
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/crypto.json")).unwrap();
    let v = &all["driveNames"];
    let s = |key: &str| v[key].as_str().unwrap().to_owned();
    let hash_key =
        drive_names::folder_hash_key(&b64(&s("firstFolderKey")), &s("collectionId")).unwrap();
    assert_eq!(hash_key.as_slice(), b64(&s("hashKey")).as_slice());
    assert_eq!(
        drive_names::top_level_hash_key(&DriveRoot::from_slice(&b64(&s("driveRoot"))).unwrap())
            .unwrap()
            .as_slice(),
        b64(&s("topLevelHashKey")).as_slice()
    );
    for case in v["names"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        assert_eq!(
            drive_names::canonical_name(name),
            case["canonical"].as_str().unwrap()
        );
        assert_eq!(
            drive_names::name_hash(&hash_key, name).unwrap(),
            case["hash"].as_str().unwrap()
        );
    }
    let content = &v["content"];
    let digest = drive_names::content_sha256(&b64(content["plaintext"].as_str().unwrap()));
    assert_eq!(
        digest.as_slice(),
        b64(content["sha256"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        drive_names::content_hash(&hash_key, &digest).unwrap(),
        content["hash"].as_str().unwrap()
    );
}

/// Prints the `driveOwnerKeys` vectors for `tests/vectors/crypto.json`: an
/// owned folder's key and a link's owner copy, sealed under the Drive root
/// at its generation (docs/plans/identity-rotation.md §3).
/// `cargo test -p kutup-crypto --test vectors print_drive_owner_key_vectors -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_drive_owner_key_vectors() {
    let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let root = [0x63u8; 32];
    let generation = RootGeneration::new(2).unwrap();
    let (folder, owner, link) = (
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "33333333-3333-4333-8333-333333333333",
    );
    let collection =
        DriveEnvelopeContextV1::owner_collection_key(folder, owner, 3, generation).unwrap();
    let link_scope = DriveEnvelopeContextV1::owner_link_key(link, owner, generation).unwrap();
    let v = serde_json::json!({
        "description": "An owned folder's key and a link's owner copy under the Drive root; the revision slot is the root's generation (kutup-crypto/src/drive_envelope.rs).",
        "driveRoot": e(&root),
        "driveRootGeneration": generation.get(),
        "ownerAccountId": owner,
        "collectionId": folder,
        "collectionEpoch": 3,
        "collectionKey": e(&[0x64; 32]),
        "collectionNonce": e(&[0x65; 24]),
        "collectionKeyEnvelope": e(&drive_envelope::seal_with_nonce(&[0x64; 32], &root, collection, &[0x65; 24]).unwrap()),
        "linkId": link,
        "linkKey": e(&[0x66; 32]),
        "linkNonce": e(&[0x67; 24]),
        "linkKeyEnvelope": e(&drive_envelope::seal_with_nonce(&[0x66; 32], &root, link_scope, &[0x67; 24]).unwrap()),
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

#[test]
fn drive_owner_key_vector() {
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/crypto.json")).unwrap();
    let v = &all["driveOwnerKeys"];
    let s = |key: &str| v[key].as_str().unwrap().to_owned();
    let root = DriveRoot::from_slice(&b64(&s("driveRoot"))).unwrap();
    let generation =
        RootGeneration::new(v["driveRootGeneration"].as_u64().unwrap() as u32).unwrap();
    let epoch = v["collectionEpoch"].as_u64().unwrap() as u32;
    let collection = DriveEnvelopeContextV1::owner_collection_key(
        &s("collectionId"),
        &s("ownerAccountId"),
        epoch,
        generation,
    )
    .unwrap();
    let link =
        DriveEnvelopeContextV1::owner_link_key(&s("linkId"), &s("ownerAccountId"), generation)
            .unwrap();
    for (scope, key, nonce, envelope) in [
        (
            collection,
            "collectionKey",
            "collectionNonce",
            "collectionKeyEnvelope",
        ),
        (link, "linkKey", "linkNonce", "linkKeyEnvelope"),
    ] {
        let sealed =
            drive_envelope::seal_with_nonce(&b64(&s(key)), root.as_bytes(), scope, &b64(&s(nonce)))
                .unwrap();
        assert_eq!(sealed, b64(&s(envelope)));
        let header = drive_envelope::inspect(&sealed).unwrap();
        assert_eq!(header.context.drive_root_generation().unwrap(), generation);
        assert_eq!(
            drive_envelope::open_under_drive_root(&s(envelope), &root, scope)
                .unwrap()
                .as_slice(),
            b64(&s(key)).as_slice()
        );
    }
    // The generation is bound: the same root at another generation fails.
    let first = DriveEnvelopeContextV1::owner_collection_key(
        &s("collectionId"),
        &s("ownerAccountId"),
        epoch,
        RootGeneration::FIRST,
    )
    .unwrap();
    assert!(
        drive_envelope::open_under_drive_root(&s("collectionKeyEnvelope"), &root, first).is_err()
    );
}

/// Prints the `driveEnvelope` negatives for `tests/vectors/crypto.json`:
/// well-encrypted envelopes with one padding fault each (`invalidPadding`),
/// and with a sealed length the policy refuses before decryption
/// (`invalidSealedLength`).
/// `cargo test -p kutup-crypto --test vectors print_drive_envelope_negatives -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_drive_envelope_negatives() {
    use base64::Engine as _;
    let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let v = load_crypto().drive_envelope;
    let context = DriveEnvelopeContextV1::new(
        DriveEnvelopePurpose::try_from(v.purpose).unwrap(),
        v.epoch,
        v.revision,
        &v.object_id,
        &v.parent_id,
    )
    .unwrap();
    let key = b64(&v.root_key);
    let nonce = b64(&v.nonce);
    let seal = |body: &[u8]| {
        e(&drive_envelope::seal_unchecked_for_vectors(body, &key, context, &nonce).unwrap())
    };
    let padded = |text: &[u8], len: usize| {
        let mut b = text.to_vec();
        b.push(0x80);
        b.resize(len, 0);
        b
    };
    let mut marker_then_byte = b"projects".to_vec();
    marker_then_byte.extend([0x80, 0x01]);
    marker_then_byte.resize(256, 0);
    let invalid_padding = [
        seal(&[0u8; 256]),               // no marker
        seal(&marker_then_byte),         // a non-zero byte after the marker
        seal(&padded(b"projects", 512)), // more padding than the policy gives
        seal(&padded(b"", 256)),         // an empty name
    ];
    let invalid_sealed_length = [
        seal(&padded(b"projects", 300)),    // not a whole bucket
        seal(&padded(&[b'a'; 1100], 1536)), // a whole bucket past the padded maximum
    ];
    println!(
        "{}",
        serde_json::json!({ "invalidPadding": invalid_padding, "invalidSealedLength": invalid_sealed_length })
    );
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SafetyNumberVec {
    /// `aci:<uuid>@<server>`.
    local_account: String,
    /// Raw 32-byte Ed25519 authority keys, base64, no type prefix.
    local_authority: String,
    peer_account: String,
    peer_authority: String,
    fingerprint: String,
    /// The local side's QR payload; the peer's has the halves swapped.
    local_qr_payload: String,
    peer_qr_payload: String,
    /// The peer after a reset: same account, another authority, another number.
    reset_authority: String,
    reset_fingerprint: String,
    /// The peer's authority under another account id: another number.
    other_account: String,
    other_account_fingerprint: String,
}

/// The safety number (Signal's fingerprint v2 over the account reference and
/// the authority): a rename keeps it; a reset, or another account, changes it.
#[test]
fn safety_number_vector() {
    use kutup_crypto::account_ref::AccountRef;
    use kutup_crypto::safety_number;
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/crypto.json")).unwrap();
    let v: SafetyNumberVec = serde_json::from_value(all["safetyNumber"].clone()).unwrap();
    let key = |s: &str| -> [u8; 32] { b64(s).try_into().unwrap() };
    let acct = |s: &str| -> AccountRef { s.parse().unwrap() };
    let (local, peer) = (acct(&v.local_account), acct(&v.peer_account));
    let mine = safety_number::derive(
        &local,
        &key(&v.local_authority),
        &peer,
        &key(&v.peer_authority),
    )
    .unwrap();
    let theirs = safety_number::derive(
        &peer,
        &key(&v.peer_authority),
        &local,
        &key(&v.local_authority),
    )
    .unwrap();
    assert_eq!(mine.fingerprint, v.fingerprint);
    assert_eq!(theirs.fingerprint, v.fingerprint);
    assert_eq!(mine.qr_payload, v.local_qr_payload);
    assert_eq!(theirs.qr_payload, v.peer_qr_payload);
    assert!(safety_number::matches_qr_payload(&mine, &v.peer_qr_payload));
    assert!(safety_number::matches_qr_payload(
        &theirs,
        &v.local_qr_payload
    ));
    let reset = safety_number::derive(
        &local,
        &key(&v.local_authority),
        &peer,
        &key(&v.reset_authority),
    )
    .unwrap();
    assert_eq!(reset.fingerprint, v.reset_fingerprint);
    assert!(!safety_number::matches_qr_payload(
        &reset,
        &v.peer_qr_payload
    ));
    let other = safety_number::derive(
        &local,
        &key(&v.local_authority),
        &acct(&v.other_account),
        &key(&v.peer_authority),
    )
    .unwrap();
    assert_eq!(other.fingerprint, v.other_account_fingerprint);
}

#[test]
#[ignore]
fn print_safety_number_vector() {
    use base64::Engine as _;
    use kutup_crypto::account_ref::AccountRef;
    use kutup_crypto::safety_number;
    let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let local: AccountRef = "aci:3f1c6a52-8d0e-4b7a-9c21-5e4d8f0a1b2c@kutup.dev"
        .parse()
        .unwrap();
    let peer: AccountRef = "aci:9a7b5c3d-1e2f-4a6b-8c0d-2e4f6a8b0c1d@example.org"
        .parse()
        .unwrap();
    let other: AccountRef = "aci:c2d4e6f8-0a1b-4c3d-9e5f-7a9b1c3d5e7f@example.org"
        .parse()
        .unwrap();
    let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    let mine = safety_number::derive(&local, &a, &peer, &b).unwrap();
    let theirs = safety_number::derive(&peer, &b, &local, &a).unwrap();
    println!(
        "{}",
        serde_json::json!({
            "description": "Safety numbers (kutup-crypto/src/safety_number.rs, V3): Signal's fingerprint v2 (5200 x SHA-512 per side, 2 x 30 digits, CombinedFingerprints QR) with the stable id AccountRef::bytes() and the identity key the raw 32-byte Ed25519 account authority (no type prefix). A rename keeps the number; a reset or another account changes it.",
            "localAccount": local.to_string(), "localAuthority": e(&a),
            "peerAccount": peer.to_string(), "peerAuthority": e(&b),
            "fingerprint": mine.fingerprint,
            "localQrPayload": mine.qr_payload, "peerQrPayload": theirs.qr_payload,
            "resetAuthority": e(&c),
            "resetFingerprint": safety_number::derive(&local, &a, &peer, &c).unwrap().fingerprint,
            "otherAccount": other.to_string(),
            "otherAccountFingerprint": safety_number::derive(&local, &a, &other, &b).unwrap().fingerprint,
        })
    );
}

/// Account renames (kutup-crypto/src/account_rename.rs): a chain signed by
/// the account authority; broken, rolled-back or foreign chains are refused.
#[test]
fn account_rename_vector() {
    use kutup_crypto::account_rename::{self, AccountRenameV1};
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/crypto.json")).unwrap();
    let v = &all["accountRename"];
    let master: [u8; 32] = b64(v["masterKey"].as_str().unwrap()).try_into().unwrap();
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(
        &kutup_crypto::account_roots::IdentityRoot::from_bytes(master),
    )
    .unwrap();
    let authority = identity.authority_public_key();
    assert_eq!(
        base64::engine::general_purpose::STANDARD.encode(authority),
        v["authorityPublicKey"]
    );
    let account_id: kutup_crypto::account_ref::AccountId =
        v["accountId"].as_str().unwrap().parse().unwrap();
    let chain: Vec<AccountRenameV1> = serde_json::from_value(v["chain"].clone()).unwrap();
    // Signatures are deterministic (Ed25519): the same chain signs again.
    for statement in &chain {
        let again = account_rename::sign(
            &identity,
            account_id,
            statement.sequence,
            &statement.previous,
            &statement.current,
            statement.issued_at_ms,
        )
        .unwrap();
        assert_eq!(&again, statement);
    }
    assert_eq!(
        hex::encode(
            account_rename::signing_bytes(
                &chain[0].incarnation_id,
                &chain[0].account_id,
                chain[0].sequence,
                &chain[0].previous,
                &chain[0].current,
                chain[0].issued_at_ms
            )
            .unwrap()
        ),
        v["firstSigningBytes"].as_str().unwrap()
    );
    let view = account_rename::verify_chain(&authority, account_id, &chain).unwrap();
    assert_eq!(view.first, v["first"].as_str().unwrap());
    assert_eq!(view.current, v["current"].as_str().unwrap());
    let shorter = account_rename::verify_chain(&authority, account_id, &chain[..1]).unwrap();
    assert!(view.extends(&shorter) && !shorter.extends(&view));
    for bad in v["invalidChains"].as_array().unwrap() {
        let parsed: Result<Vec<AccountRenameV1>, _> = serde_json::from_value(bad["chain"].clone());
        if let Ok(parsed) = parsed {
            assert!(
                account_rename::verify_chain(&authority, account_id, &parsed).is_err(),
                "{}",
                bad["why"]
            );
        }
    }
    let other: [u8; 32] = b64(v["otherAuthorityPublicKey"].as_str().unwrap())
        .try_into()
        .unwrap();
    assert!(account_rename::verify_chain(&other, account_id, &chain).is_err());
    // The genuine chain, looked up for another account id.
    let other_account: kutup_crypto::account_ref::AccountId =
        v["otherAccountId"].as_str().unwrap().parse().unwrap();
    assert!(account_rename::verify_chain(&authority, other_account, &chain).is_err());
}

#[test]
#[ignore]
fn print_account_rename_vector() {
    use base64::Engine as _;
    use kutup_crypto::account_rename;
    let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(
        &kutup_crypto::account_roots::IdentityRoot::from_bytes([0x11; 32]),
    )
    .unwrap();
    let other = kutup_crypto::identity::AccountIdentityKeysV1::derive(
        &kutup_crypto::account_roots::IdentityRoot::from_bytes([0x22; 32]),
    )
    .unwrap();
    let t = 1_790_000_000_000i64;
    let account_id: kutup_crypto::account_ref::AccountId =
        "00000000-0000-4000-8000-0000000000a1".parse().unwrap();
    let other_account: kutup_crypto::account_ref::AccountId =
        "00000000-0000-4000-8000-0000000000b2".parse().unwrap();
    let sign = |who, account, sequence, previous: &str, current: &str, at| {
        account_rename::sign(who, account, sequence, previous, current, at).unwrap()
    };
    let first = sign(
        &identity,
        account_id,
        1,
        "alice@kutup.dev",
        "alicia@kutup.dev",
        t,
    );
    let second = sign(
        &identity,
        account_id,
        2,
        "alicia@kutup.dev",
        "ali@kutup.dev",
        t + 1000,
    );
    let gap = sign(
        &identity,
        account_id,
        2,
        "alice@kutup.dev",
        "alicia@kutup.dev",
        t,
    );
    let unlinked = sign(
        &identity,
        account_id,
        2,
        "bob@kutup.dev",
        "ali@kutup.dev",
        t + 1000,
    );
    let backwards = sign(
        &identity,
        account_id,
        2,
        "alicia@kutup.dev",
        "ali@kutup.dev",
        t - 1000,
    );
    let mut tampered = second.clone();
    tampered.current = "mallory@kutup.dev".into();
    let mut foreign = sign(
        &other,
        account_id,
        1,
        "alice@kutup.dev",
        "alicia@kutup.dev",
        t,
    );
    foreign.incarnation_id = identity.incarnation_id();
    // The same authority's statement about another account id, and one
    // relabelled to it after signing.
    let mixed = sign(
        &identity,
        other_account,
        2,
        "alicia@kutup.dev",
        "ali@kutup.dev",
        t + 1000,
    );
    let mut relabelled = second.clone();
    relabelled.account_id = other_account.to_string();
    let mut moved = first.clone();
    moved.current = "alicia@other.dev".into();
    println!(
        "{}",
        serde_json::json!({
            "description": "Account renames (kutup-crypto/src/account_rename.rs): statements signed by the account authority, binding the account id, chained 1, 2, …; a client accepts only chains that verify for the account id it looked up and extend what it saw.",
            "masterKey": e(&[0x11; 32]),
            "accountId": account_id.to_string(),
            "otherAccountId": other_account.to_string(),
            "authorityPublicKey": e(&identity.authority_public_key()),
            "otherAuthorityPublicKey": e(&other.authority_public_key()),
            "chain": [first, second],
            "firstSigningBytes": hex::encode(account_rename::signing_bytes(&first.incarnation_id, &first.account_id, 1, &first.previous, &first.current, t).unwrap()),
            "first": "alice@kutup.dev",
            "current": "ali@kutup.dev",
            "invalidChains": [
                { "why": "starts at 2", "chain": [gap] },
                { "why": "does not link", "chain": [first, unlinked] },
                { "why": "out of time order", "chain": [first, backwards] },
                { "why": "tampered", "chain": [first, tampered] },
                { "why": "signed by another authority", "chain": [foreign] },
                { "why": "another server", "chain": [moved] },
                { "why": "names another account id", "chain": [first, mixed] },
                { "why": "account id relabelled", "chain": [first, relabelled] },
                { "why": "empty", "chain": [] }
            ]
        })
    );
}

/// A person across servers: the same table the web checks through WASM.
#[test]
fn account_ref_vector() {
    use kutup_crypto::account_ref::AccountRef;
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/crypto.json")).unwrap();
    let v = &all["accountRef"];
    for case in v["valid"].as_array().unwrap() {
        let string = case["string"].as_str().unwrap();
        let person: AccountRef = string.parse().unwrap();
        assert_eq!(person.server, case["server"].as_str().unwrap());
        assert_eq!(person.account_id, case["accountId"].as_str().unwrap());
        assert_eq!(person.to_string(), string);
        assert_eq!(
            hex::encode(person.id_bytes()),
            case["idBytes"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(person.routing_bytes()),
            case["routingBytes"].as_str().unwrap()
        );
        let json = serde_json::json!({ "server": case["server"], "accountId": case["accountId"] });
        assert_eq!(serde_json::from_value::<AccountRef>(json).unwrap(), person);
    }
    for bad in v["invalid"].as_array().unwrap() {
        let bad = bad.as_str().unwrap();
        assert!(bad.parse::<AccountRef>().is_err(), "{bad}");
    }
}

/// Folded names: the same table the web checks through WASM.
#[test]
fn name_fold_vector() {
    use kutup_crypto::names;
    let all: serde_json::Value = serde_json::from_str(include_str!("vectors/crypto.json")).unwrap();
    let v = &all["nameFold"];
    for pair in v["names"].as_array().unwrap() {
        assert_eq!(
            names::fold(pair[0].as_str().unwrap()),
            pair[1].as_str().unwrap()
        );
    }
    for pair in v["addresses"].as_array().unwrap() {
        assert_eq!(
            names::fold_address(pair[0].as_str().unwrap()).as_deref(),
            pair[1].as_str()
        );
    }
}
