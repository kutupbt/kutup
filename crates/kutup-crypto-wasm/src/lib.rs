//! Browser bindings for `kutup-crypto`.
//!
//! This crate contains no cryptographic construction or policy. It converts
//! JS transport values and delegates to the canonical Rust implementation.

mod blocks;
#[cfg(feature = "calendar")]
mod calendar;
#[cfg(feature = "calendar")]
mod calendar_invitation;
#[cfg(feature = "calendar")]
mod call_link;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use kutup_chat_proto::{
    ChatAttachmentLedgerEntryV1, ChatBackupBasePlaintextV1, ChatBackupManifestV1,
    ChatBackupSegmentPlaintextV1, ChatBackupSignerAuthorizationV1,
};
use kutup_crypto::account_record::{self, AccountRecordPurpose};
use kutup_crypto::account_records::RecordScope;
use kutup_crypto::account_ref::AccountRef;
use kutup_crypto::chat_attachment_ledger;
use kutup_crypto::chat_backup::{
    self, ChatBackupContextV1, ChatBackupObjectContextV1, ChatBackupObjectPurposeV1,
    ChatBackupProtectionDomainV1, ChatBackupSuiteId,
};
use kutup_crypto::chat_profile;
use kutup_crypto::drive_envelope::{self, DriveEnvelopeContextV1, DriveEnvelopePurpose};
use kutup_crypto::envelope::{self, CollabFrameContextV3};
use kutup_crypto::kdf;
use kutup_crypto::local_state::{self, LocalStatePurpose};
use kutup_crypto::primitives::{SigningKey, Suite};
use kutup_crypto::thumbnail::{self, Thumbnail, ThumbnailFormat, ThumbnailVariant};
use serde::Serialize;
use uuid::Uuid;
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountIdentityKeysView {
    authority_public_key: String,
    authority_key_id: String,
    incarnation_id: String,
    drive_xwing_public_key: String,
    drive_xwing_private_key: String,
    drive_signing_public_key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChatBackupMediaPreparationView {
    media_id: String,
    outer_encryption_key: String,
    padded_plaintext_bytes: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VerifiedChatBackupMetadataView {
    signer_authorization_digest: String,
    manifest_digest: Option<String>,
}

/// A record of a random-id scope, opened: its plaintext and the revision
/// in its header.
#[derive(Serialize)]
struct OpenedRecordView {
    plaintext: String,
    revision: f64,
}

/// A random-id scope's record id (`IdForm::Random`) as its 32-byte object.
fn random_record_id(scope: RecordScope, id: &str) -> Result<[u8; 32], JsValue> {
    scope
        .object(id)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| js_error("not a record id of its scope"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenedCollabFrameView {
    kind: u8,
    key_generation: u32,
    doc_key_id: u32,
    device_id: u32,
    manifest_sequence: String,
    sequence: String,
    plaintext: String,
}

pub(crate) fn chat_backup_context(
    account_incarnation_id: &str,
    backup_incarnation_id: &str,
) -> Result<ChatBackupContextV1, JsValue> {
    let account = hex::decode(account_incarnation_id)
        .ok()
        .and_then(|value| value.try_into().ok())
        .ok_or_else(|| js_error("account incarnation must be lowercase 32-byte hex"))?;
    if hex::encode(account) != account_incarnation_id {
        return Err(js_error(
            "account incarnation must be canonical lowercase hex",
        ));
    }
    let backup = Uuid::parse_str(backup_incarnation_id)
        .ok()
        .filter(|value| !value.is_nil() && value.hyphenated().to_string() == backup_incarnation_id)
        .ok_or_else(|| js_error("backup incarnation must be a canonical non-nil UUID"))?;
    Ok(ChatBackupContextV1 {
        account_incarnation_id: account,
        backup_incarnation_id: *backup.as_bytes(),
        protection_domain: ChatBackupProtectionDomainV1::StandardChat,
    })
}

/// The local-state purposes a web page may use. `CliSession` stays CLI-only.
fn web_local_state_purpose(purpose: u8) -> Result<LocalStatePurpose, JsValue> {
    match LocalStatePurpose::try_from(purpose).map_err(|error| js_error(&error.to_string()))? {
        p @ (LocalStatePurpose::SessionFork | LocalStatePurpose::WebSession) => Ok(p),
        // Manifest pins are sealed under a key the master key derives:
        // `sealManifestPins`, never with a caller's key.
        LocalStatePurpose::CliSession
        | LocalStatePurpose::ManifestPins
        | LocalStatePurpose::MailBridgeCache => Err(js_error(
            "local-state purpose is not available to web clients",
        )),
    }
}

/// Seal a session-fork payload (purpose 2) or a persisted web session (3).
/// Returns the canonical base64 envelope; the nonce is random.
#[wasm_bindgen(js_name = sealLocalState)]
pub fn seal_local_state(
    plaintext_base64: &str,
    key_base64: &str,
    purpose: u8,
    profile: &str,
) -> Result<String, JsValue> {
    let purpose = web_local_state_purpose(purpose)?;
    let plaintext = decode_canonical_base64(plaintext_base64, "local-state plaintext")?;
    let key = decode_canonical_base64(key_base64, "local-state key")?;
    let envelope = local_state::seal(&plaintext, &key, purpose, profile)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(envelope))
}

/// This web app's manifest pins (docs/plans/one-device-list.md §8, slice 3):
/// `pins`, a list of `AccountManifestPinV1`, sealed under the key the master
/// key derives, for `profile` (`<client type>:<user id>`).
#[wasm_bindgen(js_name = sealManifestPins)]
pub fn seal_manifest_pins(
    pins: JsValue,
    master_keys_base64: &str,
    profile: &str,
) -> Result<String, JsValue> {
    let pins: Vec<kutup_chat_proto::AccountManifestPinV1> = serde_wasm_bindgen::from_value(pins)
        .map_err(|error| js_error(&format!("manifest pins: {error}")))?;
    let plaintext = serde_json::to_vec(&pins)
        .map_err(|error| js_error(&format!("encode manifest pins: {error}")))?;
    let keys = master_keys_of(master_keys_base64)?;
    let key = local_state::manifest_pins_key(keys.current())
        .map_err(|error| js_error(&error.to_string()))?;
    let envelope = local_state::seal(
        &plaintext,
        key.as_slice(),
        LocalStatePurpose::ManifestPins,
        profile,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(envelope))
}

/// The pins `sealManifestPins` sealed; fails closed on another account's
/// master key, another profile, or a changed envelope. Their format names no
/// master-key generation: each of the account's keys is tried, newest first
/// (after a rotation the page seals them again under the current one).
#[wasm_bindgen(js_name = openManifestPins)]
pub fn open_manifest_pins(
    envelope_base64: &str,
    master_keys_base64: &str,
    profile: &str,
) -> Result<JsValue, JsValue> {
    let envelope = decode_canonical_base64(envelope_base64, "manifest pins")?;
    let keys = master_keys_of(master_keys_base64)?;
    let plaintext = keys
        .newest_first()
        .find_map(|(_, master)| {
            let key = local_state::manifest_pins_key(master).ok()?;
            local_state::open(
                &envelope,
                key.as_slice(),
                LocalStatePurpose::ManifestPins,
                profile,
            )
            .ok()
        })
        .ok_or_else(|| js_error("the manifest pins do not open with this account's keys"))?;
    let pins: Vec<kutup_chat_proto::AccountManifestPinV1> = serde_json::from_slice(&plaintext)
        .map_err(|error| js_error(&format!("manifest pins: {error}")))?;
    serde_wasm_bindgen::to_value(&pins)
        .map_err(|error| js_error(&format!("encode manifest pins: {error}")))
}

/// Open an envelope sealed by `sealLocalState` (or the Rust equivalent);
/// fails closed on a wrong key, purpose or profile.
#[wasm_bindgen(js_name = openLocalState)]
pub fn open_local_state(
    envelope_base64: &str,
    key_base64: &str,
    purpose: u8,
    profile: &str,
) -> Result<String, JsValue> {
    let purpose = web_local_state_purpose(purpose)?;
    let envelope = decode_canonical_base64(envelope_base64, "local-state envelope")?;
    let key = decode_canonical_base64(key_base64, "local-state key")?;
    let plaintext = local_state::open(&envelope, &key, purpose, profile)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(plaintext))
}

#[wasm_bindgen(js_name = createChatBackupSignerAuthorization)]
pub fn create_chat_backup_signer_authorization(
    identity_root_base64: &str,
    backup_root_base64: &str,
    backup_incarnation_id: &str,
    created_at_unix: i64,
) -> Result<JsValue, JsValue> {
    let identity_root: [u8; 32] = decode_canonical_base64(identity_root_base64, "identity root")?
        .try_into()
        .map_err(|_| js_error("identity root must be 32 bytes"))?;
    let root: [u8; 32] = decode_canonical_base64(backup_root_base64, "backup root")?
        .try_into()
        .map_err(|_| js_error("backup root must be 32 bytes"))?;
    if created_at_unix <= 0 {
        return Err(js_error("backup authorization time is invalid"));
    }
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    let context = chat_backup_context(&identity.incarnation_id(), backup_incarnation_id)?;
    let signer_seed = chat_backup::derive_manifest_signing_seed(&root, context)
        .map_err(|error| js_error(&error.to_string()))?;
    let signer = SigningKey::from_seed(Suite::V1, &signer_seed);
    let mut authorization = ChatBackupSignerAuthorizationV1 {
        version: 1,
        backup_incarnation_id: backup_incarnation_id.into(),
        account_incarnation_id: identity.incarnation_id(),
        suite: ChatBackupSuiteId::HkdfSha256XChaCha20Poly1305V1,
        protection_domain: ChatBackupProtectionDomainV1::StandardChat,
        manifest_signing_public_key: STANDARD.encode(signer.verifying_key().to_bytes()),
        account_authority_key_id: identity.authority_key_id(),
        created_at_unix,
        account_authority_signature: String::new(),
    };
    authorization.account_authority_signature = STANDARD.encode(
        identity.authority_signing_key().sign(
            &authorization
                .signing_bytes()
                .map_err(|error| js_error(&error))?,
        ),
    );
    serde_wasm_bindgen::to_value(&authorization)
        .map_err(|error| js_error(&format!("encode backup authorization: {error}")))
}

/// Verify the complete account-authority -> backup-signer -> manifest chain
/// against keys derived locally from the recovered account master key.
#[wasm_bindgen(js_name = verifyChatBackupMetadata)]
pub fn verify_chat_backup_metadata(
    signer_authorization: JsValue,
    manifest: JsValue,
    identity_root_base64: &str,
    backup_root_base64: &str,
    expected_backup_incarnation_id: &str,
) -> Result<JsValue, JsValue> {
    let identity_root: [u8; 32] = decode_canonical_base64(identity_root_base64, "identity root")?
        .try_into()
        .map_err(|_| js_error("identity root must be 32 bytes"))?;
    let root: [u8; 32] = decode_canonical_base64(backup_root_base64, "backup root")?
        .try_into()
        .map_err(|_| js_error("backup root must be 32 bytes"))?;
    let authorization: ChatBackupSignerAuthorizationV1 =
        serde_wasm_bindgen::from_value(signer_authorization)
            .map_err(|error| js_error(&format!("decode backup authorization: {error}")))?;
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    let context = chat_backup_context(&identity.incarnation_id(), expected_backup_incarnation_id)?;
    if authorization.backup_incarnation_id != expected_backup_incarnation_id
        || authorization.account_incarnation_id != identity.incarnation_id()
        || authorization.account_authority_key_id != identity.authority_key_id()
        || authorization.suite != ChatBackupSuiteId::HkdfSha256XChaCha20Poly1305V1
        || authorization.protection_domain != ChatBackupProtectionDomainV1::StandardChat
    {
        return Err(js_error("backup signer authorization context mismatch"));
    }
    authorization
        .verify(&identity.authority_public_key())
        .map_err(|error| js_error(&error))?;
    let signer_seed = chat_backup::derive_manifest_signing_seed(&root, context)
        .map_err(|error| js_error(&error.to_string()))?;
    if authorization.manifest_signing_public_key
        != STANDARD.encode(
            SigningKey::from_seed(Suite::V1, &signer_seed)
                .verifying_key()
                .to_bytes(),
        )
    {
        return Err(js_error(
            "backup manifest signer does not match the backup root",
        ));
    }
    let authorization_digest = authorization.digest().map_err(|error| js_error(&error))?;
    let manifest_digest = if manifest.is_null() || manifest.is_undefined() {
        None
    } else {
        let manifest: ChatBackupManifestV1 = serde_wasm_bindgen::from_value(manifest)
            .map_err(|error| js_error(&format!("decode backup manifest: {error}")))?;
        manifest
            .verify(&authorization)
            .map_err(|error| js_error(&error))?;
        Some(manifest.digest().map_err(|error| js_error(&error))?)
    };
    serde_wasm_bindgen::to_value(&VerifiedChatBackupMetadataView {
        signer_authorization_digest: authorization_digest,
        manifest_digest,
    })
    .map_err(|error| js_error(&format!("encode verified backup metadata: {error}")))
}

/// Serialize archive plaintext through the canonical Rust protocol types.
#[wasm_bindgen(js_name = encodeChatBackupPlaintext)]
pub fn encode_chat_backup_plaintext(value: JsValue, purpose: u8) -> Result<String, JsValue> {
    let bytes = match ChatBackupObjectPurposeV1::try_from(purpose)
        .map_err(|error| js_error(&error.to_string()))?
    {
        ChatBackupObjectPurposeV1::BaseSnapshot => {
            let value: ChatBackupBasePlaintextV1 = serde_wasm_bindgen::from_value(value)
                .map_err(|error| js_error(&format!("decode backup base plaintext: {error}")))?;
            value.canonical_bytes().map_err(|error| js_error(&error))?
        }
        ChatBackupObjectPurposeV1::EventSegment => {
            let value: ChatBackupSegmentPlaintextV1 = serde_wasm_bindgen::from_value(value)
                .map_err(|error| js_error(&format!("decode backup segment plaintext: {error}")))?;
            value.canonical_bytes().map_err(|error| js_error(&error))?
        }
    };
    Ok(STANDARD.encode(bytes))
}

/// Authenticate canonical archive structure before any record reaches the
/// isolated display-history store.
#[wasm_bindgen(js_name = decodeChatBackupPlaintext)]
pub fn decode_chat_backup_plaintext(
    plaintext_base64: &str,
    purpose: u8,
) -> Result<JsValue, JsValue> {
    let bytes = decode_canonical_base64(plaintext_base64, "backup plaintext")?;
    let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
    match ChatBackupObjectPurposeV1::try_from(purpose)
        .map_err(|error| js_error(&error.to_string()))?
    {
        ChatBackupObjectPurposeV1::BaseSnapshot => {
            let value = ChatBackupBasePlaintextV1::from_canonical_bytes(&bytes)
                .map_err(|error| js_error(&error))?;
            value
                .serialize(&serializer)
                .map_err(|error| js_error(&format!("encode backup base plaintext: {error}")))
        }
        ChatBackupObjectPurposeV1::EventSegment => {
            let value = ChatBackupSegmentPlaintextV1::from_canonical_bytes(&bytes)
                .map_err(|error| js_error(&error))?;
            value
                .serialize(&serializer)
                .map_err(|error| js_error(&format!("encode backup segment plaintext: {error}")))
        }
    }
}

#[wasm_bindgen(js_name = sealChatBackupObject)]
#[allow(clippy::too_many_arguments)]
pub fn seal_chat_backup_object(
    plaintext_base64: &str,
    backup_root_base64: &str,
    account_incarnation_id: &str,
    backup_incarnation_id: &str,
    purpose: u8,
    object_id: &str,
    source_device_id: u32,
    device_sequence: u64,
    previous_segment_digest: &str,
) -> Result<String, JsValue> {
    let plaintext = decode_canonical_base64(plaintext_base64, "backup plaintext")?;
    let root = decode_canonical_base64(backup_root_base64, "backup root")?;
    let backup = chat_backup_context(account_incarnation_id, backup_incarnation_id)?;
    let purpose = ChatBackupObjectPurposeV1::try_from(purpose)
        .map_err(|error| js_error(&error.to_string()))?;
    let object_id = Uuid::parse_str(object_id)
        .ok()
        .filter(|value| !value.is_nil() && value.hyphenated().to_string() == object_id)
        .ok_or_else(|| js_error("backup object id must be a canonical non-nil UUID"))?;
    let previous: [u8; 32] = hex::decode(previous_segment_digest)
        .ok()
        .and_then(|value| value.try_into().ok())
        .filter(|value: &[u8; 32]| hex::encode(value) == previous_segment_digest)
        .ok_or_else(|| js_error("previous segment digest must be lowercase 32-byte hex"))?;
    let object = chat_backup::seal_object(
        &plaintext,
        &root,
        ChatBackupObjectContextV1 {
            backup,
            purpose,
            object_id: *object_id.as_bytes(),
            source_device_id,
            device_sequence,
            previous_segment_digest: previous,
        },
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(object))
}

#[wasm_bindgen(js_name = openChatBackupObject)]
#[allow(clippy::too_many_arguments)]
pub fn open_chat_backup_object(
    object_base64: &str,
    backup_root_base64: &str,
    account_incarnation_id: &str,
    backup_incarnation_id: &str,
    purpose: u8,
    object_id: &str,
    source_device_id: u32,
    device_sequence: u64,
    previous_segment_digest: &str,
) -> Result<String, JsValue> {
    let object = decode_canonical_base64(object_base64, "backup object")?;
    let root = decode_canonical_base64(backup_root_base64, "backup root")?;
    let backup = chat_backup_context(account_incarnation_id, backup_incarnation_id)?;
    let purpose = ChatBackupObjectPurposeV1::try_from(purpose)
        .map_err(|error| js_error(&error.to_string()))?;
    let object_id = Uuid::parse_str(object_id)
        .ok()
        .filter(|value| !value.is_nil() && value.hyphenated().to_string() == object_id)
        .ok_or_else(|| js_error("backup object id must be a canonical non-nil UUID"))?;
    let previous: [u8; 32] = hex::decode(previous_segment_digest)
        .ok()
        .and_then(|value| value.try_into().ok())
        .filter(|value: &[u8; 32]| hex::encode(value) == previous_segment_digest)
        .ok_or_else(|| js_error("previous segment digest must be lowercase 32-byte hex"))?;
    let plaintext = chat_backup::open_object(
        &object,
        &root,
        ChatBackupObjectContextV1 {
            backup,
            purpose,
            object_id: *object_id.as_bytes(),
            source_device_id,
            device_sequence,
            previous_segment_digest: previous,
        },
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(plaintext))
}

#[wasm_bindgen(js_name = signChatBackupManifest)]
pub fn sign_chat_backup_manifest(
    unsigned_manifest: JsValue,
    backup_root_base64: &str,
    account_incarnation_id: &str,
    backup_incarnation_id: &str,
) -> Result<JsValue, JsValue> {
    let root = decode_canonical_base64(backup_root_base64, "backup root")?;
    let context = chat_backup_context(account_incarnation_id, backup_incarnation_id)?;
    let mut manifest: ChatBackupManifestV1 = serde_wasm_bindgen::from_value(unsigned_manifest)
        .map_err(|error| js_error(&format!("decode backup manifest: {error}")))?;
    manifest.signature.clear();
    let signer_seed = chat_backup::derive_manifest_signing_seed(&root, context)
        .map_err(|error| js_error(&error.to_string()))?;
    let signer = SigningKey::from_seed(Suite::V1, &signer_seed);
    manifest.signature =
        STANDARD.encode(signer.sign(&manifest.signing_bytes().map_err(|error| js_error(&error))?));
    serde_wasm_bindgen::to_value(&manifest)
        .map_err(|error| js_error(&format!("encode backup manifest: {error}")))
}

#[wasm_bindgen(js_name = prepareChatBackupMedia)]
pub fn prepare_chat_backup_media(
    backup_root_base64: &str,
    account_incarnation_id: &str,
    backup_incarnation_id: &str,
    stable_source_binding: &str,
    source_ciphertext_bytes: u64,
) -> Result<JsValue, JsValue> {
    if stable_source_binding.is_empty() {
        return Err(js_error("backup media source binding is empty"));
    }
    let root = decode_canonical_base64(backup_root_base64, "backup root")?;
    let context = chat_backup_context(account_incarnation_id, backup_incarnation_id)?;
    let media_id = chat_backup::derive_media_id(&root, context, stable_source_binding.as_bytes())
        .map_err(|error| js_error(&error.to_string()))?;
    let key = chat_backup::derive_media_encryption_key(&root, context, &media_id)
        .map_err(|error| js_error(&error.to_string()))?;
    let padded_plaintext_bytes =
        kutup_crypto::chat_backup_media::padded_media_plaintext_bytes(source_ciphertext_bytes)
            .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&ChatBackupMediaPreparationView {
        media_id: hex::encode(media_id),
        outer_encryption_key: STANDARD.encode(key.as_slice()),
        padded_plaintext_bytes,
    })
    .map_err(|error| js_error(&format!("encode backup media preparation: {error}")))
}

/// Derive the recovery authorization proof sent to the server. Raw recovery
/// entropy stays in the browser and continues to open only the recovery wrap.
#[wasm_bindgen(js_name = deriveRecoveryAuthProof)]
pub fn derive_recovery_auth_proof(
    recovery_entropy_base64: &str,
    binding: &str,
) -> Result<String, JsValue> {
    let entropy = STANDARD
        .decode(recovery_entropy_base64)
        .map_err(|_| js_error("recovery entropy must be canonical base64"))?;
    if STANDARD.encode(&entropy) != recovery_entropy_base64 {
        return Err(js_error("recovery entropy must be canonical base64"));
    }
    let proof = kdf::derive_recovery_auth_proof(&entropy, binding)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(proof.as_slice()))
}

#[derive(Serialize)]
struct SealedAccountRoots {
    roots: kutup_crypto::account_roots::AccountRootsJson,
    /// The five root records for the server, canonical base64.
    envelopes: Vec<String>,
}

fn roots_error(error: kutup_crypto::error::CryptoError) -> JsValue {
    js_error(&error.to_string())
}

/// The account's roots (docs/plans/identity-root.md) sealed under its
/// current master key (`master_keys_base64`, the set) for the key `binding`,
/// with the roots: `roots` as
/// `openAccountRoots` gave them (a sign-up whose binding was drawn again, a
/// master-key rotation re-wrapping every root at once), or `null` for a new
/// account's, made now.
#[wasm_bindgen(js_name = sealAccountRoots)]
pub fn seal_account_roots(
    master_keys_base64: &str,
    binding: &str,
    roots: JsValue,
) -> Result<JsValue, JsValue> {
    use kutup_crypto::account_roots::{AccountRoots, AccountRootsJson};
    let roots = if roots.is_null() {
        AccountRoots::generate()
    } else {
        let json: AccountRootsJson = serde_wasm_bindgen::from_value(roots)
            .map_err(|_| js_error("account roots malformed"))?;
        AccountRoots::try_from(&json).map_err(roots_error)?
    };
    let keys = master_keys_of(master_keys_base64)?;
    let envelopes = roots
        .seal(keys.current(), keys.generation(), binding)
        .map_err(roots_error)?;
    serde_wasm_bindgen::to_value(&SealedAccountRoots {
        roots: (&roots).into(),
        envelopes: envelopes.iter().map(|e| STANDARD.encode(e)).collect(),
    })
    .map_err(|error| js_error(&error.to_string()))
}

/// Opens the account's roots from its root records (`accountRoots` of the
/// sign-in answer, or `GET /api/v1/account/roots`). The newest identity root
/// must derive `registered_authority_base64` (the account's authority public
/// key); otherwise the error is `identityRootMismatch`, and no older root
/// stands in.
#[wasm_bindgen(js_name = openAccountRoots)]
pub fn open_account_roots(
    master_keys_base64: &str,
    binding: &str,
    envelopes: Vec<String>,
    registered_authority_base64: &str,
) -> Result<JsValue, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let authority: [u8; 32] = decode_canonical_base64(registered_authority_base64, "authority")?
        .try_into()
        .map_err(|_| js_error("authority length"))?;
    let envelopes = envelopes
        .iter()
        .map(|e| decode_canonical_base64(e, "account root"))
        .collect::<Result<Vec<_>, _>>()?;
    let roots =
        kutup_crypto::account_roots::AccountRoots::open(&envelopes, &keys, binding, &authority)
            .map_err(roots_error)?;
    serde_wasm_bindgen::to_value(&kutup_crypto::account_roots::AccountRootsJson::from(&roots))
        .map_err(|error| js_error(&error.to_string()))
}

/// Derive the purpose-separated V1 account identity from the account's
/// identity root (`roots.identityRoot`). The Drive private key is returned
/// for the page's own use; it is never sent to the server.
#[wasm_bindgen(js_name = deriveAccountIdentityKeys)]
pub fn derive_account_identity_keys(identity_root_base64: &str) -> Result<JsValue, JsValue> {
    let identity_root = identity_root_32(identity_root_base64)?;
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&AccountIdentityKeysView {
        authority_public_key: STANDARD.encode(identity.authority_public_key()),
        authority_key_id: identity.authority_key_id(),
        incarnation_id: identity.incarnation_id(),
        drive_xwing_public_key: STANDARD.encode(identity.drive_xwing_public_key()),
        drive_xwing_private_key: STANDARD.encode(identity.drive_xwing_private_key()),
        drive_signing_public_key: STANDARD.encode(identity.drive_signing_public_key()),
    })
    .map_err(|error| js_error(&format!("encode account identity: {error}")))
}

/// The master key's generation a page passes (never 0;
/// `MASTER_KEY_GENERATION` in `@kutup/crypto` until rotation exists).
fn master_key_generation(generation: u32) -> Result<account_record::MasterKeyGeneration, JsValue> {
    account_record::MasterKeyGeneration::new(generation)
        .map_err(|error| js_error(&error.to_string()))
}

/// Seal one account secret into a canonical account record (`KUTPAR1`).
#[wasm_bindgen(js_name = sealAccountRecord)]
pub fn seal_account_record(
    plaintext_base64: &str,
    key_base64: &str,
    purpose: u16,
    generation: u32,
    binding: &str,
) -> Result<String, JsValue> {
    let plaintext = decode_canonical_base64(plaintext_base64, "plaintext")?;
    let key = decode_canonical_base64(key_base64, "key")?;
    let purpose = generic_account_purpose(purpose)?;
    account_record::seal_b64(
        &plaintext,
        &key,
        purpose,
        master_key_generation(generation)?,
        binding,
    )
    .map_err(|error| js_error(&error.to_string()))
}

/// Open one account record only when its purpose and key binding match.
#[wasm_bindgen(js_name = openAccountRecord)]
pub fn open_account_record(
    envelope_base64: &str,
    key_base64: &str,
    expected_purpose: u16,
    binding: &str,
) -> Result<String, JsValue> {
    let key = decode_canonical_base64(key_base64, "key")?;
    let purpose = generic_account_purpose(expected_purpose)?;
    let plaintext = account_record::open_b64(envelope_base64, &key, purpose, binding)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(plaintext))
}

/// Open one account record sealed under the account's master key (of the
/// generation its header names; `master_keys_base64` is the account's set),
/// only when its purpose and key binding match.
#[wasm_bindgen(js_name = openAccountRecordWithMasterKeys)]
pub fn open_account_record_with_master_keys(
    envelope_base64: &str,
    master_keys_base64: &str,
    expected_purpose: u16,
    binding: &str,
) -> Result<String, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let purpose = generic_account_purpose(expected_purpose)?;
    let envelope = account_record::decode_canonical_b64(envelope_base64)
        .map_err(|error| js_error(&error.to_string()))?;
    let key = keys
        .key_for(&envelope)
        .map_err(|error| js_error(&error.to_string()))?;
    let plaintext = account_record::open(&envelope, key, purpose, binding)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(plaintext))
}

/// The account's master keys after a sign-in: the key the password (or
/// the recovery phrase) opened, of the generation its envelope names, and
/// every older one through the keyring records (`masterKeyring`). Returns
/// the set (base64 of `MasterKeys::encode`, for `session.masterKeys`).
#[wasm_bindgen(js_name = openMasterKeys)]
pub fn open_master_keys(
    master_key_base64: &str,
    envelope_base64: &str,
    binding: &str,
    keyring: Vec<String>,
) -> Result<String, JsValue> {
    let master_key = master_key_32(master_key_base64)?;
    let envelope = account_record::decode_canonical_b64(envelope_base64)
        .map_err(|error| js_error(&error.to_string()))?;
    let generation = account_record::inspect(&envelope)
        .map_err(|error| js_error(&error.to_string()))?
        .generation;
    let keyring = keyring
        .iter()
        .map(|record| decode_canonical_base64(record, "keyring record"))
        .collect::<Result<Vec<_>, _>>()?;
    let keys =
        kutup_crypto::master_keys::MasterKeys::open(&master_key, generation, binding, &keyring)
            .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(keys.encode()))
}

/// What `inspectAccountRecord` reads from a header.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountRecordInspection {
    purpose: u16,
    /// The master key the envelope belongs to (docs/plans/w6-key-hierarchy.md §2).
    generation: u32,
}

/// Checks an account record's shape (suite, purpose, object, revision and
/// padded length) without a key, as the server does before storing one;
/// throws when it is malformed. Returns its purpose and master-key
/// generation, as written: nothing is authenticated until it opens.
#[wasm_bindgen(js_name = inspectAccountRecord)]
pub fn inspect_account_record(envelope_base64: &str) -> Result<JsValue, JsValue> {
    let envelope = account_record::decode_canonical_b64(envelope_base64)
        .map_err(|error| js_error(&error.to_string()))?;
    let header =
        account_record::inspect(&envelope).map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&AccountRecordInspection {
        purpose: header.purpose.as_u16(),
        generation: header.generation.get(),
    })
    .map_err(|error| js_error(&error.to_string()))
}

/// Purposes with typed exports (mail address keys, Pass vault secrets,
/// organization keys, contact cards, mail names, identity pins, Chat list
/// entries, joined meetings, the profile key's own copy, the account head, a
/// device's head state, its revisions seen, its mail-search store key, its
/// chain pins and its stored roots): the generic
/// account-record path never hands their secrets to JavaScript.
fn generic_account_purpose(value: u16) -> Result<AccountRecordPurpose, JsValue> {
    match AccountRecordPurpose::try_from(value).map_err(|error| js_error(&error.to_string()))? {
        AccountRecordPurpose::MailAddressPrivateKey
        | AccountRecordPurpose::PassVaultSecret
        | AccountRecordPurpose::OrganizationPrivateKey
        | AccountRecordPurpose::ContactCard
        | AccountRecordPurpose::MailName
        | AccountRecordPurpose::IdentityPins
        | AccountRecordPurpose::ChatGroupListEntry
        | AccountRecordPurpose::ChatContactListEntry
        | AccountRecordPurpose::PhotosLibrary
        | AccountRecordPurpose::ChatAttachmentLedger
        | AccountRecordPurpose::JoinedMeeting
        | AccountRecordPurpose::ChatProfileKeyWrap
        | AccountRecordPurpose::AccountHead
        | AccountRecordPurpose::AccountLocalAnchor
        | AccountRecordPurpose::RevisionSeen
        | AccountRecordPurpose::MailSearchStoreKey
        | AccountRecordPurpose::LocalChainPin
        // The account's roots: `openAccountRoots`, `sealAccountRoots`
        // (docs/plans/identity-root.md); the keyring: `openMasterKeys`; the
        // Chat store key: Chat core's own store.
        | AccountRecordPurpose::IdentityRoot
        | AccountRecordPurpose::DriveRoot
        | AccountRecordPurpose::GroupPseudonymRoot
        | AccountRecordPurpose::CallLinkRoot
        | AccountRecordPurpose::ObjectIdKey
        | AccountRecordPurpose::MasterKeyKeyring
        | AccountRecordPurpose::ChatStoreKey
        // Records-scope plaintexts: `sealScopeRecord`, `openScopeRecord`.
        | AccountRecordPurpose::ContactGroup
        | AccountRecordPurpose::CalendarSettings => Err(js_error(
            "this account-record purpose has its own typed export",
        )),
        purpose => Ok(purpose),
    }
}

/// The purposes whose context is two plain UUIDs. Whiteboard assets and
/// thumbnails derive their parent id and have typed exports
/// (`sealWhiteboardAsset`, `sealThumbnail`); the generic path refuses them so
/// their bindings cannot be bypassed. The owner copies under the Drive root
/// (owned folder keys, link keys) take the root itself
/// (`sealOwnerCollectionKey`, `sealOwnerLinkKey` and their openers).
fn generic_drive_purpose(value: u8) -> Result<DriveEnvelopePurpose, JsValue> {
    match DriveEnvelopePurpose::try_from(value).map_err(|error| js_error(&error.to_string()))? {
        DriveEnvelopePurpose::CollectionKey
        | DriveEnvelopePurpose::PublicLinkKey
        | DriveEnvelopePurpose::WhiteboardAsset
        | DriveEnvelopePurpose::Thumbnail
        | DriveEnvelopePurpose::PreviousCollectionKey
        | DriveEnvelopePurpose::PreviousFileKey
        | DriveEnvelopePurpose::RevisionContent
        | DriveEnvelopePurpose::PublicLinkPasswordKey
        | DriveEnvelopePurpose::PublicLinkSecret
        | DriveEnvelopePurpose::AlbumRecord => Err(js_error(
            "this Drive envelope purpose has its own typed export",
        )),
        purpose => Ok(purpose),
    }
}

#[wasm_bindgen(js_name = sealDriveEnvelope)]
#[allow(clippy::too_many_arguments)]
pub fn seal_drive_envelope(
    plaintext_base64: &str,
    root_key_base64: &str,
    purpose: u8,
    epoch: u32,
    revision: u64,
    object_id: &str,
    parent_id: &str,
) -> Result<String, JsValue> {
    let plaintext = decode_canonical_base64(plaintext_base64, "plaintext")?;
    let root_key = decode_canonical_base64(root_key_base64, "root key")?;
    let context = DriveEnvelopeContextV1::new(
        generic_drive_purpose(purpose)?,
        epoch,
        revision,
        object_id,
        parent_id,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    drive_envelope::seal_b64(&plaintext, &root_key, context)
        .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen(js_name = openDriveEnvelope)]
#[allow(clippy::too_many_arguments)]
pub fn open_drive_envelope(
    envelope_base64: &str,
    root_key_base64: &str,
    expected_purpose: u8,
    expected_epoch: u32,
    expected_revision: u64,
    expected_object_id: &str,
    expected_parent_id: &str,
) -> Result<String, JsValue> {
    let root_key = decode_canonical_base64(root_key_base64, "root key")?;
    let context = DriveEnvelopeContextV1::new(
        generic_drive_purpose(expected_purpose)?,
        expected_epoch,
        expected_revision,
        expected_object_id,
        expected_parent_id,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    let plaintext = drive_envelope::open_b64(envelope_base64, &root_key, context)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(plaintext))
}

fn crypto_error(error: kutup_crypto::error::CryptoError) -> JsValue {
    js_error(&error.to_string())
}

fn drive_root_at(
    drive_root_base64: &str,
    generation: u32,
) -> Result<
    (
        kutup_crypto::account_roots::DriveRoot,
        kutup_crypto::account_roots::RootGeneration,
    ),
    JsValue,
> {
    let root = kutup_crypto::account_roots::DriveRoot::from_slice(&decode_canonical_base64(
        drive_root_base64,
        "Drive root",
    )?)
    .map_err(crypto_error)?;
    let generation =
        kutup_crypto::account_roots::RootGeneration::new(generation).map_err(crypto_error)?;
    Ok((root, generation))
}

/// An owned folder's key at `epoch`, sealed for its owner under their Drive
/// root of `drive_generation` (docs/plans/identity-rotation.md §3).
#[wasm_bindgen(js_name = sealOwnerCollectionKey)]
pub fn seal_owner_collection_key(
    collection_key_base64: &str,
    drive_root_base64: &str,
    drive_generation: u32,
    collection_id: &str,
    owner_id: &str,
    epoch: u32,
) -> Result<String, JsValue> {
    let key = decode_canonical_base64(collection_key_base64, "collection key")?;
    let (root, generation) = drive_root_at(drive_root_base64, drive_generation)?;
    let context =
        DriveEnvelopeContextV1::owner_collection_key(collection_id, owner_id, epoch, generation)
            .map_err(crypto_error)?;
    drive_envelope::seal_under_drive_root(&key, &root, context).map_err(crypto_error)
}

/// Opens an owned folder's key sealed under the owner's Drive root of
/// `drive_generation`, the generation the envelope names.
#[wasm_bindgen(js_name = openOwnerCollectionKey)]
pub fn open_owner_collection_key(
    envelope_base64: &str,
    drive_root_base64: &str,
    drive_generation: u32,
    collection_id: &str,
    owner_id: &str,
    epoch: u32,
) -> Result<String, JsValue> {
    let (root, generation) = drive_root_at(drive_root_base64, drive_generation)?;
    let context =
        DriveEnvelopeContextV1::owner_collection_key(collection_id, owner_id, epoch, generation)
            .map_err(crypto_error)?;
    let key = drive_envelope::open_under_drive_root(envelope_base64, &root, context)
        .map_err(crypto_error)?;
    Ok(STANDARD.encode(key.as_slice()))
}

/// A public link's key, sealed for its owner under their Drive root of
/// `drive_generation`.
#[wasm_bindgen(js_name = sealOwnerLinkKey)]
pub fn seal_owner_link_key(
    link_key_base64: &str,
    drive_root_base64: &str,
    drive_generation: u32,
    link_id: &str,
    owner_id: &str,
) -> Result<String, JsValue> {
    let key = decode_canonical_base64(link_key_base64, "link key")?;
    let (root, generation) = drive_root_at(drive_root_base64, drive_generation)?;
    let context = DriveEnvelopeContextV1::owner_link_key(link_id, owner_id, generation)
        .map_err(crypto_error)?;
    drive_envelope::seal_under_drive_root(&key, &root, context).map_err(crypto_error)
}

/// Opens a link's owner copy sealed under the owner's Drive root of
/// `drive_generation`.
#[wasm_bindgen(js_name = openOwnerLinkKey)]
pub fn open_owner_link_key(
    envelope_base64: &str,
    drive_root_base64: &str,
    drive_generation: u32,
    link_id: &str,
    owner_id: &str,
) -> Result<String, JsValue> {
    let (root, generation) = drive_root_at(drive_root_base64, drive_generation)?;
    let context = DriveEnvelopeContextV1::owner_link_key(link_id, owner_id, generation)
        .map_err(crypto_error)?;
    let key = drive_envelope::open_under_drive_root(envelope_base64, &root, context)
        .map_err(crypto_error)?;
    Ok(STANDARD.encode(key.as_slice()))
}

/// A link password's derivation (docs/plans/drive-link-password.md): what
/// the URL secret and the password give, with the salt and cost the server
/// returned for the link.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkPasswordKeysJs {
    /// Sent with the link's gated reads (`X-Kutup-Link-Proof`).
    proof: String,
    /// Opens the link key (`openLinkPasswordKey`).
    wrap_key: String,
}

#[wasm_bindgen(js_name = deriveLinkPassword)]
pub fn derive_link_password(
    secret_base64: &str,
    password: &str,
    salt_base64: &str,
    operations: u32,
    memory: u32,
    link_id: &str,
) -> Result<JsValue, JsValue> {
    let secret = zeroize::Zeroizing::new(decode_canonical_base64(secret_base64, "link secret")?);
    let salt = decode_canonical_base64(salt_base64, "link password salt")?;
    let params =
        kutup_crypto::link_password::check_params(u64::from(operations), u64::from(memory))
            .map_err(crypto_error)?;
    let keys = kutup_crypto::link_password::derive(&secret, password, &salt, &params, link_id)
        .map_err(crypto_error)?;
    serde_wasm_bindgen::to_value(&LinkPasswordKeysJs {
        proof: STANDARD.encode(keys.proof.as_slice()),
        wrap_key: STANDARD.encode(keys.wrap_key.as_slice()),
    })
    .map_err(|error| js_error(&format!("encode link password keys: {error}")))
}

/// A password set on a link: what the server stores.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkPasswordProtectionJs {
    salt: String,
    operations: u32,
    memory: u32,
    verifier: String,
    link_key_envelope: String,
}

/// Protects `link_key` with the link's URL secret and `password`, at the
/// current cost with a fresh salt.
#[wasm_bindgen(js_name = protectLinkPassword)]
pub fn protect_link_password(
    secret_base64: &str,
    password: &str,
    link_key_base64: &str,
    link_id: &str,
    owner_id: &str,
    key_revision: u32,
) -> Result<JsValue, JsValue> {
    let secret = zeroize::Zeroizing::new(decode_canonical_base64(secret_base64, "link secret")?);
    let link_key = zeroize::Zeroizing::new(decode_canonical_base64(link_key_base64, "link key")?);
    let protection = kutup_crypto::link_password::protect(
        &secret,
        password,
        &link_key,
        link_id,
        owner_id,
        key_revision,
    )
    .map_err(crypto_error)?;
    let narrow = |value: u64| u32::try_from(value).map_err(|_| js_error("link password cost"));
    serde_wasm_bindgen::to_value(&LinkPasswordProtectionJs {
        salt: STANDARD.encode(protection.salt),
        operations: narrow(protection.params.operations)?,
        memory: narrow(protection.params.memory as u64)?,
        verifier: STANDARD.encode(protection.verifier),
        link_key_envelope: protection.link_key_envelope,
    })
    .map_err(|error| js_error(&format!("encode link password: {error}")))
}

/// Opens a protected link's key with the wrap key `deriveLinkPassword` gave.
#[wasm_bindgen(js_name = openLinkPasswordKey)]
pub fn open_link_password_key(
    envelope_base64: &str,
    wrap_key_base64: &str,
    link_id: &str,
    owner_id: &str,
    key_revision: u32,
) -> Result<String, JsValue> {
    let wrap_key = zeroize::Zeroizing::new(decode_canonical_base64(wrap_key_base64, "wrap key")?);
    let key = kutup_crypto::link_password::open_link_key(
        envelope_base64,
        &wrap_key,
        link_id,
        owner_id,
        key_revision,
    )
    .map_err(crypto_error)?;
    Ok(STANDARD.encode(key.as_slice()))
}

/// A protected link's URL secret and password, sealed for its owner under
/// their Drive root of `drive_generation` (purpose 15).
#[wasm_bindgen(js_name = sealOwnerLinkSecret)]
pub fn seal_owner_link_secret(
    secret_base64: &str,
    password: &str,
    drive_root_base64: &str,
    drive_generation: u32,
    link_id: &str,
    owner_id: &str,
) -> Result<String, JsValue> {
    let secret = zeroize::Zeroizing::new(decode_canonical_base64(secret_base64, "link secret")?);
    let (root, generation) = drive_root_at(drive_root_base64, drive_generation)?;
    kutup_crypto::link_password::seal_owner_secret(
        &secret, password, &root, link_id, owner_id, generation,
    )
    .map_err(crypto_error)
}

#[derive(Serialize)]
struct LinkSecretJs {
    secret: String,
    password: String,
}

/// Opens a protected link's owner copy: `{ secret, password }`.
#[wasm_bindgen(js_name = openOwnerLinkSecret)]
pub fn open_owner_link_secret(
    envelope_base64: &str,
    drive_root_base64: &str,
    drive_generation: u32,
    link_id: &str,
    owner_id: &str,
) -> Result<JsValue, JsValue> {
    let (root, generation) = drive_root_at(drive_root_base64, drive_generation)?;
    let opened = kutup_crypto::link_password::open_owner_secret(
        envelope_base64,
        &root,
        link_id,
        owner_id,
        generation,
    )
    .map_err(crypto_error)?;
    serde_wasm_bindgen::to_value(&LinkSecretJs {
        secret: STANDARD.encode(opened.secret.as_slice()),
        password: opened.password.as_str().to_owned(),
    })
    .map_err(|error| js_error(&format!("encode link secret: {error}")))
}

#[wasm_bindgen(js_name = sealWhiteboardAsset)]
pub fn seal_whiteboard_asset(
    plaintext_base64: &str,
    file_key_base64: &str,
    file_id: &str,
    asset_id: &str,
    generation: u32,
) -> Result<String, JsValue> {
    let plaintext = decode_canonical_base64(plaintext_base64, "whiteboard asset")?;
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let context = DriveEnvelopeContextV1::whiteboard_asset(file_id, asset_id, generation)
        .map_err(|error| js_error(&error.to_string()))?;
    drive_envelope::seal_b64(&plaintext, &file_key, context)
        .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen(js_name = openWhiteboardAsset)]
pub fn open_whiteboard_asset(
    envelope_base64: &str,
    file_key_base64: &str,
    expected_file_id: &str,
    expected_asset_id: &str,
    expected_generation: u32,
) -> Result<String, JsValue> {
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let context = DriveEnvelopeContextV1::whiteboard_asset(
        expected_file_id,
        expected_asset_id,
        expected_generation,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    let plaintext = drive_envelope::open_b64(envelope_base64, &file_key, context)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(plaintext))
}

/// A thumbnail as JavaScript sees it; `image` is canonical base64.
#[derive(Serialize)]
struct ThumbnailView {
    format: u8,
    width: u16,
    height: u16,
    image: String,
}

fn thumbnail_variant(value: &str) -> Result<ThumbnailVariant, JsValue> {
    ThumbnailVariant::try_from(value).map_err(|error| js_error(&error.to_string()))
}

/// Frame, pad and seal a thumbnail under the file key
/// (docs/plans/drive-thumbnails.md), bound to the content revision it shows
/// (docs/plans/drive-block-format.md §2). `format`: 1 JPEG, 2 WebP, 3 PNG.
#[wasm_bindgen(js_name = sealThumbnail)]
#[allow(clippy::too_many_arguments)]
pub fn seal_thumbnail(
    image_base64: &str,
    format: u8,
    width: u16,
    height: u16,
    variant: &str,
    file_key_base64: &str,
    file_id: &str,
    revision_id: &str,
    generation: u32,
) -> Result<String, JsValue> {
    let thumbnail = Thumbnail {
        format: ThumbnailFormat::try_from(format).map_err(|error| js_error(&error.to_string()))?,
        width,
        height,
        image: decode_canonical_base64(image_base64, "thumbnail image")?,
    };
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let envelope = thumbnail::seal(
        &thumbnail,
        thumbnail_variant(variant)?,
        &file_key,
        file_id,
        revision_id,
        generation,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(envelope))
}

/// Open a thumbnail of exactly this file, content revision, variant and key
/// generation: one drawn from older content fails, and is drawn again.
#[wasm_bindgen(js_name = openThumbnail)]
pub fn open_thumbnail(
    envelope_base64: &str,
    variant: &str,
    file_key_base64: &str,
    expected_file_id: &str,
    expected_revision_id: &str,
    expected_generation: u32,
) -> Result<JsValue, JsValue> {
    let envelope = decode_canonical_base64(envelope_base64, "thumbnail envelope")?;
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let opened = thumbnail::open(
        &envelope,
        thumbnail_variant(variant)?,
        &file_key,
        expected_file_id,
        expected_revision_id,
        expected_generation,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&ThumbnailView {
        format: opened.format as u8,
        width: opened.width,
        height: opened.height,
        image: STANDARD.encode(opened.image),
    })
    .map_err(|error| js_error(&error.to_string()))
}

/// A revision's content as JavaScript sees it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RevisionContentView {
    revision_id: String,
    manifest_sha256: String,
    size: f64,
}

/// Seal what one content revision is (its id, its sealed manifest's SHA-256
/// and its size) under the file key of `generation`, the generation that
/// sealed its object (docs/plans/drive-block-format.md §2): every upload and
/// save sends it with the revision, and readers of a non-current revision
/// open it before the object.
#[wasm_bindgen(js_name = sealRevisionContent)]
pub fn seal_revision_content(
    file_key_base64: &str,
    file_id: &str,
    revision_id: &str,
    manifest_sha256: &str,
    size: f64,
    generation: u32,
) -> Result<String, JsValue> {
    if size.fract() != 0.0 || !(0.0..=9_007_199_254_740_991.0).contains(&size) {
        return Err(js_error("revision size must be a whole number"));
    }
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let content = kutup_crypto::revision_content::RevisionContentV1 {
        revision_id: revision_id.to_owned(),
        manifest_sha256: manifest_sha256.to_owned(),
        size: size as u64,
    };
    kutup_crypto::revision_content::seal_revision_content(&content, &file_key, file_id, generation)
        .map(|envelope| STANDARD.encode(envelope))
        .map_err(|error| js_error(&error.to_string()))
}

/// Open the record of exactly this file, revision and key generation:
/// `{revisionId, manifestSha256, size}`, what the revision's object must be.
#[wasm_bindgen(js_name = openRevisionContent)]
pub fn open_revision_content(
    envelope_base64: &str,
    file_key_base64: &str,
    expected_file_id: &str,
    expected_revision_id: &str,
    expected_generation: u32,
) -> Result<JsValue, JsValue> {
    let envelope = decode_canonical_base64(envelope_base64, "revision content envelope")?;
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let content = kutup_crypto::revision_content::open_revision_content(
        &envelope,
        &file_key,
        expected_file_id,
        expected_revision_id,
        expected_generation,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&RevisionContentView {
        revision_id: content.revision_id,
        manifest_sha256: content.manifest_sha256,
        size: content.size as f64,
    })
    .map_err(|error| js_error(&error.to_string()))
}

/// Seal one ledger entity's record (the `chatAttachments` scope, its random
/// id) as revision `revision`, an account record of the account bound by
/// `binding` under its current master key (docs/chat-media.md).
#[wasm_bindgen(js_name = sealChatAttachmentLedger)]
pub fn seal_chat_attachment_ledger(
    plaintext_base64: &str,
    master_keys_base64: &str,
    binding: &str,
    entity_id: &str,
    revision: f64,
) -> Result<String, JsValue> {
    let plaintext = decode_canonical_base64(plaintext_base64, "ledger plaintext")?;
    let keys = master_keys_of(master_keys_base64)?;
    let entity = random_record_id(RecordScope::ChatAttachments, entity_id)?;
    let envelope = chat_attachment_ledger::seal(
        &plaintext,
        keys.current(),
        keys.generation(),
        binding,
        &entity,
        whole_number(revision, "revision")?,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(envelope))
}

/// Open one ledger entity's record of the account bound by `binding`:
/// `{ plaintext (base64), revision }`.
#[wasm_bindgen(js_name = openChatAttachmentLedger)]
pub fn open_chat_attachment_ledger(
    envelope_base64: &str,
    master_keys_base64: &str,
    binding: &str,
    entity_id: &str,
) -> Result<JsValue, JsValue> {
    let envelope = account_record::decode_record_b64(
        envelope_base64,
        AccountRecordPurpose::ChatAttachmentLedger,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    let keys = master_keys_of(master_keys_base64)?;
    let master = keys
        .key_for(&envelope)
        .map_err(|error| js_error(&error.to_string()))?;
    let entity = random_record_id(RecordScope::ChatAttachments, entity_id)?;
    let (plaintext, revision) = chat_attachment_ledger::open(&envelope, master, binding, &entity)
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&OpenedRecordView {
        plaintext: STANDARD.encode(plaintext),
        revision: revision as f64,
    })
    .map_err(|_| js_error("encode opened ledger record"))
}

#[wasm_bindgen(js_name = encodeChatAttachmentLedgerEntry)]
pub fn encode_chat_attachment_ledger_entry(entry: JsValue) -> Result<String, JsValue> {
    let entry: ChatAttachmentLedgerEntryV1 = serde_wasm_bindgen::from_value(entry)
        .map_err(|error| js_error(&format!("decode Chat attachment ledger entry: {error}")))?;
    let bytes = entry.canonical_bytes().map_err(|error| js_error(&error))?;
    Ok(STANDARD.encode(bytes))
}

#[wasm_bindgen(js_name = decodeChatAttachmentLedgerEntry)]
pub fn decode_chat_attachment_ledger_entry(entry_base64: &str) -> Result<JsValue, JsValue> {
    let bytes = decode_canonical_base64(entry_base64, "Chat attachment ledger entry")?;
    let entry = ChatAttachmentLedgerEntryV1::from_canonical_bytes(&bytes)
        .map_err(|error| js_error(&error))?;
    serde_wasm_bindgen::to_value(&entry)
        .map_err(|error| js_error(&format!("encode Chat attachment ledger entry: {error}")))
}

#[wasm_bindgen(js_name = sealCollabFrame)]
#[allow(clippy::too_many_arguments)]
pub fn seal_collab_frame(
    plaintext_base64: &str,
    file_key_base64: &str,
    kind: u8,
    key_generation: u32,
    doc_key_id: u32,
    file_id: &str,
    device_id: u32,
    manifest_sequence: &str,
    sequence: &str,
) -> Result<String, JsValue> {
    let plaintext = decode_canonical_base64(plaintext_base64, "collaboration plaintext")?;
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let manifest_sequence = manifest_sequence
        .parse::<u64>()
        .map_err(|_| js_error("manifest sequence must be canonical u64"))?;
    let sequence = sequence
        .parse::<u64>()
        .map_err(|_| js_error("sequence must be canonical u64"))?;
    let context = CollabFrameContextV3::new(
        kind,
        key_generation,
        doc_key_id,
        file_id,
        device_id,
        manifest_sequence,
        sequence,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    envelope::seal_unsigned(&plaintext, &file_key, context)
        .map(|packed| STANDARD.encode(packed))
        .map_err(|error| js_error(&error.to_string()))
}

fn sender_account(value: &str) -> Result<AccountRef, JsValue> {
    value
        .parse::<AccountRef>()
        .map_err(|_| js_error("the frame's sender must be an account reference"))
}

/// What the device's frame key signs: the frame under its sender account.
#[wasm_bindgen(js_name = collabFrameSigningBytes)]
pub fn collab_frame_signing_bytes(frame_base64: &str, sender: &str) -> Result<String, JsValue> {
    let frame = decode_canonical_base64(frame_base64, "collaboration frame")?;
    envelope::signing_bytes(&frame, &sender_account(sender)?)
        .map(|bytes| STANDARD.encode(bytes))
        .map_err(|error| js_error(&error.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeliveredCollabFrameView {
    sender: String,
    frame: String,
}

/// A frame as a server delivers it (its sender account, then the packed
/// frame): `{ sender, frame }`, the frame canonical base64. Whether the
/// sender signed it is `verifyCollabFrame`'s question.
#[wasm_bindgen(js_name = deliveredCollabFrame)]
pub fn delivered_collab_frame(delivered_base64: &str) -> Result<JsValue, JsValue> {
    let bytes = decode_canonical_base64(delivered_base64, "delivered collaboration frame")?;
    let (sender, frame) =
        envelope::delivered(&bytes).map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&DeliveredCollabFrameView {
        sender: sender.to_string(),
        frame: STANDARD.encode(frame),
    })
    .map_err(|error| js_error(&format!("encode delivered frame: {error}")))
}

/// Whether `sender` signed the frame with `frameKey` (canonical base64 of
/// the Ed25519 key its account's manifest lists for the frame's device).
#[wasm_bindgen(js_name = verifyCollabFrame)]
pub fn verify_collab_frame(
    frame_base64: &str,
    sender: &str,
    frame_key_base64: &str,
) -> Result<bool, JsValue> {
    let frame = decode_canonical_base64(frame_base64, "collaboration frame")?;
    let key = decode_canonical_base64(frame_key_base64, "frame key")?;
    Ok(envelope::verify(&frame, &sender_account(sender)?, &key).is_ok())
}

#[wasm_bindgen(js_name = attachCollabFrameSignature)]
pub fn attach_collab_frame_signature(
    frame_base64: &str,
    signature_base64: &str,
) -> Result<String, JsValue> {
    let frame = decode_canonical_base64(frame_base64, "collaboration frame")?;
    let signature = decode_canonical_base64(signature_base64, "collaboration signature")?;
    envelope::attach_signature(&frame, &signature)
        .map(|packed| STANDARD.encode(packed))
        .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen(js_name = openCollabFrame)]
pub fn open_collab_frame(
    frame_base64: &str,
    file_key_base64: &str,
    expected_file_id: &str,
    expected_key_generation: u32,
) -> Result<JsValue, JsValue> {
    let frame = decode_canonical_base64(frame_base64, "collaboration frame")?;
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let (parsed, plaintext) =
        envelope::open(&frame, &file_key, expected_file_id, expected_key_generation)
            .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&OpenedCollabFrameView {
        kind: parsed.kind,
        key_generation: parsed.key_generation,
        doc_key_id: parsed.doc_key_id,
        device_id: parsed.device_id,
        manifest_sequence: parsed.manifest_sequence.to_string(),
        sequence: parsed.sequence.to_string(),
        plaintext: STANDARD.encode(plaintext),
    })
    .map_err(|error| js_error(&format!("encode collaboration frame: {error}")))
}

pub(crate) fn account_keys(
    identity_root_base64: &str,
) -> Result<kutup_crypto::identity::AccountIdentityKeysV1, JsValue> {
    let identity_root: [u8; 32] = decode_canonical_base64(identity_root_base64, "identity root")?
        .try_into()
        .map_err(|_| js_error("identity root must be 32 bytes"))?;
    kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(&identity_root[..])?)
        .map_err(|error| js_error(&error.to_string()))
}

/// Signs `next` with the authority of `keys` (which checks `next` names
/// it), checks it follows `head`, and hands it to JavaScript.
fn signed(
    mut next: kutup_chat_proto::AccountManifestV3,
    head: Option<&kutup_chat_proto::AccountManifestV3>,
    keys: &kutup_crypto::identity::AccountIdentityKeysV1,
) -> Result<JsValue, JsValue> {
    next.sign(keys.authority_signing_key())
        .map_err(|error| js_error(&error))?;
    next.verify_successor(head)
        .map_err(|error| js_error(&error))?;
    serde_wasm_bindgen::to_value(&next)
        .map_err(|error| js_error(&format!("encode account manifest: {error}")))
}

/// A manifest that didn't parse: a newer one's error as it is (it starts
/// with the *newer than me* prefix, which the web checks), any other named.
fn manifest_error(what: &str, error: impl std::fmt::Display) -> JsValue {
    let error = error.to_string();
    // serde-wasm-bindgen shows its message as a JS `Error` ("Error: …").
    let message = error.strip_prefix("Error: ").unwrap_or(&error);
    if message.starts_with(kutup_crypto::error::NEWER_FORMAT_PREFIX) {
        js_error(message)
    } else {
        js_error(&format!("{what}: {error}"))
    }
}

fn head_manifest(head: JsValue) -> Result<Option<kutup_chat_proto::AccountManifestV3>, JsValue> {
    if head.is_null() || head.is_undefined() {
        return Ok(None);
    }
    let head: kutup_chat_proto::AccountManifestV3 = serde_wasm_bindgen::from_value(head)
        .map_err(|error| manifest_error("account manifest", error))?;
    head.verify().map_err(|error| js_error(&error))?;
    Ok(Some(head))
}

/// The account's next manifest: `head` (as the server gave it; null when the
/// account has none yet) with `entry` listed in place of any entry of its id,
/// signed with the authority the identity root derives
/// (docs/plans/one-device-list.md). The head must name that authority; an
/// account's first manifest names `account` and no Chat identity.
#[wasm_bindgen(js_name = listDeviceInManifest)]
pub fn list_device_in_manifest(
    head: JsValue,
    entry: JsValue,
    issued_at: &str,
    identity_root_base64: &str,
    account: &str,
) -> Result<JsValue, JsValue> {
    let mut entry: kutup_chat_proto::AccountManifestDeviceV3 =
        serde_wasm_bindgen::from_value(entry)
            .map_err(|error| js_error(&format!("manifest entry: {error}")))?;
    // The entry is this device's: it lists what this build reads.
    entry.capabilities =
        kutup_chat_proto::Capability::of_this_build(&entry.kind, entry.chat.is_some());
    entry.validate().map_err(|error| js_error(&error))?;
    let keys = account_keys(identity_root_base64)?;
    let head = head_manifest(head)?;
    let next = match &head {
        Some(head) => {
            let mut devices = head.devices.clone();
            devices.retain(|device| device.device_id != entry.device_id);
            devices.push(entry);
            head.successor(devices, issued_at)
                .map_err(|error| js_error(&error))?
        }
        None => kutup_chat_proto::AccountManifestV3::first(
            account
                .parse()
                .map_err(|_| js_error("an account reference is malformed"))?,
            &keys,
            vec![entry],
            issued_at,
        ),
    };
    signed(next, head.as_ref(), &keys)
}

/// The capability codes a device of `kind` of this build lists in its
/// manifest entry (`chat`: it takes Chat): a device whose entry lists others
/// lists itself again.
#[wasm_bindgen(js_name = deviceCapabilities)]
pub fn device_capabilities(kind: &str, chat: bool) -> Result<Vec<u16>, JsValue> {
    let kind = kutup_chat_proto::DeviceKind::parse(kind).map_err(|error| js_error(&error))?;
    Ok(kutup_chat_proto::Capability::of_this_build(&kind, chat))
}

/// Checks `head`, the account's head as its server gave it (null: it has
/// none), against `pin`, the newest manifest of its own account this client
/// saw (null: none), for the account `account` names and the incarnation
/// the identity root derives; returns the pin to keep (null while there is
/// none). Throws on a head that doesn't verify, names another account or
/// incarnation, or is older than the pin, and on no head once there is a
/// pin ([`kutup_chat_proto::AccountManifestPinV1::check`]).
#[wasm_bindgen(js_name = checkOwnManifestHead)]
pub fn check_own_manifest_head(
    pin: JsValue,
    head: JsValue,
    identity_root_base64: &str,
    account: &str,
) -> Result<JsValue, JsValue> {
    let keys = account_keys(identity_root_base64)?;
    let account: kutup_crypto::account_ref::AccountRef = account
        .parse()
        .map_err(|_| js_error("an account reference is malformed"))?;
    let pin: Option<kutup_chat_proto::AccountManifestPinV1> = if pin.is_null() || pin.is_undefined()
    {
        None
    } else {
        // A pin this client can't read is no pin it trusts: none.
        serde_wasm_bindgen::from_value(pin).ok()
    };
    let head: Option<kutup_chat_proto::AccountManifestV3> = if head.is_null() || head.is_undefined()
    {
        None
    } else {
        Some(
            serde_wasm_bindgen::from_value(head)
                .map_err(|error| manifest_error("account manifest", error))?,
        )
    };
    let next = kutup_chat_proto::AccountManifestPinV1::check(
        pin.as_ref(),
        head.as_ref(),
        &account,
        &keys.incarnation_id(),
    )
    .map_err(|error| js_error(&error))?;
    match next {
        Some(next) => serde_wasm_bindgen::to_value(&next)
            .map_err(|error| js_error(&format!("encode manifest pin: {error}"))),
        None => Ok(JsValue::NULL),
    }
}

/// The account's next manifest without the devices `device_ids` names (a
/// removal, or this device signing out), signed as
/// [`list_device_in_manifest`]. It must keep at least one device.
#[wasm_bindgen(js_name = removeDevicesFromManifest)]
pub fn remove_devices_from_manifest(
    head: JsValue,
    device_ids: Vec<u32>,
    issued_at: &str,
    identity_root_base64: &str,
) -> Result<JsValue, JsValue> {
    let keys = account_keys(identity_root_base64)?;
    let head = head_manifest(head)?.ok_or_else(|| js_error("the account has no manifest"))?;
    let mut devices = head.devices.clone();
    devices.retain(|device| !device_ids.contains(&device.device_id));
    if devices.is_empty() {
        return Err(js_error("a manifest keeps at least one device"));
    }
    let next = head
        .successor(devices, issued_at)
        .map_err(|error| js_error(&error))?;
    signed(next, Some(&head), &keys)
}

/// The file-key generation a frame names in its public header, so a
/// client replaying older log frames can pick that generation's key.
/// Opening still checks it (`openCollabFrame` with the same generation).
#[wasm_bindgen(js_name = collabFrameKeyGeneration)]
pub fn collab_frame_key_generation(frame_base64: &str) -> Result<u32, JsValue> {
    let frame = decode_canonical_base64(frame_base64, "collaboration frame")?;
    envelope::Frame::unpack(&frame)
        .map(|parsed| parsed.key_generation)
        .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen(js_name = createCollectionEpochStatement)]
#[allow(clippy::too_many_arguments)]
pub fn create_collection_epoch_statement(
    identity_root_base64: &str,
    collection_key_base64: &str,
    collection_id: &str,
    owner_account_id: &str,
    epoch: u32,
    previous_statement_hash: &str,
) -> Result<String, JsValue> {
    let identity_root = decode_canonical_base64(identity_root_base64, "identity root")?;
    let identity_root: [u8; 32] = identity_root
        .try_into()
        .map_err(|_| js_error("identity root must be 32 bytes"))?;
    let collection_key = decode_canonical_base64(collection_key_base64, "collection key")?;
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    let statement = kutup_crypto::collection_epoch::CollectionEpochStatementV1::create(
        collection_id,
        owner_account_id,
        epoch,
        (!previous_statement_hash.is_empty()).then_some(previous_statement_hash),
        &collection_key,
        identity.authority_signing_key(),
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(statement.encode_b64())
}

#[wasm_bindgen(js_name = verifyCollectionEpochStatement)]
#[allow(clippy::too_many_arguments)]
pub fn verify_collection_epoch_statement(
    statement_base64: &str,
    authority_public_key_base64: &str,
    collection_key_base64: &str,
    expected_collection_id: &str,
    expected_owner_user_id: &str,
    expected_epoch: u32,
    expected_previous_statement_hash: &str,
) -> Result<String, JsValue> {
    let authority = decode_canonical_base64(authority_public_key_base64, "authority public key")?;
    let collection_key = decode_canonical_base64(collection_key_base64, "collection key")?;
    let statement =
        kutup_crypto::collection_epoch::CollectionEpochStatementV1::decode_b64(statement_base64)
            .map_err(|error| js_error(&error.to_string()))?;
    statement
        .verify_authority(&authority)
        .and_then(|()| {
            if expected_previous_statement_hash.is_empty() && expected_epoch > 1 {
                statement.verify_current_binding(
                    expected_collection_id,
                    expected_owner_user_id,
                    expected_epoch,
                )
            } else {
                statement.verify_binding(
                    expected_collection_id,
                    expected_owner_user_id,
                    expected_epoch,
                    (!expected_previous_statement_hash.is_empty())
                        .then_some(expected_previous_statement_hash),
                )
            }
        })
        .and_then(|()| statement.verify_collection_key(&collection_key))
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(statement.statement_hash())
}

/// The previous epoch's folder key sealed under this epoch's, for the
/// rotation record (docs/plans/drive-share-revocation.md).
#[wasm_bindgen(js_name = sealPreviousCollectionKey)]
pub fn seal_previous_collection_key(
    previous_key_base64: &str,
    key_base64: &str,
    collection_id: &str,
    owner_account_id: &str,
    epoch: u32,
) -> Result<String, JsValue> {
    let previous = decode_canonical_base64(previous_key_base64, "previous collection key")?;
    let key = decode_canonical_base64(key_base64, "collection key")?;
    kutup_crypto::collection_keyring::seal_previous_key(
        &previous,
        &key,
        collection_id,
        owner_account_id,
        epoch,
    )
    .map_err(|error| js_error(&error.to_string()))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct EpochLinkJson {
    epoch: u32,
    epoch_statement: String,
    previous_key_envelope: Option<String>,
}

/// Every key of a folder, oldest first, as an array of base64 strings, from
/// its current key and complete signed history (`chain`: the
/// `GET /api/v1/drive/collections/{id}/epochs` array). Fails unless every statement
/// is the owner's, chained, and every key matches its commitment.
#[wasm_bindgen(js_name = unlockCollectionKeyring)]
pub fn unlock_collection_keyring(
    current_key_base64: &str,
    collection_id: &str,
    owner_account_id: &str,
    owner_authority_public_key_base64: &str,
    chain: JsValue,
) -> Result<JsValue, JsValue> {
    let current = decode_canonical_base64(current_key_base64, "collection key")?;
    let authority =
        decode_canonical_base64(owner_authority_public_key_base64, "authority public key")?;
    let links: Vec<EpochLinkJson> = serde_wasm_bindgen::from_value(chain)
        .map_err(|error| js_error(&format!("collection key history: {error}")))?;
    let chain: Vec<kutup_crypto::collection_keyring::EpochLinkV1> = links
        .into_iter()
        .map(|link| kutup_crypto::collection_keyring::EpochLinkV1 {
            epoch: link.epoch,
            statement: link.epoch_statement,
            previous_key_envelope: link.previous_key_envelope,
        })
        .collect();
    let keys = kutup_crypto::collection_keyring::unlock(
        &current,
        collection_id,
        owner_account_id,
        &authority,
        &chain,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(
        &keys
            .iter()
            .map(|key| STANDARD.encode(key.as_slice()))
            .collect::<Vec<_>>(),
    )
    .map_err(|error| js_error(&error.to_string()))
}

/// The file key of `generation − 1` sealed under that of `generation`, for a
/// re-key (docs/plans/drive-move.md).
#[wasm_bindgen(js_name = sealPreviousFileKey)]
pub fn seal_previous_file_key(
    previous_key_base64: &str,
    key_base64: &str,
    file_id: &str,
    generation: u32,
) -> Result<String, JsValue> {
    let previous = decode_canonical_base64(previous_key_base64, "previous file key")?;
    let key = decode_canonical_base64(key_base64, "file key")?;
    kutup_crypto::file_keyring::seal_previous_key(&previous, &key, file_id, generation)
        .map_err(|error| js_error(&error.to_string()))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileKeyLinkJson {
    generation: u32,
    previous_key_envelope: String,
}

/// The file key of generation `wanted`, base64, from the current key of
/// `generation` and the file's history (`chain`: the listing's
/// `keyHistory`, generations 2 to `generation` in order).
#[wasm_bindgen(js_name = fileKeyAt)]
pub fn file_key_at(
    current_key_base64: &str,
    file_id: &str,
    generation: u32,
    chain: JsValue,
    wanted: u32,
) -> Result<String, JsValue> {
    let current = decode_canonical_base64(current_key_base64, "file key")?;
    let links: Vec<FileKeyLinkJson> = serde_wasm_bindgen::from_value(chain)
        .map_err(|error| js_error(&format!("file key history: {error}")))?;
    let chain: Vec<kutup_crypto::file_keyring::FileKeyLinkV1> = links
        .into_iter()
        .map(|link| kutup_crypto::file_keyring::FileKeyLinkV1 {
            generation: link.generation,
            previous_key_envelope: link.previous_key_envelope,
        })
        .collect();
    kutup_crypto::file_keyring::key_at(&current, file_id, generation, &chain, wanted)
        .map(|key| STANDARD.encode(key.as_slice()))
        .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen(js_name = sealNamedShareEnvelope)]
#[allow(clippy::too_many_arguments)]
pub fn seal_named_share_envelope(
    collection_key_base64: &str,
    sender_identity_root_base64: &str,
    recipient_xwing_public_key_base64: &str,
    collection_id: &str,
    epoch: u32,
    sender: JsValue,
    sender_incarnation_id: &str,
    recipient: JsValue,
    recipient_incarnation_id: &str,
) -> Result<String, JsValue> {
    let collection_key = decode_canonical_base64(collection_key_base64, "collection key")?;
    let sender_identity_root =
        decode_canonical_base64(sender_identity_root_base64, "identity root")?;
    let sender_identity_root: [u8; 32] = sender_identity_root
        .try_into()
        .map_err(|_| js_error("identity root must be 32 bytes"))?;
    let recipient_public_key = decode_canonical_base64(
        recipient_xwing_public_key_base64,
        "recipient HPKE public key",
    )?;
    let sender_identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &sender_identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    kutup_crypto::named_share::NamedShareEnvelopeV1::seal(
        &collection_key,
        collection_id,
        epoch,
        &account_arg(sender, "sender account")?,
        sender_incarnation_id,
        sender_identity.drive_signing_key(),
        &account_arg(recipient, "recipient account")?,
        recipient_incarnation_id,
        &recipient_public_key,
    )
    .and_then(|envelope| envelope.encode_b64())
    .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen(js_name = openNamedShareEnvelope)]
#[allow(clippy::too_many_arguments)]
pub fn open_named_share_envelope(
    envelope_base64: &str,
    sender_signing_public_key_base64: &str,
    recipient_hpke_private_key_base64: &str,
    expected_collection_id: &str,
    expected_epoch: u32,
    expected_sender: JsValue,
    expected_sender_incarnation_id: &str,
    expected_recipient: JsValue,
    expected_recipient_incarnation_id: &str,
) -> Result<String, JsValue> {
    let sender_signing_public_key = decode_canonical_base64(
        sender_signing_public_key_base64,
        "sender signing public key",
    )?;
    let recipient_private_key = decode_canonical_base64(
        recipient_hpke_private_key_base64,
        "recipient HPKE private key",
    )?;
    let envelope = kutup_crypto::named_share::NamedShareEnvelopeV1::decode_b64(envelope_base64)
        .map_err(|error| js_error(&error.to_string()))?;
    let collection_key = envelope
        .open(
            expected_collection_id,
            expected_epoch,
            &account_arg(expected_sender, "sender account")?,
            expected_sender_incarnation_id,
            &sender_signing_public_key,
            &account_arg(expected_recipient, "recipient account")?,
            expected_recipient_incarnation_id,
            &recipient_private_key,
        )
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(collection_key))
}

/// A single file's key for someone it is shared with
/// (docs/plans/drive-file-sharing.md), sealed to them and signed by the owner.
#[wasm_bindgen(js_name = sealFileShareEnvelope)]
#[allow(clippy::too_many_arguments)]
pub fn seal_file_share_envelope(
    file_key_base64: &str,
    sender_identity_root_base64: &str,
    recipient_xwing_public_key_base64: &str,
    file_id: &str,
    generation: u32,
    sender: JsValue,
    sender_incarnation_id: &str,
    recipient: JsValue,
    recipient_incarnation_id: &str,
) -> Result<String, JsValue> {
    let file_key = decode_canonical_base64(file_key_base64, "file key")?;
    let sender_identity_root =
        decode_canonical_base64(sender_identity_root_base64, "identity root")?;
    let sender_identity_root: [u8; 32] = sender_identity_root
        .try_into()
        .map_err(|_| js_error("identity root must be 32 bytes"))?;
    let recipient_public_key = decode_canonical_base64(
        recipient_xwing_public_key_base64,
        "recipient HPKE public key",
    )?;
    let sender_identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &sender_identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    kutup_crypto::named_share::FileShareEnvelopeV1::seal(
        &file_key,
        file_id,
        generation,
        &account_arg(sender, "sender account")?,
        sender_incarnation_id,
        sender_identity.drive_signing_key(),
        &account_arg(recipient, "recipient account")?,
        recipient_incarnation_id,
        &recipient_public_key,
    )
    .and_then(|envelope| envelope.encode_b64())
    .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen(js_name = openFileShareEnvelope)]
#[allow(clippy::too_many_arguments)]
pub fn open_file_share_envelope(
    envelope_base64: &str,
    sender_signing_public_key_base64: &str,
    recipient_hpke_private_key_base64: &str,
    expected_file_id: &str,
    expected_generation: u32,
    expected_sender: JsValue,
    expected_sender_incarnation_id: &str,
    expected_recipient: JsValue,
    expected_recipient_incarnation_id: &str,
) -> Result<String, JsValue> {
    let sender_signing_public_key = decode_canonical_base64(
        sender_signing_public_key_base64,
        "sender signing public key",
    )?;
    let recipient_private_key = decode_canonical_base64(
        recipient_hpke_private_key_base64,
        "recipient HPKE private key",
    )?;
    let envelope = kutup_crypto::named_share::FileShareEnvelopeV1::decode_b64(envelope_base64)
        .map_err(|error| js_error(&error.to_string()))?;
    let file_key = envelope
        .open(
            expected_file_id,
            expected_generation,
            &account_arg(expected_sender, "sender account")?,
            expected_sender_incarnation_id,
            &sender_signing_public_key,
            &account_arg(expected_recipient, "recipient account")?,
            expected_recipient_incarnation_id,
            &recipient_private_key,
        )
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(file_key))
}

/// Your profile key for someone you share Drive folders with
/// (docs/plans/unified-profile.md), sealed to them and signed by you.
#[wasm_bindgen(js_name = sealProfileKeyEnvelope)]
pub fn seal_profile_key_envelope(
    profile_key_base64: &str,
    sender_identity_root_base64: &str,
    recipient_xwing_public_key_base64: &str,
    sender: JsValue,
    sender_incarnation_id: &str,
    recipient: JsValue,
    recipient_incarnation_id: &str,
) -> Result<String, JsValue> {
    let profile_key = decode_canonical_base64(profile_key_base64, "profile key")?;
    let sender_identity_root: [u8; 32] =
        decode_canonical_base64(sender_identity_root_base64, "identity root")?
            .try_into()
            .map_err(|_| js_error("identity root must be 32 bytes"))?;
    let recipient_public_key = decode_canonical_base64(
        recipient_xwing_public_key_base64,
        "recipient HPKE public key",
    )?;
    let sender_identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &sender_identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    kutup_crypto::profile_key_share::ProfileKeyEnvelopeV1::seal(
        &profile_key,
        &kutup_crypto::profile_key_share::ProfileKeyParties {
            sender: &account_arg(sender, "sender account")?,
            sender_incarnation_id,
            recipient: &account_arg(recipient, "recipient account")?,
            recipient_incarnation_id,
        },
        sender_identity.drive_signing_key(),
        &recipient_public_key,
    )
    .and_then(|envelope| envelope.encode_b64())
    .map_err(|error| js_error(&error.to_string()))
}

/// Someone's profile key, after checking it is from them, to you.
#[wasm_bindgen(js_name = openProfileKeyEnvelope)]
pub fn open_profile_key_envelope(
    envelope_base64: &str,
    sender_signing_public_key_base64: &str,
    recipient_hpke_private_key_base64: &str,
    expected_sender: JsValue,
    expected_sender_incarnation_id: &str,
    expected_recipient: JsValue,
    expected_recipient_incarnation_id: &str,
) -> Result<String, JsValue> {
    let sender_signing_public_key = decode_canonical_base64(
        sender_signing_public_key_base64,
        "sender signing public key",
    )?;
    let recipient_private_key = decode_canonical_base64(
        recipient_hpke_private_key_base64,
        "recipient HPKE private key",
    )?;
    let envelope =
        kutup_crypto::profile_key_share::ProfileKeyEnvelopeV1::decode_b64(envelope_base64)
            .map_err(|error| js_error(&error.to_string()))?;
    let key = envelope
        .open(
            &kutup_crypto::profile_key_share::ProfileKeyParties {
                sender: &account_arg(expected_sender, "sender account")?,
                sender_incarnation_id: expected_sender_incarnation_id,
                recipient: &account_arg(expected_recipient, "recipient account")?,
                recipient_incarnation_id: expected_recipient_incarnation_id,
            },
            &sender_signing_public_key,
            &recipient_private_key,
        )
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(key))
}

fn live_location_inputs(
    key_base64: &str,
    stream_id_hex: &str,
) -> Result<(Vec<u8>, Vec<u8>), JsValue> {
    let key = decode_canonical_base64(key_base64, "live location key")?;
    let stream_id = hex::decode(stream_id_hex)
        .ok()
        .filter(|bytes| hex::encode(bytes) == stream_id_hex)
        .ok_or_else(|| js_error("live location stream id must be lowercase hex"))?;
    Ok((key, stream_id))
}

fn whole_number(value: f64, field: &str) -> Result<u64, JsValue> {
    if value.fract() != 0.0 || !(1.0..=9_007_199_254_740_991.0).contains(&value) {
        return Err(js_error(&format!(
            "{field} must be a positive whole number"
        )));
    }
    Ok(value as u64)
}

/// Seal update number `counter` of a live-location stream
/// (docs/plans/maps.md); standard base64 of the 88-byte update.
#[wasm_bindgen(js_name = liveLocationSeal)]
pub fn live_location_seal(
    key_base64: &str,
    stream_id_hex: &str,
    counter: f64,
    lat: f64,
    lon: f64,
    accuracy_m: u32,
    at_ms: f64,
) -> Result<String, JsValue> {
    let (key, stream_id) = live_location_inputs(key_base64, stream_id_hex)?;
    let point = kutup_crypto::live_location::LiveLocationPoint {
        lat,
        lon,
        accuracy_m,
        at_ms: whole_number(at_ms, "time")?,
    };
    kutup_crypto::live_location::seal(&key, &stream_id, whole_number(counter, "counter")?, &point)
        .map(|sealed| STANDARD.encode(sealed))
        .map_err(|error| js_error(&error.to_string()))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct LiveLocationUpdateJson {
    counter: f64,
    lat: f64,
    lon: f64,
    accuracy_m: u32,
    at_ms: f64,
}

/// Open a live-location update: `{counter, lat, lon, accuracyM, atMs}`.
#[wasm_bindgen(js_name = liveLocationOpen)]
pub fn live_location_open(
    key_base64: &str,
    stream_id_hex: &str,
    envelope_base64: &str,
) -> Result<JsValue, JsValue> {
    let (key, stream_id) = live_location_inputs(key_base64, stream_id_hex)?;
    let envelope = decode_canonical_base64(envelope_base64, "live location update")?;
    let (counter, point) = kutup_crypto::live_location::open(&key, &stream_id, &envelope)
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&LiveLocationUpdateJson {
        counter: counter as f64,
        lat: point.lat,
        lon: point.lon,
        accuracy_m: point.accuracy_m,
        at_ms: point.at_ms as f64,
    })
    .map_err(|error| js_error(&error.to_string()))
}

pub(crate) fn decode_canonical_base64(value: &str, field: &str) -> Result<Vec<u8>, JsValue> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| js_error(&format!("{field} must be canonical base64")))?;
    if STANDARD.encode(&decoded) != value {
        return Err(js_error(&format!("{field} must be canonical base64")));
    }
    Ok(decoded)
}

/// An account reference from JavaScript: `{ server, accountId }`, checked.
fn account_arg(
    value: JsValue,
    what: &str,
) -> Result<kutup_crypto::account_ref::AccountRef, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|error| js_error(&format!("{what}: {error}")))
}

pub(crate) fn js_error(message: &str) -> JsValue {
    JsValue::from_str(message)
}

/// A Drive file's metadata (name, type, size, photo details, and the content
/// revision it commits to), checked and written canonically
/// (docs/plans/photos.md, docs/plans/drive-block-format.md §2): JSON text
/// in, the exact JSON text to seal out. Opening metadata runs it through here
/// too, so every client refuses the same things.
#[wasm_bindgen(js_name = canonicalFileMetadata)]
pub fn canonical_file_metadata(json: &str) -> Result<String, JsValue> {
    let metadata = kutup_crypto::file_metadata::decode(json.as_bytes())
        .map_err(|error| js_error(&error.to_string()))?;
    let bytes = kutup_crypto::file_metadata::encode(&metadata)
        .map_err(|error| js_error(&error.to_string()))?;
    String::from_utf8(bytes).map_err(|_| js_error("file metadata is not UTF-8"))
}

/// The suite's hash, fed in parts (`kutup_crypto::primitives::Hasher`):
/// the web apps' one streaming hash (docs/plans/crypto-primitives.md, step 5).
#[wasm_bindgen(js_name = SuiteHasher)]
pub struct SuiteHasherJs(Option<kutup_crypto::primitives::Hasher>);

#[wasm_bindgen(js_class = SuiteHasher)]
impl SuiteHasherJs {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(Some(kutup_crypto::primitives::Hasher::new(
            kutup_crypto::primitives::Suite::V1,
        )))
    }

    pub fn update(&mut self, chunk: &[u8]) -> Result<(), JsValue> {
        self.0
            .as_mut()
            .ok_or_else(|| js_error("hash already finished"))?
            .update(chunk);
        Ok(())
    }

    /// The digest; the hasher is spent.
    pub fn finish(&mut self) -> Result<Vec<u8>, JsValue> {
        self.0
            .take()
            .map(|hasher| hasher.finish().to_vec())
            .ok_or_else(|| js_error("hash already finished"))
    }
}

impl Default for SuiteHasherJs {
    fn default() -> Self {
        Self::new()
    }
}

/// A new signing key of the suite, as `seed ‖ public key` (64 bytes:
/// libsodium's form, which stored collaboration device keys use).
#[wasm_bindgen(js_name = signingKeyGenerate)]
pub fn signing_key_generate() -> Vec<u8> {
    let (key, seed) =
        kutup_crypto::primitives::SigningKey::generate(kutup_crypto::primitives::Suite::V1);
    [seed.as_slice(), &key.verifying_key().to_bytes()].concat()
}

fn signing_key_of(private_key: &[u8]) -> Result<kutup_crypto::primitives::SigningKey, JsValue> {
    let seed: [u8; 32] = private_key
        .get(..32)
        .filter(|_| private_key.len() == 32 || private_key.len() == 64)
        .and_then(|seed| seed.try_into().ok())
        .ok_or_else(|| js_error("a signing key is a 32-byte seed or seed ‖ public key"))?;
    let key =
        kutup_crypto::primitives::SigningKey::from_seed(kutup_crypto::primitives::Suite::V1, &seed);
    if private_key.len() == 64 && key.verifying_key().to_bytes() != private_key[32..] {
        return Err(js_error(
            "the signing key's public half does not match its seed",
        ));
    }
    Ok(key)
}

/// A signature by `private_key` (a seed, or `seed ‖ public key`) over `message`.
#[wasm_bindgen(js_name = signingKeySign)]
pub fn signing_key_sign(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, JsValue> {
    Ok(signing_key_of(private_key)?.sign(message))
}

/// Whether `signature` is `public_key`'s over `message`, checked strictly
/// (the suite's verification).
#[wasm_bindgen(js_name = signingKeyVerify)]
pub fn signing_key_verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    kutup_crypto::primitives::VerifyingKey::from_bytes(
        kutup_crypto::primitives::Suite::V1,
        public_key,
    )
    .is_ok_and(|key| key.verify(message, signature).is_ok())
}

/// A photo's content hash, fed chunk by chunk as the file is read.
#[wasm_bindgen(js_name = ContentHasher)]
pub struct ContentHasherJs(Option<kutup_crypto::file_metadata::ContentHasher>);

#[wasm_bindgen(js_class = ContentHasher)]
impl ContentHasherJs {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(Some(kutup_crypto::file_metadata::ContentHasher::new()))
    }

    pub fn update(&mut self, chunk: &[u8]) -> Result<(), JsValue> {
        self.0
            .as_mut()
            .ok_or_else(|| js_error("content hash already finished"))?
            .update(chunk);
        Ok(())
    }

    /// Canonical base64 of the SHA-256; the hasher is spent.
    pub fn finish(&mut self) -> Result<String, JsValue> {
        self.0
            .take()
            .map(|hasher| hasher.finish())
            .ok_or_else(|| js_error("content hash already finished"))
    }
}

impl Default for ContentHasherJs {
    fn default() -> Self {
        Self::new()
    }
}

/// A folder's hash key (`kutup_crypto::drive_names`), from its first (epoch 1) key.
#[wasm_bindgen(js_name = driveFolderHashKey)]
pub fn drive_folder_hash_key(
    first_folder_key_base64: &str,
    collection_id: &str,
) -> Result<String, JsValue> {
    let key = decode_canonical_base64(first_folder_key_base64, "folder key")?;
    kutup_crypto::drive_names::folder_hash_key(&key, collection_id)
        .map(|key| STANDARD.encode(key))
        .map_err(|error| js_error(&error.to_string()))
}

/// The hash key for an account's top-level folders, from its Drive root
/// (the folder records the root's generation next to the hash).
#[wasm_bindgen(js_name = driveTopLevelHashKey)]
pub fn drive_top_level_hash_key(drive_root_base64: &str) -> Result<String, JsValue> {
    let root = kutup_crypto::account_roots::DriveRoot::from_slice(&decode_canonical_base64(
        drive_root_base64,
        "Drive root",
    )?)
    .map_err(crypto_error)?;
    kutup_crypto::drive_names::top_level_hash_key(&root)
        .map(|key| STANDARD.encode(key))
        .map_err(crypto_error)
}

/// The hash a name is kept unique by in its folder (lowercase hex).
#[wasm_bindgen(js_name = driveNameHash)]
pub fn drive_name_hash(hash_key_base64: &str, name: &str) -> Result<String, JsValue> {
    let key = decode_canonical_base64(hash_key_base64, "folder hash key")?;
    kutup_crypto::drive_names::name_hash(&key, name).map_err(|error| js_error(&error.to_string()))
}

/// The hash a file's content is recognised by in its folder, from the
/// SHA-256 of its plaintext (base64, as `ContentHasher` gives it).
#[wasm_bindgen(js_name = driveContentHash)]
pub fn drive_content_hash(
    hash_key_base64: &str,
    content_sha256_base64: &str,
) -> Result<String, JsValue> {
    let key = decode_canonical_base64(hash_key_base64, "folder hash key")?;
    let digest = decode_canonical_base64(content_sha256_base64, "content digest")?;
    kutup_crypto::drive_names::content_hash(&key, &digest)
        .map_err(|error| js_error(&error.to_string()))
}

/// The form two names are compared in (case and composition aside).
#[wasm_bindgen(js_name = driveCanonicalName)]
pub fn drive_canonical_name(name: &str) -> String {
    kutup_crypto::drive_names::canonical_name(name)
}

/// Seal the library (JSON `{v, favourites, archived, hidden, …}`, put in
/// canonical order here) as revision `revision` of the record `record_id`
/// (the `photosLibrary` scope, a random id), an account record of the
/// account bound by `binding` under its current master key. Returns the
/// envelope (base64).
#[wasm_bindgen(js_name = sealPhotosLibrary)]
pub fn seal_photos_library(
    library_json: &str,
    master_keys_base64: &str,
    binding: &str,
    record_id: &str,
    revision: f64,
) -> Result<String, JsValue> {
    use kutup_crypto::photos_library;
    let library: photos_library::PhotosLibraryV1 =
        serde_json::from_str(library_json).map_err(|_| js_error("Photos library is not valid"))?;
    let library = library
        .canonicalize()
        .map_err(|error| js_error(&error.to_string()))?;
    let plaintext =
        photos_library::encode_library(&library).map_err(|error| js_error(&error.to_string()))?;
    let keys = master_keys_of(master_keys_base64)?;
    let id = random_record_id(RecordScope::PhotosLibrary, record_id)?;
    let envelope = photos_library::seal(
        &plaintext,
        keys.current(),
        keys.generation(),
        binding,
        &id,
        whole_number(revision, "revision")?,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(envelope))
}

/// Open the library record `record_id` of the account bound by `binding`:
/// `{ plaintext (the library's JSON text), revision }`.
#[wasm_bindgen(js_name = openPhotosLibrary)]
pub fn open_photos_library(
    envelope_base64: &str,
    master_keys_base64: &str,
    binding: &str,
    record_id: &str,
) -> Result<JsValue, JsValue> {
    use kutup_crypto::photos_library;
    let envelope =
        account_record::decode_record_b64(envelope_base64, AccountRecordPurpose::PhotosLibrary)
            .map_err(|error| js_error(&error.to_string()))?;
    let keys = master_keys_of(master_keys_base64)?;
    let master = keys
        .key_for(&envelope)
        .map_err(|error| js_error(&error.to_string()))?;
    let id = random_record_id(RecordScope::PhotosLibrary, record_id)?;
    let (plaintext, revision) = photos_library::open(&envelope, master, binding, &id)
        .map_err(|error| js_error(&error.to_string()))?;
    let library =
        photos_library::decode_library(&plaintext).map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&OpenedRecordView {
        plaintext: serde_json::to_string(&library).map_err(|_| js_error("encode library"))?,
        revision: revision as f64,
    })
    .map_err(|_| js_error("encode opened library"))
}

fn album_record_context(
    epoch: u32,
    revision: f64,
    album_id: &str,
    owner_id: &str,
) -> Result<DriveEnvelopeContextV1, JsValue> {
    DriveEnvelopeContextV1::new(
        DriveEnvelopePurpose::AlbumRecord,
        epoch,
        whole_number(revision, "revision")?,
        album_id,
        owner_id,
    )
    .map_err(|error| js_error(&error.to_string()))
}

/// Seal an album's record (JSON `{v, coverFileId?, order, …}`) as revision
/// `revision` under the album's key of `epoch` (docs/plans/
/// photos-tags-album-details.md). Returns the envelope (base64).
#[wasm_bindgen(js_name = sealAlbumRecord)]
pub fn seal_album_record(
    record_json: &str,
    album_key_base64: &str,
    epoch: u32,
    revision: f64,
    album_id: &str,
    owner_id: &str,
) -> Result<String, JsValue> {
    use kutup_crypto::album_record;
    let record: album_record::AlbumRecordV1 =
        serde_json::from_str(record_json).map_err(|_| js_error("album record is not valid"))?;
    let plaintext =
        album_record::encode_album_record(&record).map_err(|error| js_error(&error.to_string()))?;
    let key = zeroize::Zeroizing::new(decode_canonical_base64(album_key_base64, "album key")?);
    let envelope = drive_envelope::seal(
        &plaintext,
        &key,
        album_record_context(epoch, revision, album_id, owner_id)?,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(envelope))
}

/// Open an album's record sealed at `epoch` and `revision`: its JSON text,
/// with any fields a newer writer added.
#[wasm_bindgen(js_name = openAlbumRecord)]
pub fn open_album_record(
    envelope_base64: &str,
    album_key_base64: &str,
    epoch: u32,
    revision: f64,
    album_id: &str,
    owner_id: &str,
) -> Result<String, JsValue> {
    use kutup_crypto::album_record;
    let envelope = decode_canonical_base64(envelope_base64, "envelope")?;
    let key = zeroize::Zeroizing::new(decode_canonical_base64(album_key_base64, "album key")?);
    let plaintext = drive_envelope::open(
        &envelope,
        &key,
        album_record_context(epoch, revision, album_id, owner_id)?,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    let record = album_record::decode_album_record(&plaintext)
        .map_err(|error| js_error(&error.to_string()))?;
    serde_json::to_string(&record).map_err(|_| js_error("encode album record"))
}

// --- mail address keys (docs/plans/mail-address-keys.md) ---------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MailAddressKeyView {
    /// Binary OpenPGP public key, base64.
    public_key: String,
    /// The secret key sealed under the master key, base64. The secret key
    /// itself never leaves WASM.
    envelope: String,
    fingerprint: String,
    sha256_fingerprint: String,
}

/// A 32-byte key from canonical base64, wiped when dropped (as is the decoded
/// copy).
/// The identity root a page passes (canonical base64 of 32 bytes): every
/// export that signs or seals as the account takes it, never the master key
/// (docs/plans/identity-root.md).
fn identity_root_32(identity_root_base64: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, JsValue> {
    let bytes = decode_canonical_base64(identity_root_base64, "identity root")?;
    let root: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| js_error("identity root must be 32 bytes"))?;
    Ok(zeroize::Zeroizing::new(root))
}

/// The account's object-id key a page passes (canonical base64 of 32 bytes).
fn object_id_key_of(
    object_id_key_base64: &str,
) -> Result<kutup_crypto::account_roots::ObjectIdKey, JsValue> {
    kutup_crypto::account_roots::ObjectIdKey::from_slice(&decode_canonical_base64(
        object_id_key_base64,
        "object-id key",
    )?)
    .map_err(|error| js_error(&error.to_string()))
}

fn identity_root_of(bytes: &[u8]) -> Result<kutup_crypto::account_roots::IdentityRoot, JsValue> {
    kutup_crypto::account_roots::IdentityRoot::from_slice(bytes)
        .map_err(|error| js_error(&error.to_string()))
}

/// The account's master keys as a page passes them: base64 of
/// `MasterKeys::encode` (`session.masterKeys`), the current key and every
/// older one (docs/plans/mk-rotation-exercise.md). Records are sealed under
/// the current one and opened under the one their header names.
fn master_keys_of(
    master_keys_base64: &str,
) -> Result<kutup_crypto::master_keys::MasterKeys, JsValue> {
    let decoded =
        zeroize::Zeroizing::new(decode_canonical_base64(master_keys_base64, "master keys")?);
    kutup_crypto::master_keys::MasterKeys::decode(&decoded)
        .map_err(|error| js_error(&error.to_string()))
}

fn master_key_32(master_key_base64: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, JsValue> {
    let decoded =
        zeroize::Zeroizing::new(decode_canonical_base64(master_key_base64, "master key")?);
    let key: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| js_error("master key must be 32 bytes"))?;
    Ok(zeroize::Zeroizing::new(key))
}

/// Generates an address key and seals its secret part under the account's
/// current master key.
#[wasm_bindgen(js_name = generateMailAddressKey)]
pub fn generate_mail_address_key(
    master_keys_base64: &str,
    binding: &str,
    address: &str,
    created_at_secs: u32,
) -> Result<JsValue, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let key = kutup_crypto::mail_key::generate_address_key(address, created_at_secs)
        .map_err(|error| js_error(&error.to_string()))?;
    let envelope = kutup_crypto::mail_key::seal_address_key(
        keys.current(),
        keys.generation(),
        binding,
        address,
        &key.secret_key,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&MailAddressKeyView {
        public_key: STANDARD.encode(&key.public_key),
        envelope: STANDARD.encode(envelope),
        fingerprint: hex::encode(key.fingerprint),
        sha256_fingerprint: hex::encode(key.sha256_fingerprint),
    })
    .map_err(|error| js_error(&format!("encode mail address key: {error}")))
}

/// An address key as an OpenPGP file locked with `passphrase` (armored),
/// to keep or to use in another OpenPGP program.
#[wasm_bindgen(js_name = exportMailAddressKey)]
pub fn export_mail_address_key(
    master_key_base64: &str,
    binding: &str,
    address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    passphrase: &str,
) -> Result<String, JsValue> {
    let secret = open_mail_secret(
        master_key_base64,
        binding,
        address,
        envelope_base64,
        fingerprint_hex,
    )?;
    kutup_crypto::mail_key::export_address_secret_key(&secret, passphrase)
        .map(|armored| armored.to_string())
        .map_err(|error| js_error(&error.to_string()))
}

/// Imports an address key from an OpenPGP secret key file (unlocked with
/// `passphrase`), sealed under the master key like a generated one. Errors
/// with `wrong passphrase` when the passphrase does not open it.
#[wasm_bindgen(js_name = importMailAddressKey)]
pub fn import_mail_address_key(
    master_keys_base64: &str,
    binding: &str,
    address: &str,
    file: &[u8],
    passphrase: &str,
) -> Result<JsValue, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let key = kutup_crypto::mail_key::import_address_secret_key(file, passphrase, address)
        .map_err(|error| match error {
            kutup_crypto::CryptoError::AuthFailed => js_error("wrong passphrase"),
            error => js_error(&error.to_string()),
        })?;
    let envelope = kutup_crypto::mail_key::seal_address_key(
        keys.current(),
        keys.generation(),
        binding,
        address,
        &key.secret_key,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&MailAddressKeyView {
        public_key: STANDARD.encode(&key.public_key),
        envelope: STANDARD.encode(envelope),
        fingerprint: hex::encode(key.fingerprint),
        sha256_fingerprint: hex::encode(key.sha256_fingerprint),
    })
    .map_err(|error| js_error(&format!("encode mail address key: {error}")))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MailPublicKeyView {
    fingerprint: String,
    sha256_fingerprint: String,
    created_at: u32,
}

/// Checks that a public key is a Kutup address key for `address`.
#[wasm_bindgen(js_name = inspectMailAddressPublicKey)]
pub fn inspect_mail_address_public_key(
    public_key_base64: &str,
    address: &str,
) -> Result<JsValue, JsValue> {
    let public_key = decode_canonical_base64(public_key_base64, "public key")?;
    let info = kutup_crypto::mail_key::inspect_address_public_key(&public_key, address)
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&MailPublicKeyView {
        fingerprint: hex::encode(info.fingerprint),
        sha256_fingerprint: hex::encode(info.sha256_fingerprint),
        created_at: info.created_at_secs,
    })
    .map_err(|error| js_error(&format!("encode public key: {error}")))
}

/// An address key's secret, opened under the master key of the generation
/// its envelope names (`master_keys_base64`: the account's set).
pub(crate) fn open_mail_secret(
    master_keys_base64: &str,
    binding: &str,
    address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let envelope = decode_canonical_base64(envelope_base64, "envelope")?;
    let fingerprint: [u8; 20] = hex::decode(fingerprint_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| js_error("fingerprint must be 40 hex digits"))?;
    let master_key = keys
        .key_for(&envelope)
        .map_err(|error| js_error(&error.to_string()))?;
    kutup_crypto::mail_key::open_address_key(&envelope, master_key, binding, address, &fingerprint)
        .map_err(|error| js_error(&error.to_string()))
}

/// A message opened with an address key (docs/plans/mail.md).
#[wasm_bindgen(js_name = OpenedMail)]
pub struct OpenedMailJs {
    data: Vec<u8>,
    signed: bool,
    verified: bool,
}

#[wasm_bindgen(js_class = OpenedMail)]
impl OpenedMailJs {
    /// The message as sent: RFC 5322 bytes.
    #[wasm_bindgen(getter)]
    pub fn data(&self) -> Vec<u8> {
        self.data.clone()
    }

    /// Whether the message carried an OpenPGP signature.
    #[wasm_bindgen(getter)]
    pub fn signed(&self) -> bool {
        self.signed
    }

    /// Whether that signature is valid for the sender key given.
    #[wasm_bindgen(getter)]
    pub fn verified(&self) -> bool {
        self.verified
    }
}

/// Opens a stored message with the address key sealed in `envelope`; the
/// secret key never leaves WASM. With `sender_public_key_base64`, checks the
/// message's signature against it.
#[wasm_bindgen(js_name = openMailMessage)]
#[allow(clippy::too_many_arguments)]
pub fn open_mail_message(
    master_key_base64: &str,
    binding: &str,
    address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    message: &[u8],
    sender_public_key_base64: Option<String>,
) -> Result<OpenedMailJs, JsValue> {
    let secret = open_mail_secret(
        master_key_base64,
        binding,
        address,
        envelope_base64,
        fingerprint_hex,
    )?;
    let sender = sender_public_key_base64
        .map(|key| decode_canonical_base64(&key, "sender public key"))
        .transpose()?;
    let opened = kutup_crypto::mail_key::decrypt(&secret, message, sender.as_deref())
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(OpenedMailJs {
        data: opened.data.to_vec(),
        signed: opened.signed,
        verified: opened.verified,
    })
}

/// A message encrypted once for several recipients and split into key
/// packets and a shared data packet.
#[wasm_bindgen(js_name = SealedMail)]
pub struct SealedMailJs {
    key_packets: Vec<String>,
    data_packet: Vec<u8>,
}

#[wasm_bindgen(js_class = SealedMail)]
impl SealedMailJs {
    /// One base64 key packet per recipient key, in the order given.
    #[wasm_bindgen(getter, js_name = keyPackets)]
    pub fn key_packets(&self) -> Vec<String> {
        self.key_packets.clone()
    }

    #[wasm_bindgen(getter, js_name = dataPacket)]
    pub fn data_packet(&self) -> Vec<u8> {
        self.data_packet.clone()
    }
}

/// Encrypts `plaintext` to every key in `recipient_public_keys` (base64,
/// include your own for your copy), signed with the address key sealed in
/// `envelope`.
#[wasm_bindgen(js_name = encryptMailMessage)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_mail_message(
    master_key_base64: &str,
    binding: &str,
    address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    recipient_public_keys: Vec<String>,
    plaintext: &[u8],
) -> Result<SealedMailJs, JsValue> {
    let secret = open_mail_secret(
        master_key_base64,
        binding,
        address,
        envelope_base64,
        fingerprint_hex,
    )?;
    let keys = recipient_public_keys
        .iter()
        .map(|key| decode_canonical_base64(key, "recipient public key"))
        .collect::<Result<Vec<_>, _>>()?;
    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    let split = kutup_crypto::mail_key::encrypt_split(&refs, &secret, plaintext)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(SealedMailJs {
        key_packets: split
            .key_packets
            .iter()
            .map(|p| STANDARD.encode(p))
            .collect(),
        data_packet: split.data_packet,
    })
}

// --- Shared mailboxes (docs/plans/mail-groups.md, G1b) ---------------------
//
// A shared mailbox has its own address key. Its secret part reaches each
// member as a share sealed to the member's account key (their Drive HPKE
// key, bound to their account id; docs/plans/account-ids.md). It is opened
// only here and never handed to JS.

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MailGroupKeyView {
    public_key: String,
    fingerprint: String,
    sha256_fingerprint: String,
    /// One share per member, in the order given.
    shares: Vec<String>,
}

/// A member to share a group key with: their account, the incarnation and
/// the Drive HPKE key their Drive key binding vouches for (checked by the
/// caller).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupMemberInput {
    account: kutup_crypto::account_ref::AccountRef,
    incarnation_id: String,
    xwing_public_key: String,
}

/// A group key as a member holds it: their share and what opens it.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupKeyHolder {
    /// The member: their account and its Drive HPKE private key (base64).
    account: kutup_crypto::account_ref::AccountRef,
    hpke_private_key: String,
    share: String,
    group_id: String,
    /// The group key's fingerprint.
    fingerprint: String,
}

fn group_fingerprint(fingerprint_hex: &str) -> Result<[u8; 20], JsValue> {
    hex::decode(fingerprint_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| js_error("group fingerprint must be 40 hex digits"))
}

fn seal_shares(
    group_secret: &[u8],
    group_id: &str,
    members: JsValue,
) -> Result<Vec<String>, JsValue> {
    let members: Vec<GroupMemberInput> = serde_wasm_bindgen::from_value(members)
        .map_err(|error| js_error(&format!("members: {error}")))?;
    members
        .iter()
        .map(|member| {
            let key = drive_xwing_key(&member.xwing_public_key, "member HPKE public key")?;
            kutup_crypto::mail_key::seal_group_key_share(
                group_secret,
                group_id,
                &kutup_crypto::mail_key::GroupShareMember {
                    account: &member.account,
                    incarnation_id: &member.incarnation_id,
                },
                &key,
            )
            .map(|share| STANDARD.encode(share))
            .map_err(|error| js_error(&error.to_string()))
        })
        .collect()
}

/// The group key's secret, opened from the caller's share with their own
/// account key.
fn open_group_secret(key: JsValue) -> Result<zeroize::Zeroizing<Vec<u8>>, JsValue> {
    let holder: GroupKeyHolder = serde_wasm_bindgen::from_value(key)
        .map_err(|error| js_error(&format!("group key: {error}")))?;
    let private_key = zeroize::Zeroizing::new(decode_canonical_base64(
        &holder.hpke_private_key,
        "HPKE private key",
    )?);
    let share = decode_canonical_base64(&holder.share, "share")?;
    kutup_crypto::mail_key::open_group_key_share(
        &share,
        &holder.group_id,
        &group_fingerprint(&holder.fingerprint)?,
        &holder.account,
        &private_key,
    )
    .map_err(|error| js_error(&error.to_string()))
}

/// Makes a shared mailbox's key for `group_address` (the group `group_id`),
/// with a share for each member.
#[wasm_bindgen(js_name = generateMailGroupKey)]
pub fn generate_mail_group_key(
    group_address: &str,
    group_id: &str,
    created_at_secs: u32,
    members: JsValue,
) -> Result<JsValue, JsValue> {
    let key = kutup_crypto::mail_key::generate_address_key(group_address, created_at_secs)
        .map_err(|error| js_error(&error.to_string()))?;
    let shares = seal_shares(&key.secret_key, group_id, members)?;
    serde_wasm_bindgen::to_value(&MailGroupKeyView {
        public_key: STANDARD.encode(&key.public_key),
        fingerprint: hex::encode(key.fingerprint),
        sha256_fingerprint: hex::encode(key.sha256_fingerprint),
        shares,
    })
    .map_err(|error| js_error(&format!("encode group key: {error}")))
}

/// Shares a group key the caller holds with more members (one share per
/// member, in order).
#[wasm_bindgen(js_name = reshareMailGroupKey)]
pub fn reshare_mail_group_key(key: JsValue, members: JsValue) -> Result<Vec<String>, JsValue> {
    let holder: GroupKeyHolder = serde_wasm_bindgen::from_value(key.clone())
        .map_err(|error| js_error(&format!("group key: {error}")))?;
    let secret = open_group_secret(key)?;
    seal_shares(&secret, &holder.group_id, members)
}

/// Opens a message of a shared mailbox with the group key, checking its
/// signature with `sender_public_key_base64` when given.
#[wasm_bindgen(js_name = openMailGroupMessage)]
#[allow(clippy::too_many_arguments)]
pub fn open_mail_group_message(
    key: JsValue,
    message: &[u8],
    sender_public_key_base64: Option<String>,
) -> Result<OpenedMailJs, JsValue> {
    let secret = open_group_secret(key)?;
    let sender = sender_public_key_base64
        .map(|key| decode_canonical_base64(&key, "sender public key"))
        .transpose()?;
    let opened = kutup_crypto::mail_key::decrypt(&secret, message, sender.as_deref())
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(OpenedMailJs {
        data: opened.data.to_vec(),
        signed: opened.signed,
        verified: opened.verified,
    })
}

/// [`encrypt_mail_message`] signed by a shared mailbox's key: a member
/// writing as the group.
fn decode_keys(recipient_public_keys: &[String]) -> Result<Vec<Vec<u8>>, JsValue> {
    recipient_public_keys
        .iter()
        .map(|key| decode_canonical_base64(key, "recipient public key"))
        .collect()
}

/// [`encrypt_mail_message`] without a signature, for a message whose sender
/// turned Sign off (docs/plans/mail-encrypt-sign.md). Needs no key.
#[wasm_bindgen(js_name = encryptMailMessageUnsigned)]
pub fn encrypt_mail_message_unsigned(
    recipient_public_keys: Vec<String>,
    plaintext: &[u8],
) -> Result<SealedMailJs, JsValue> {
    let keys = decode_keys(&recipient_public_keys)?;
    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    let split = kutup_crypto::mail_key::encrypt_split_unsigned(&refs, plaintext)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(SealedMailJs {
        key_packets: split
            .key_packets
            .iter()
            .map(|p| STANDARD.encode(p))
            .collect(),
        data_packet: split.data_packet,
    })
}

/// An armored PGP message to outside keys without a signature (Sign off).
#[wasm_bindgen(js_name = encryptMailPgpUnsigned)]
pub fn encrypt_mail_pgp_unsigned(
    recipient_public_keys: Vec<String>,
    plaintext: &[u8],
) -> Result<String, JsValue> {
    let keys = decode_keys(&recipient_public_keys)?;
    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    kutup_crypto::mail_key::encrypt_armored(&refs, None, plaintext, now_secs())
        .map_err(|error| js_error(&error.to_string()))
}

/// A detached, armored signature over a MIME part with the address key, for
/// a signed but unencrypted message (RFC 3156 `multipart/signed`).
#[wasm_bindgen(js_name = signMailDetached)]
pub fn sign_mail_detached(
    master_key_base64: &str,
    binding: &str,
    address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    content: &[u8],
) -> Result<String, JsValue> {
    let secret = open_mail_secret(
        master_key_base64,
        binding,
        address,
        envelope_base64,
        fingerprint_hex,
    )?;
    kutup_crypto::mail_key::sign_detached(&secret, content)
        .map_err(|error| js_error(&error.to_string()))
}

/// A cleartext signature of `text` with the address key: the body of an
/// Inline PGP message that is signed but not encrypted.
#[wasm_bindgen(js_name = signMailCleartext)]
pub fn sign_mail_cleartext(
    master_key_base64: &str,
    binding: &str,
    address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    text: &str,
) -> Result<String, JsValue> {
    let secret = open_mail_secret(
        master_key_base64,
        binding,
        address,
        envelope_base64,
        fingerprint_hex,
    )?;
    kutup_crypto::mail_key::sign_cleartext(&secret, text)
        .map_err(|error| js_error(&error.to_string()))
}

/// [`sign_mail_cleartext`] with a shared mailbox's key.
#[wasm_bindgen(js_name = signMailCleartextAsGroup)]
#[allow(clippy::too_many_arguments)]
pub fn sign_mail_cleartext_as_group(key: JsValue, text: &str) -> Result<String, JsValue> {
    let secret = open_group_secret(key)?;
    kutup_crypto::mail_key::sign_cleartext(&secret, text)
        .map_err(|error| js_error(&error.to_string()))
}

/// [`sign_mail_detached`] with a shared mailbox's key.
#[wasm_bindgen(js_name = signMailDetachedAsGroup)]
#[allow(clippy::too_many_arguments)]
pub fn sign_mail_detached_as_group(key: JsValue, content: &[u8]) -> Result<String, JsValue> {
    let secret = open_group_secret(key)?;
    kutup_crypto::mail_key::sign_detached(&secret, content)
        .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen(js_name = encryptMailMessageAsGroup)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_mail_message_as_group(
    key: JsValue,
    recipient_public_keys: Vec<String>,
    plaintext: &[u8],
) -> Result<SealedMailJs, JsValue> {
    let secret = open_group_secret(key)?;
    let keys = recipient_public_keys
        .iter()
        .map(|key| decode_canonical_base64(key, "recipient public key"))
        .collect::<Result<Vec<_>, _>>()?;
    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    let split = kutup_crypto::mail_key::encrypt_split(&refs, &secret, plaintext)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(SealedMailJs {
        key_packets: split
            .key_packets
            .iter()
            .map(|p| STANDARD.encode(p))
            .collect(),
        data_packet: split.data_packet,
    })
}

/// [`encrypt_mail_pgp`] signed by a shared mailbox's key.
#[wasm_bindgen(js_name = encryptMailPgpAsGroup)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_mail_pgp_as_group(
    key: JsValue,
    recipient_public_keys: Vec<String>,
    plaintext: &[u8],
) -> Result<String, JsValue> {
    let secret = open_group_secret(key)?;
    let keys = recipient_public_keys
        .iter()
        .map(|key| decode_canonical_base64(key, "recipient public key"))
        .collect::<Result<Vec<_>, _>>()?;
    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    kutup_crypto::mail_key::encrypt_armored_signed(&refs, &secret, plaintext, now_secs())
        .map_err(|error| js_error(&error.to_string()))
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = Date, js_name = now)]
    fn date_now() -> f64;
}

/// The browser's clock, for key expiry checks.
fn now_secs() -> u64 {
    (date_now() / 1000.0) as u64
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExternalMailKeyView {
    /// The key, binary, base64.
    public_key: String,
    fingerprint: String,
    created_at: u32,
}

/// Checks an outside correspondent's key for `address` (docs/plans/mail.md,
/// C3): self-signed, not revoked or expired, a user ID for the address and
/// an encryption subkey. Armored or binary (base64) in.
#[wasm_bindgen(js_name = inspectExternalMailKey)]
pub fn inspect_external_mail_key(public_key: &[u8], address: &str) -> Result<JsValue, JsValue> {
    let info = kutup_crypto::mail_key::inspect_external_public_key(public_key, address, now_secs())
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&ExternalMailKeyView {
        public_key: STANDARD.encode(&info.public_key),
        fingerprint: info.fingerprint,
        created_at: info.created_at_secs,
    })
    .map_err(|error| js_error(&format!("encode key: {error}")))
}

/// An outside key as it is, unchecked (a contact's pinned key, perhaps
/// expired): binary base64, fingerprint and creation time.
#[wasm_bindgen(js_name = describeExternalMailKey)]
pub fn describe_external_mail_key(public_key: &[u8]) -> Result<JsValue, JsValue> {
    let info = kutup_crypto::mail_key::describe_external_public_key(public_key)
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&ExternalMailKeyView {
        public_key: STANDARD.encode(&info.public_key),
        fingerprint: info.fingerprint,
        created_at: info.created_at_secs,
    })
    .map_err(|error| js_error(&format!("encode key: {error}")))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExternalMailKeyDetailsView {
    public_key: String,
    fingerprint: String,
    created_at: u32,
    expires_at: Option<u64>,
    algorithm: String,
    /// `usable`, `expired`, `revoked`, `otherAddress` or `cannotEncrypt`.
    state: &'static str,
}

/// An outside key as a contact's key table lists it (Proton's
/// `ContactKeysTable`): type, expiry, and where it stands for `address`
/// now; an expired or revoked key is described, not refused.
#[wasm_bindgen(js_name = describeExternalMailKeyDetails)]
pub fn describe_external_mail_key_details(
    public_key: &[u8],
    address: &str,
) -> Result<JsValue, JsValue> {
    let details =
        kutup_crypto::mail_key::describe_external_key_details(public_key, address, now_secs())
            .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&ExternalMailKeyDetailsView {
        public_key: STANDARD.encode(&details.info.public_key),
        fingerprint: details.info.fingerprint,
        created_at: details.info.created_at_secs,
        expires_at: details.expires_at_secs,
        algorithm: details.algorithm,
        state: details.state.as_str(),
    })
    .map_err(|error| js_error(&format!("encode key: {error}")))
}

/// Encrypts `plaintext` to outside keys and the sender's own (base64),
/// signed inside with the address key sealed in `envelope`: the armored
/// message for a PGP/MIME `multipart/encrypted` part.
#[wasm_bindgen(js_name = encryptMailPgp)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_mail_pgp(
    master_key_base64: &str,
    binding: &str,
    address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    recipient_public_keys: Vec<String>,
    plaintext: &[u8],
) -> Result<String, JsValue> {
    let secret = open_mail_secret(
        master_key_base64,
        binding,
        address,
        envelope_base64,
        fingerprint_hex,
    )?;
    let keys = recipient_public_keys
        .iter()
        .map(|key| decode_canonical_base64(key, "recipient public key"))
        .collect::<Result<Vec<_>, _>>()?;
    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    kutup_crypto::mail_key::encrypt_armored_signed(&refs, &secret, plaintext, now_secs())
        .map_err(|error| js_error(&error.to_string()))
}

/// Whether a `multipart/signed` signature (armored or binary) signs
/// `content` with `signer_public_key` (base64).
#[wasm_bindgen(js_name = verifyMailDetachedSignature)]
pub fn verify_mail_detached_signature(
    signature: &[u8],
    content: &[u8],
    signer_public_key_base64: &str,
) -> Result<bool, JsValue> {
    let signer = decode_canonical_base64(signer_public_key_base64, "signer public key")?;
    kutup_crypto::mail_key::verify_detached(signature, content, &signer)
        .map_err(|error| js_error(&error.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CleartextView {
    text: String,
    verified: bool,
}

/// A cleartext-signed message's text, and whether it verifies against the
/// signer's key (base64) when given.
#[wasm_bindgen(js_name = verifyMailCleartext)]
pub fn verify_mail_cleartext(
    message: &str,
    signer_public_key_base64: Option<String>,
) -> Result<JsValue, JsValue> {
    let signer = signer_public_key_base64
        .map(|key| decode_canonical_base64(&key, "signer public key"))
        .transpose()?;
    let (text, verified) = kutup_crypto::mail_key::verify_cleartext(message, signer.as_deref())
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&CleartextView { text, verified })
        .map_err(|error| js_error(&format!("encode cleartext: {error}")))
}

/// An ASCII-armored public key, for "Download public key".
#[wasm_bindgen(js_name = armorMailPublicKey)]
pub fn armor_mail_public_key(public_key_base64: &str) -> Result<String, JsValue> {
    let public_key = decode_canonical_base64(public_key_base64, "public key")?;
    kutup_crypto::mail_key::armor_public_key(&public_key)
        .map_err(|error| js_error(&error.to_string()))
}

#[derive(serde::Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct MailKeyEntryView {
    /// The OpenPGP key version (4 when absent): a list keeps entries of
    /// versions this reader doesn't use (docs/plans/format-evolution.md).
    #[serde(default = "v4_key")]
    key_version: u8,
    fingerprint: String,
    sha256_fingerprint: String,
    primary: bool,
    flags: u32,
}

#[derive(serde::Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct MailKeyListInput {
    address: String,
    sequence: u64,
    #[serde(default)]
    previous_hash: Option<String>,
    issued_at: String,
    keys: Vec<MailKeyEntryView>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignedMailKeyListView {
    data: String,
    signature: String,
    hash: String,
    address: String,
    sequence: u64,
    previous_hash: Option<String>,
    issued_at: String,
    keys: Vec<MailKeyEntryView>,
}

fn hex_array<const N: usize>(value: &str, field: &str) -> Result<[u8; N], JsValue> {
    let decoded =
        hex::decode(value).map_err(|_| js_error(&format!("{field} must be lowercase hex")))?;
    if hex::encode(&decoded) != value {
        return Err(js_error(&format!("{field} must be lowercase hex")));
    }
    decoded
        .try_into()
        .map_err(|_| js_error(&format!("{field} has the wrong length")))
}

fn v4_key() -> u8 {
    kutup_crypto::mail_key::KEY_VERSION_V4
}

fn signed_list_view(signed: &kutup_crypto::mail_key::SignedMailKeyListV1) -> SignedMailKeyListView {
    let list = &signed.list;
    SignedMailKeyListView {
        data: STANDARD.encode(&signed.data),
        signature: STANDARD.encode(signed.signature),
        hash: hex::encode(signed.hash()),
        address: list.address.clone(),
        sequence: list.sequence,
        previous_hash: list.previous_hash.map(hex::encode),
        issued_at: list.issued_at.clone(),
        keys: list
            .keys
            .iter()
            .map(|key| MailKeyEntryView {
                key_version: key.key_version,
                fingerprint: hex::encode(&key.fingerprint),
                sha256_fingerprint: hex::encode(key.sha256_fingerprint),
                primary: key.primary,
                flags: key.flags,
            })
            .collect(),
    }
}

/// The list `input` describes, under the signer (an account authority, or a
/// shared mailbox's signing key) `authority_public`: its authority key id and
/// incarnation id are derived from it.
fn mail_key_list(
    input: MailKeyListInput,
    authority_public: &[u8; 32],
) -> Result<kutup_crypto::mail_key::MailKeyListV1, JsValue> {
    let mut keys = Vec::with_capacity(input.keys.len());
    for key in &input.keys {
        let fingerprint = hex::decode(&key.fingerprint)
            .ok()
            .filter(|bytes| hex::encode(bytes) == key.fingerprint)
            .ok_or_else(|| js_error("fingerprint must be lowercase hex"))?;
        keys.push(kutup_crypto::mail_key::MailKeyEntryV1 {
            key_version: key.key_version,
            fingerprint,
            sha256_fingerprint: hex_array(&key.sha256_fingerprint, "sha256Fingerprint")?,
            primary: key.primary,
            flags: key.flags,
        });
    }
    Ok(kutup_crypto::mail_key::MailKeyListV1 {
        incarnation_id: hex_array(
            &kutup_crypto::identity::incarnation_id_from_authority_public(authority_public),
            "incarnation",
        )?,
        authority_key_id: hex_array(
            &kutup_crypto::identity::authority_key_id_from_public(authority_public),
            "authority key id",
        )?,
        address: input.address,
        sequence: input.sequence,
        previous_hash: match &input.previous_hash {
            Some(hash) => Some(hex_array(hash, "previousHash")?),
            None => None,
        },
        issued_at: input.issued_at,
        keys,
    })
}

/// Signs an address's key list with the account authority derived from the
/// master key; the authority and incarnation ids are filled in here.
#[wasm_bindgen(js_name = signMailKeyList)]
pub fn sign_mail_key_list(identity_root_base64: &str, list: JsValue) -> Result<JsValue, JsValue> {
    let identity_root = identity_root_32(identity_root_base64)?;
    let input: MailKeyListInput = serde_wasm_bindgen::from_value(list)
        .map_err(|error| js_error(&format!("key list: {error}")))?;
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    let list = mail_key_list(input, &identity.authority_public_key())?;
    let signed = list
        .sign(identity.authority_signing_key())
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&signed_list_view(&signed))
        .map_err(|error| js_error(&format!("encode key list: {error}")))
}

/// Verifies a signed key list against the account authority (from the
/// account's verified manifest) and, when given, that it directly follows
/// `previous`.
#[wasm_bindgen(js_name = verifyMailKeyList)]
pub fn verify_mail_key_list(
    data_base64: &str,
    signature_base64: &str,
    authority_public_key_base64: &str,
    previous_data_base64: Option<String>,
    previous_signature_base64: Option<String>,
) -> Result<JsValue, JsValue> {
    use kutup_crypto::mail_key::SignedMailKeyListV1;
    let authority: [u8; 32] =
        decode_canonical_base64(authority_public_key_base64, "authority key")?
            .try_into()
            .map_err(|_| js_error("authority key must be 32 bytes"))?;
    let verify = |data: &str, signature: &str| -> Result<SignedMailKeyListV1, JsValue> {
        SignedMailKeyListV1::verify(
            &decode_canonical_base64(data, "key list")?,
            &decode_canonical_base64(signature, "key list signature")?,
            &authority,
        )
        .map_err(|error| js_error(&error.to_string()))
    };
    let signed = verify(data_base64, signature_base64)?;
    match (previous_data_base64, previous_signature_base64) {
        (Some(data), Some(signature)) => verify(&data, &signature)?
            .check_successor(&signed)
            .map_err(|error| js_error(&error.to_string()))?,
        (None, None) => {}
        _ => return Err(js_error("previous key list needs both data and signature")),
    }
    serde_wasm_bindgen::to_value(&signed_list_view(&signed))
        .map_err(|error| js_error(&format!("encode key list: {error}")))
}

/// A shared mailbox's key list, as its chain carries it.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupChainListInput {
    data: String,
    signature: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct GroupKeyChainViewJs {
    first_signer: String,
    signer: String,
    signers: Vec<String>,
    sequence: u64,
    /// Each list's hash (hex), list 1's first.
    digests: Vec<String>,
    /// The newest list, as `verifyMailKeyList` shows one.
    newest: SignedMailKeyListView,
}

/// Verifies a shared mailbox's whole key-list chain
/// (`kutup_crypto::mail_group::verify_group_key_chain`): `firstSigner` and
/// the signers as base64, `lists` as `[{ data, signature }]` (base64),
/// `handovers` as base64 bytes.
#[wasm_bindgen(js_name = verifyMailGroupKeyChain)]
pub fn verify_mail_group_key_chain(
    group_id: &str,
    first_signer_base64: &str,
    lists: JsValue,
    handovers: Vec<String>,
) -> Result<JsValue, JsValue> {
    use kutup_crypto::mail_group::{verify_group_key_chain, GroupSignerHandoverV1};
    let first = public_key_32(first_signer_base64, "first signer")?;
    let lists: Vec<GroupChainListInput> = serde_wasm_bindgen::from_value(lists)
        .map_err(|error| js_error(&format!("key lists: {error}")))?;
    let decoded = lists
        .iter()
        .map(|list| {
            Ok((
                decode_canonical_base64(&list.data, "key list")?,
                decode_canonical_base64(&list.signature, "key list signature")?,
            ))
        })
        .collect::<Result<Vec<_>, JsValue>>()?;
    let pairs: Vec<(&[u8], &[u8])> = decoded
        .iter()
        .map(|(data, signature)| (data.as_slice(), signature.as_slice()))
        .collect();
    let handovers = handovers
        .iter()
        .map(|handover| {
            GroupSignerHandoverV1::decode(&decode_canonical_base64(handover, "handover")?)
                .map_err(|error| js_error(&error.to_string()))
        })
        .collect::<Result<Vec<_>, JsValue>>()?;
    let view = verify_group_key_chain(group_id, &first, &pairs, &handovers)
        .map_err(|error| js_error(&error.to_string()))?;
    let (data, signature) = decoded.last().expect("verified: one list at least");
    let newest = kutup_crypto::mail_key::SignedMailKeyListV1::verify(data, signature, &view.signer)
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&GroupKeyChainViewJs {
        first_signer: STANDARD.encode(view.first_signer),
        signer: STANDARD.encode(view.signer),
        signers: view
            .signers
            .iter()
            .map(|signer| STANDARD.encode(signer))
            .collect(),
        sequence: view.sequence,
        digests: view.digests.iter().map(hex::encode).collect(),
        newest: signed_list_view(&newest),
    })
    .map_err(|error| js_error(&format!("encode key chain: {error}")))
}

/// A shared mailbox's signing key as an owner or manager holds it: their
/// share of its seed and what opens it.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupSignerHolder {
    account: kutup_crypto::account_ref::AccountRef,
    hpke_private_key: String,
    group_id: String,
    /// The signer in force (base64) and the holder's share of its seed.
    signer: String,
    signing_share: String,
}

fn open_signer(
    holder: GroupSignerHolder,
) -> Result<(kutup_crypto::mail_group::GroupSigningKey, String), JsValue> {
    let private_key = zeroize::Zeroizing::new(decode_canonical_base64(
        &holder.hpke_private_key,
        "HPKE private key",
    )?);
    let key = kutup_crypto::mail_group::open_group_signing_share(
        &decode_canonical_base64(&holder.signing_share, "signing share")?,
        &holder.group_id,
        &public_key_32(&holder.signer, "signer")?,
        &holder.account,
        &private_key,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok((key, holder.group_id))
}

/// Signs a shared mailbox's next key list with its signer in force, opened
/// from the caller's share (never handed to JS).
#[wasm_bindgen(js_name = signMailGroupKeyList)]
pub fn sign_mail_group_key_list(holder: JsValue, list: JsValue) -> Result<JsValue, JsValue> {
    let holder: GroupSignerHolder = serde_wasm_bindgen::from_value(holder)
        .map_err(|error| js_error(&format!("signer: {error}")))?;
    let input: MailKeyListInput = serde_wasm_bindgen::from_value(list)
        .map_err(|error| js_error(&format!("key list: {error}")))?;
    let (signer, _) = open_signer(holder)?;
    let signed = mail_key_list(input, &signer.public_key)?
        .sign(&signer.signing_key())
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&signed_list_view(&signed))
        .map_err(|error| js_error(&format!("encode key list: {error}")))
}

/// The signer in force's seed, opened from the caller's share, sealed to
/// more owners and managers (one share each, in order).
#[wasm_bindgen(js_name = reshareMailGroupSigner)]
pub fn reshare_mail_group_signer(
    holder: JsValue,
    members: JsValue,
) -> Result<Vec<String>, JsValue> {
    let holder: GroupSignerHolder = serde_wasm_bindgen::from_value(holder)
        .map_err(|error| js_error(&format!("signer: {error}")))?;
    let members: Vec<GroupMemberInput> = serde_wasm_bindgen::from_value(members)
        .map_err(|error| js_error(&format!("members: {error}")))?;
    let (signer, group_id) = open_signer(holder)?;
    members
        .iter()
        .map(|member| {
            let key = drive_xwing_key(&member.xwing_public_key, "member HPKE public key")?;
            kutup_crypto::mail_group::seal_group_signing_share(
                &signer,
                &group_id,
                &kutup_crypto::mail_key::GroupShareMember {
                    account: &member.account,
                    incarnation_id: &member.incarnation_id,
                },
                &key,
            )
            .map(|share| STANDARD.encode(share))
            .map_err(|error| js_error(&error.to_string()))
        })
        .collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NewGroupSignerView {
    public_key: String,
    /// One per member given (the owners and managers), in order.
    shares: Vec<String>,
    /// The first list it signs.
    key_list: SignedMailKeyListView,
    /// From the signer in force, when there is one (base64
    /// `GroupSignerHandoverV1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    handover: Option<String>,
}

/// A new signing key for the shared mailbox `group_id`: its seed sealed to
/// each of `members` (the owners and managers), the list `list` signed with
/// it and, when `outgoing` (the caller's hold of the signer in force) is
/// given, that signer's handover to it, linked to `previous_list_hash` (hex).
/// The seed never leaves here: the owners and managers have it through their
/// shares.
#[wasm_bindgen(js_name = newMailGroupSigner)]
pub fn new_mail_group_signer(
    group_id: &str,
    members: JsValue,
    list: JsValue,
    outgoing: JsValue,
    previous_list_hash: Option<String>,
) -> Result<JsValue, JsValue> {
    use kutup_crypto::mail_group::{
        seal_group_signing_share, GroupSignerHandoverV1, GroupSigningKey,
    };
    let members: Vec<GroupMemberInput> = serde_wasm_bindgen::from_value(members)
        .map_err(|error| js_error(&format!("members: {error}")))?;
    let input: MailKeyListInput = serde_wasm_bindgen::from_value(list)
        .map_err(|error| js_error(&format!("key list: {error}")))?;
    let sequence = input.sequence;
    let signer = GroupSigningKey::generate();
    let shares = members
        .iter()
        .map(|member| {
            let key = drive_xwing_key(&member.xwing_public_key, "member HPKE public key")?;
            seal_group_signing_share(
                &signer,
                group_id,
                &kutup_crypto::mail_key::GroupShareMember {
                    account: &member.account,
                    incarnation_id: &member.incarnation_id,
                },
                &key,
            )
            .map(|share| STANDARD.encode(share))
            .map_err(|error| js_error(&error.to_string()))
        })
        .collect::<Result<Vec<_>, JsValue>>()?;
    let handover = if outgoing.is_undefined() || outgoing.is_null() {
        None
    } else {
        let holder: GroupSignerHolder = serde_wasm_bindgen::from_value(outgoing)
            .map_err(|error| js_error(&format!("outgoing signer: {error}")))?;
        if holder.group_id != group_id {
            return Err(js_error("the outgoing signer is another group's"));
        }
        let (old, _) = open_signer(holder)?;
        let previous = hex_array(
            previous_list_hash
                .as_deref()
                .ok_or_else(|| js_error("a handover needs the previous list's hash"))?,
            "previousListHash",
        )?;
        Some(
            GroupSignerHandoverV1::sign(&old, group_id, sequence, &previous, &signer.public_key)
                .map_err(|error| js_error(&error.to_string()))?,
        )
    };
    let signed = mail_key_list(input, &signer.public_key)?
        .sign(&signer.signing_key())
        .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&NewGroupSignerView {
        public_key: STANDARD.encode(signer.public_key),
        shares,
        key_list: signed_list_view(&signed),
        handover: handover.map(|handover| STANDARD.encode(handover.encode())),
    })
    .map_err(|error| js_error(&format!("encode signer: {error}")))
}

// --- Drive identity (docs/plans/drive-identity-pins.md) ------------------------

fn public_key_32(value: &str, what: &str) -> Result<[u8; 32], JsValue> {
    decode_canonical_base64(value, what)?
        .try_into()
        .map_err(|_| js_error(&format!("{what} must be 32 bytes")))
}

/// A Drive HPKE public key: X-Wing's 1216 bytes (identity suite 2,
/// docs/plans/pq-shares.md).
fn drive_xwing_key(
    value: &str,
    what: &str,
) -> Result<[u8; kutup_crypto::hpke_xwing::PUBLIC_KEY_LEN], JsValue> {
    decode_canonical_base64(value, what)?
        .try_into()
        .map_err(|_| {
            js_error(&format!(
                "{what} must be {} bytes",
                kutup_crypto::hpke_xwing::PUBLIC_KEY_LEN
            ))
        })
}

/// The account's Drive key binding at `binding_epoch` (1 for a first one):
/// its authority vouching for its Drive keys as `account`'s
/// (`{ server, accountId }`).
#[wasm_bindgen(js_name = signDriveKeyBinding)]
pub fn sign_drive_key_binding(
    identity_root_base64: &str,
    account: JsValue,
    binding_epoch: u32,
) -> Result<String, JsValue> {
    let identity_root = identity_root_32(identity_root_base64)?;
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    let signature = kutup_crypto::drive_key_binding::sign(
        &identity,
        &account_arg(account, "account account")?,
        binding_epoch,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(signature))
}

/// Whether `authority` vouches for these Drive keys of `account`
/// (`{ server, accountId }`) at `binding_epoch`. A caller that saw a higher
/// epoch for this account before refuses this one itself.
#[wasm_bindgen(js_name = verifyDriveKeyBinding)]
pub fn verify_drive_key_binding(
    account: JsValue,
    authority_public_key_base64: &str,
    drive_xwing_public_key_base64: &str,
    drive_signing_public_key_base64: &str,
    binding_base64: &str,
    binding_epoch: u32,
) -> bool {
    let check = || -> Result<(), JsValue> {
        let signature = decode_canonical_base64(binding_base64, "binding")?;
        kutup_crypto::drive_key_binding::verify(
            &account_arg(account, "account account")?,
            &public_key_32(authority_public_key_base64, "authority key")?,
            binding_epoch,
            &drive_xwing_key(drive_xwing_public_key_base64, "Drive HPKE key")?,
            &public_key_32(drive_signing_public_key_base64, "Drive signing key")?,
            &signature,
        )
        .map_err(|error| js_error(&error.to_string()))
    };
    check().is_ok()
}

/// The incarnation id an authority key stands for.
#[wasm_bindgen(js_name = incarnationIdOfAuthority)]
pub fn incarnation_id_of_authority(authority_public_key_base64: &str) -> Result<String, JsValue> {
    Ok(
        kutup_crypto::identity::incarnation_id_from_authority_public(&public_key_32(
            authority_public_key_base64,
            "authority key",
        )?),
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SafetyNumberView {
    fingerprint: String,
    qr_payload: String,
}

/// The safety number this account (`local`) and `peer` compare, given both
/// accounts (`{ server, accountId }`) and their raw Ed25519 authority keys
/// (the same one Chat shows; a rename keeps it).
#[wasm_bindgen(js_name = deriveSafetyNumber)]
pub fn derive_safety_number(
    local: JsValue,
    local_authority_base64: &str,
    peer: JsValue,
    peer_authority_base64: &str,
) -> Result<JsValue, JsValue> {
    let number = kutup_crypto::safety_number::derive(
        &account_arg(local, "local account")?,
        &public_key_32(local_authority_base64, "local authority key")?,
        &account_arg(peer, "peer account")?,
        &public_key_32(peer_authority_base64, "peer authority key")?,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&SafetyNumberView {
        fingerprint: number.fingerprint,
        qr_payload: number.qr_payload,
    })
    .map_err(|error| js_error(&format!("encode safety number: {error}")))
}

/// Whether a scanned safety QR is the peer's own code for exactly this pair.
#[wasm_bindgen(js_name = safetyQrMatches)]
pub fn safety_qr_matches(
    local: JsValue,
    local_authority_base64: &str,
    peer: JsValue,
    peer_authority_base64: &str,
    scanned: &str,
) -> bool {
    let (Ok(local), Ok(local_key), Ok(peer), Ok(peer_key)) = (
        account_arg(local, "local account"),
        public_key_32(local_authority_base64, "local authority key"),
        account_arg(peer, "peer account"),
        public_key_32(peer_authority_base64, "peer authority key"),
    ) else {
        return false;
    };
    kutup_crypto::safety_number::derive(&local, &local_key, &peer, &peer_key)
        .is_ok_and(|number| kutup_crypto::safety_number::matches_qr_payload(&number, scanned))
}

/// A revision from JavaScript: a positive safe integer (unix milliseconds
/// for contacts, mail names and identity pins).
fn revision_arg(revision: f64) -> Result<u64, JsValue> {
    if revision.fract() != 0.0 || !(1.0..=9_007_199_254_740_991.0).contains(&revision) {
        return Err(js_error("revision must be a positive safe integer"));
    }
    Ok(revision as u64)
}

/// A records scope whose plaintext crosses into JavaScript as JSON, checked
/// by its format (docs/plans/account-records.md, W3).
fn json_scope(scope: &str) -> Result<kutup_crypto::account_records::RecordScope, JsValue> {
    use kutup_crypto::account_records::RecordScope;
    match RecordScope::by_name(scope) {
        Some(scope @ (RecordScope::ContactGroups | RecordScope::CalendarSettings)) => Ok(scope),
        _ => Err(js_error("not a records scope with a JSON plaintext")),
    }
}

/// The plaintext of `scope` read through its format: checked, unknown fields
/// kept, and written back in its own order.
fn scope_plaintext(
    scope: kutup_crypto::account_records::RecordScope,
    json: &[u8],
) -> Result<Vec<u8>, kutup_crypto::error::CryptoError> {
    use kutup_crypto::account_records::RecordScope;
    match scope {
        RecordScope::ContactGroups => {
            kutup_crypto::contact_group::ContactGroupV1::decode(json)?.encode()
        }
        _ => kutup_crypto::calendar_settings::CalendarSettingsV1::decode(json)?.encode(),
    }
}

/// The record id in a hashed `scope` (`contactGroups`, `calendarSettings`)
/// of the plain id `plain_id_base64` (a calendar's 16 UUID bytes, or 16
/// random bytes for a new contact group), under the account's object-id key
/// (`session.roots.objectIdKey`).
#[wasm_bindgen(js_name = scopeRecordId)]
pub fn scope_record_id(
    object_id_key_base64: &str,
    scope: &str,
    plain_id_base64: &str,
) -> Result<String, JsValue> {
    let scope = json_scope(scope)?;
    let plain = decode_canonical_base64(plain_id_base64, "plain id")?;
    scope
        .hashed_id(&object_id_key_of(object_id_key_base64)?, &plain)
        .map_err(|error| js_error(&error.to_string()))
}

/// Seals revision `revision` of record `id` of `scope` (`contactGroups`,
/// `calendarSettings`) from its JSON plaintext, checked by its format.
#[wasm_bindgen(js_name = sealScopeRecord)]
pub fn seal_scope_record(
    master_keys_base64: &str,
    binding: &str,
    scope: &str,
    id: &str,
    revision: f64,
    json: &str,
) -> Result<String, JsValue> {
    let scope = json_scope(scope)?;
    let keys = master_keys_of(master_keys_base64)?;
    let plain =
        scope_plaintext(scope, json.as_bytes()).map_err(|error| js_error(&error.to_string()))?;
    let sealed = scope
        .seal(&keys, binding, id, revision_arg(revision)?, &plain)
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(sealed))
}

/// Opens record `id` of `scope`: `{ value: its JSON, revision }`. A record
/// from a newer client is the `newer format: ` error, never corrupt.
#[wasm_bindgen(js_name = openScopeRecord)]
pub fn open_scope_record(
    master_keys_base64: &str,
    binding: &str,
    scope: &str,
    id: &str,
    sealed_base64: &str,
) -> Result<JsValue, JsValue> {
    let scope = json_scope(scope)?;
    let keys = master_keys_of(master_keys_base64)?;
    let sealed = decode_canonical_base64(sealed_base64, "record")?;
    let (plain, revision) = scope
        .open(&keys, binding, id, &sealed)
        .map_err(|error| js_error(&error.to_string()))?;
    let json = scope_plaintext(scope, &plain).map_err(|error| js_error(&error.to_string()))?;
    let text = String::from_utf8(json).map_err(|_| js_error("record is not UTF-8"))?;
    revisioned(text, revision)
}

/// Seals the account's identity pin list (canonical JSON) at `revision`,
/// bound to the account's key binding.
#[wasm_bindgen(js_name = sealIdentityPins)]
pub fn seal_identity_pins(
    master_keys_base64: &str,
    binding: &str,
    revision: f64,
    pins_json: &str,
) -> Result<String, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let list: kutup_crypto::identity_pins::IdentityPinsV2 = serde_json::from_str(pins_json)
        .map_err(|error| js_error(&format!("identity pins: {error}")))?;
    let sealed = kutup_crypto::identity_pins::seal(
        keys.current(),
        keys.generation(),
        binding,
        revision_arg(revision)?,
        &list,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(sealed))
}

/// A sealed value opened, with the revision it was sealed at (a number:
/// unix milliseconds stay below 2^53).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Revisioned<T: Serialize> {
    value: T,
    revision: f64,
}

fn revisioned<T: Serialize>(value: T, revision: u64) -> Result<JsValue, JsValue> {
    if revision > 9_007_199_254_740_991 {
        return Err(js_error("revision is past a safe integer"));
    }
    serde_wasm_bindgen::to_value(&Revisioned {
        value,
        revision: revision as f64,
    })
    .map_err(|error| js_error(&format!("encode: {error}")))
}

/// Opens the identity pin list of the account whose key binding is
/// `binding`: `{ value: its JSON, revision }`.
#[wasm_bindgen(js_name = openIdentityPins)]
pub fn open_identity_pins(
    master_keys_base64: &str,
    binding: &str,
    sealed_base64: &str,
) -> Result<JsValue, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let sealed = decode_canonical_base64(sealed_base64, "identity pins")?;
    let master_key = keys
        .key_for(&sealed)
        .map_err(|error| js_error(&error.to_string()))?;
    let (list, revision) = kutup_crypto::identity_pins::open(master_key, binding, &sealed)
        .map_err(|error| js_error(&error.to_string()))?;
    let json = String::from_utf8(
        kutup_crypto::identity_pins::encode(&list).map_err(|error| js_error(&error.to_string()))?,
    )
    .map_err(|_| js_error("identity pins are not UTF-8"))?;
    revisioned(json, revision)
}

fn pins_arg(pins_json: &str) -> Result<kutup_crypto::identity_pins::IdentityPinsV2, JsValue> {
    let list: kutup_crypto::identity_pins::IdentityPinsV2 = serde_json::from_str(pins_json)
        .map_err(|error| js_error(&format!("identity pins: {error}")))?;
    list.validate()
        .map_err(|error| js_error(&error.to_string()))?;
    Ok(list)
}

fn pins_json(list: &kutup_crypto::identity_pins::IdentityPinsV2) -> Result<String, JsValue> {
    String::from_utf8(
        kutup_crypto::identity_pins::encode(list).map_err(|error| js_error(&error.to_string()))?,
    )
    .map_err(|_| js_error("identity pins are not UTF-8"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PinsChanged<T: Serialize> {
    /// The list after, canonical JSON.
    pins: String,
    #[serde(flatten)]
    result: T,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordedJs {
    /// Whether the list differs from before (save it then).
    changed: bool,
    result: kutup_crypto::identity_pins::Recorded,
}

/// Records what a client learned about `account` (`{ server, accountId }`),
/// met at `address` (or null) with an authority (`update`: `firstSeen`,
/// `accepted` or `verified`), by the rules every app shares: `{ pins,
/// changed, result: { kind: "updated" | "unchanged" | "authorityElsewhere",
/// … } }`. The address is kept only on a pin made now.
#[wasm_bindgen(js_name = recordIdentityPin)]
pub fn record_identity_pin(
    pins_json_text: &str,
    account: JsValue,
    address: Option<String>,
    authority_public_base64: &str,
    update: &str,
    since: &str,
) -> Result<JsValue, JsValue> {
    let mut list = pins_arg(pins_json_text)?;
    let before = list.clone();
    let account = account_arg(account, "account")?;
    let update: kutup_crypto::identity_pins::PinUpdate =
        serde_json::from_value(serde_json::Value::String(update.to_owned()))
            .map_err(|_| js_error("unknown pin update"))?;
    let result = kutup_crypto::identity_pins::record(
        &mut list,
        &account,
        address.as_deref(),
        authority_public_base64,
        update,
        since,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    PinsChanged {
        pins: pins_json(&list)?,
        result: RecordedJs {
            changed: list != before,
            result,
        },
    }
    .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
    .map_err(|error| js_error(&format!("encode: {error}")))
}

/// What the pin list says about `account`, met at `address` (or null), given
/// the authority published for it now (or null): `{ kind: "pinned" (with
/// `authority` and `others`) | "someoneElse" | "new", … }`.
#[wasm_bindgen(js_name = lookupIdentityPin)]
pub fn lookup_identity_pin(
    pins_json_text: &str,
    account: JsValue,
    address: Option<String>,
    published_authority_base64: Option<String>,
) -> Result<JsValue, JsValue> {
    let list = pins_arg(pins_json_text)?;
    let account = account_arg(account, "account")?;
    kutup_crypto::identity_pins::lookup(
        &list,
        &account,
        address.as_deref(),
        published_authority_base64.as_deref(),
    )
    .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
    .map_err(|error| js_error(&format!("encode: {error}")))
}

/// The pins of every account met at `address`, newest holder first.
#[wasm_bindgen(js_name = identityPinsAt)]
pub fn identity_pins_at(pins_json_text: &str, address: &str) -> Result<JsValue, JsValue> {
    let list = pins_arg(pins_json_text)?;
    list.at(address)
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|error| js_error(&format!("encode: {error}")))
}

/// A shared mailbox's signers and list digests, in order.
type GroupChainParts = (Vec<[u8; 32]>, Vec<[u8; 32]>);

/// A shared mailbox's verified chain from JavaScript: its signers (base64,
/// oldest first) and one digest per list (hex, list 1 first).
fn group_chain_args(
    signers: Vec<String>,
    digests: Vec<String>,
) -> Result<GroupChainParts, JsValue> {
    let signers = signers
        .iter()
        .map(|key| public_key_32(key, "group signer"))
        .collect::<Result<Vec<_>, _>>()?;
    let digests = digests
        .iter()
        .map(|digest| {
            hex::decode(digest)
                .ok()
                .filter(|bytes| hex::encode(bytes) == *digest)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| js_error("a group key list digest is not 32 bytes of lowercase hex"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((signers, digests))
}

/// What the pin list says about the shared mailbox `groupId` on `server`,
/// given its verified chain: `{ kind: "new" | "same" | "changed", pin? }`.
#[wasm_bindgen(js_name = lookupGroupPin)]
pub fn lookup_group_pin(
    pins_json_text: &str,
    server: &str,
    group_id: &str,
    signers: Vec<String>,
    digests: Vec<String>,
) -> Result<JsValue, JsValue> {
    let list = pins_arg(pins_json_text)?;
    let (signers, digests) = group_chain_args(signers, digests)?;
    let chain = kutup_crypto::identity_pins::GroupChain {
        signers: &signers,
        digests: &digests,
    };
    kutup_crypto::identity_pins::lookup_group(&list, server, group_id, &chain)
        .map_err(|error| js_error(&error.to_string()))?
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|error| js_error(&format!("encode: {error}")))
}

/// Records what a sender learned about a shared mailbox (`update`:
/// `firstSeen` or `accepted`): `{ pins, changed }`.
#[wasm_bindgen(js_name = recordGroupPin)]
pub fn record_group_pin(
    pins_json_text: &str,
    server: &str,
    group_id: &str,
    signers: Vec<String>,
    digests: Vec<String>,
    update: &str,
    since: &str,
) -> Result<JsValue, JsValue> {
    #[derive(Serialize)]
    struct Out {
        pins: String,
        changed: bool,
    }
    let mut list = pins_arg(pins_json_text)?;
    let (signers, digests) = group_chain_args(signers, digests)?;
    let update: kutup_crypto::identity_pins::GroupUpdate =
        serde_json::from_value(serde_json::Value::String(update.to_owned()))
            .map_err(|_| js_error("unknown group pin update"))?;
    let chain = kutup_crypto::identity_pins::GroupChain {
        signers: &signers,
        digests: &digests,
    };
    let changed = kutup_crypto::identity_pins::record_group(
        &mut list, server, group_id, &chain, update, since,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Out {
        pins: pins_json(&list)?,
        changed,
    }
    .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
    .map_err(|error| js_error(&format!("encode: {error}")))
}

/// Follows a rename chain of `account`, signed by its pinned authority, at
/// `since`: the chain's addresses become the pin's labels, the current one
/// held now. `{ pins, from, to, changed }`; throws for a chain that does not
/// verify against the pinned authority, an account not pinned, or a rollback.
#[wasm_bindgen(js_name = applyAccountRenameToPins)]
pub fn apply_account_rename_to_pins(
    pins_json_text: &str,
    account: JsValue,
    chain_json: &str,
    since: &str,
) -> Result<JsValue, JsValue> {
    let mut list = pins_arg(pins_json_text)?;
    let account = account_arg(account, "account")?;
    let chain: Vec<kutup_crypto::account_rename::AccountRenameV1> =
        serde_json::from_str(chain_json).map_err(|_| js_error("invalid rename chain"))?;
    let applied = kutup_crypto::identity_pins::apply_rename(&mut list, &account, &chain, since)
        .map_err(|error| js_error(&error.to_string()))?;
    PinsChanged {
        pins: pins_json(&list)?,
        result: applied,
    }
    .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
    .map_err(|error| js_error(&format!("encode: {error}")))
}

// --- contacts (docs/plans/contacts.md) ---------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignedContactSummaryView {
    /// The canonical summary JSON, exactly as signed and stored.
    summary: String,
    signature: String,
}

/// Canonicalizes and signs revision `revision` of a contact summary (JSON
/// text) with the account authority derived from the master key, bound to
/// the account's key binding.
#[wasm_bindgen(js_name = signContactSummary)]
pub fn sign_contact_summary(
    identity_root_base64: &str,
    binding: &str,
    revision: f64,
    summary_json: &str,
) -> Result<JsValue, JsValue> {
    let identity_root = identity_root_32(identity_root_base64)?;
    let summary: kutup_crypto::contact_card::ContactSummaryV1 = serde_json::from_str(summary_json)
        .map_err(|error| js_error(&format!("contact summary: {error}")))?;
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    let (bytes, signature) = kutup_crypto::contact_card::sign_summary(
        &summary,
        binding,
        revision_arg(revision)?,
        identity.authority_signing_key(),
    )
    .map_err(|error| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&SignedContactSummaryView {
        summary: String::from_utf8(bytes).map_err(|_| js_error("summary is not UTF-8"))?,
        signature: STANDARD.encode(signature),
    })
    .map_err(|error| js_error(&format!("encode summary: {error}")))
}

/// Verifies a stored contact summary against the account authority, for
/// revision `revision` (its card's), and returns it parsed.
#[wasm_bindgen(js_name = verifyContactSummary)]
pub fn verify_contact_summary(
    summary: &str,
    signature_base64: &str,
    binding: &str,
    revision: f64,
    authority_public_key_base64: &str,
) -> Result<JsValue, JsValue> {
    let authority: [u8; 32] =
        decode_canonical_base64(authority_public_key_base64, "authority key")?
            .try_into()
            .map_err(|_| js_error("authority key must be 32 bytes"))?;
    let signature = decode_canonical_base64(signature_base64, "signature")?;
    let parsed = kutup_crypto::contact_card::verify_summary(
        summary.as_bytes(),
        &signature,
        binding,
        revision_arg(revision)?,
        &authority,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    // Plain objects, unknown fields included (a flattened map would
    // otherwise become a JavaScript Map).
    parsed
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|error| js_error(&format!("encode summary: {error}")))
}

/// Seals revision `revision` of a contact's vCard text under the contacts
/// key, bound to its UID.
#[wasm_bindgen(js_name = sealContactCard)]
pub fn seal_contact_card(
    master_keys_base64: &str,
    binding: &str,
    uid: &str,
    revision: f64,
    vcard: &str,
) -> Result<String, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let sealed = kutup_crypto::contact_card::seal_card(
        keys.current(),
        keys.generation(),
        binding,
        uid,
        revision_arg(revision)?,
        vcard.as_bytes(),
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(sealed))
}

type MailNameParts = (
    kutup_crypto::master_keys::MasterKeys,
    kutup_crypto::mail_names::MailNameKind,
    [u8; 16],
);

fn mail_name_parts(
    master_keys_base64: &str,
    kind: &str,
    id: &str,
) -> Result<MailNameParts, JsValue> {
    let key = master_keys_of(master_keys_base64)?;
    let kind = kutup_crypto::mail_names::MailNameKind::parse(kind)
        .map_err(|error| js_error(&error.to_string()))?;
    let id = Uuid::parse_str(id).map_err(|_| js_error("mail name id is not a UUID"))?;
    Ok((key, kind, *id.as_bytes()))
}

/// Seals the name of a mail folder, label or filter (`kind`) with id `id`
/// (a UUID) for the account whose key binding is `binding`
/// (docs/plans/mail-filters.md).
#[wasm_bindgen(js_name = sealMailName)]
pub fn seal_mail_name(
    master_keys_base64: &str,
    binding: &str,
    kind: &str,
    id: &str,
    revision: f64,
    name: &str,
) -> Result<String, JsValue> {
    let (keys, kind, id) = mail_name_parts(master_keys_base64, kind, id)?;
    let sealed = kutup_crypto::mail_names::seal_name(
        keys.current(),
        keys.generation(),
        binding,
        kind,
        &id,
        revision_arg(revision)?,
        name,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    Ok(STANDARD.encode(sealed))
}

/// Opens a sealed mail folder, label or filter name: `{ value: the name,
/// revision }`.
#[wasm_bindgen(js_name = openMailName)]
pub fn open_mail_name(
    master_keys_base64: &str,
    binding: &str,
    kind: &str,
    id: &str,
    sealed_base64: &str,
) -> Result<JsValue, JsValue> {
    let (keys, kind, id) = mail_name_parts(master_keys_base64, kind, id)?;
    let sealed = decode_canonical_base64(sealed_base64, "name")?;
    let key = keys
        .key_for(&sealed)
        .map_err(|error| js_error(&error.to_string()))?;
    let (name, revision) = kutup_crypto::mail_names::open_name(key, binding, kind, &id, &sealed)
        .map_err(|error| js_error(&error.to_string()))?;
    revisioned(name, revision)
}

/// Opens a sealed contact card: `{ value: its vCard text, revision }`.
#[wasm_bindgen(js_name = openContactCard)]
pub fn open_contact_card(
    master_keys_base64: &str,
    binding: &str,
    uid: &str,
    sealed_base64: &str,
) -> Result<JsValue, JsValue> {
    let keys = master_keys_of(master_keys_base64)?;
    let sealed = decode_canonical_base64(sealed_base64, "card")?;
    let master_key = keys
        .key_for(&sealed)
        .map_err(|error| js_error(&error.to_string()))?;
    let (vcard, revision) =
        kutup_crypto::contact_card::open_card(master_key, binding, uid, &sealed)
            .map_err(|error| js_error(&error.to_string()))?;
    let text =
        String::from_utf8(vcard.to_vec()).map_err(|_| js_error("contact card is not UTF-8"))?;
    revisioned(text, revision)
}

/// The account's keys for its store of revisions seen: entry names that do
/// not reveal what they are about, and revisions sealed to their entry.
#[wasm_bindgen]
pub struct RevisionGuardKeys {
    keys: kutup_crypto::revision_guard::GuardKeys,
}

#[wasm_bindgen]
impl RevisionGuardKeys {
    /// The keys of the account bound by `binding` (`session.envelopeBinding`):
    /// records sealed under its current master key (opened under the one
    /// they name; `session.masterKeys`), named under its object-id key (a
    /// stored root, `session.roots.objectIdKey`).
    #[wasm_bindgen(constructor)]
    pub fn new(
        master_keys_base64: &str,
        object_id_key_base64: &str,
        binding: &str,
    ) -> Result<RevisionGuardKeys, JsValue> {
        let master_keys = master_keys_of(master_keys_base64)?;
        let object_id_key = object_id_key_of(object_id_key_base64)?;
        Ok(Self {
            keys: kutup_crypto::revision_guard::GuardKeys::derive(
                &master_keys,
                &object_id_key,
                binding,
            )
            .map_err(|error| js_error(&error.to_string()))?,
        })
    }

    /// The store's name for `scope`/`id`.
    #[wasm_bindgen(js_name = entryId)]
    pub fn entry_id(&self, scope: &str, id: &str) -> Result<String, JsValue> {
        self.keys
            .entry_id(scope, id)
            .map_err(|error| js_error(&error.to_string()))
    }

    /// `revision` sealed for `entry` (base64).
    #[wasm_bindgen(js_name = sealSeen)]
    pub fn seal_seen(&self, entry: &str, revision: f64) -> Result<String, JsValue> {
        let sealed = self
            .keys
            .seal_seen(entry, revision_arg(revision)?)
            .map_err(|error| js_error(&error.to_string()))?;
        Ok(STANDARD.encode(sealed))
    }

    /// The revision sealed for `entry`; throws when it was moved or altered.
    #[wasm_bindgen(js_name = openSeen)]
    pub fn open_seen(&self, entry: &str, sealed_base64: &str) -> Result<f64, JsValue> {
        let sealed = decode_canonical_base64(sealed_base64, "revision")?;
        let revision = self
            .keys
            .open_seen(entry, &sealed)
            .map_err(|error| js_error(&error.to_string()))?;
        if revision > 9_007_199_254_740_991 {
            return Err(js_error("revision is past a safe integer"));
        }
        Ok(revision as f64)
    }
}

/// The account's keys for its local chain pins (Rust `local_chain_pin`): the
/// newest state of each account-private chain this device has seen, under
/// names that do not reveal the chain, sealed to their name.
#[wasm_bindgen]
pub struct LocalChainPins {
    keys: kutup_crypto::local_chain_pin::PinKeys,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpenedChainPin {
    /// Decimal: a u64, which a JavaScript number can't always hold.
    revision: String,
    digest_hex: String,
}

#[wasm_bindgen]
impl LocalChainPins {
    /// The keys of the account bound by `binding` (`session.envelopeBinding`):
    /// records sealed under its current master key (opened under the one
    /// they name; `session.masterKeys`), named under its object-id key (a
    /// stored root, `session.roots.objectIdKey`).
    #[wasm_bindgen(constructor)]
    pub fn new(
        master_keys_base64: &str,
        object_id_key_base64: &str,
        binding: &str,
    ) -> Result<LocalChainPins, JsValue> {
        let master_keys = master_keys_of(master_keys_base64)?;
        let object_id_key = object_id_key_of(object_id_key_base64)?;
        Ok(Self {
            keys: kutup_crypto::local_chain_pin::PinKeys::derive(
                &master_keys,
                &object_id_key,
                binding,
            )
            .map_err(|error| js_error(&error.to_string()))?,
        })
    }

    /// The device's name for the pin of chain `scope`/`id`.
    #[wasm_bindgen(js_name = entryId)]
    pub fn entry_id(&self, scope: &str, id: &str) -> Result<String, JsValue> {
        self.keys
            .entry_id(scope, id)
            .map_err(|error| js_error(&error.to_string()))
    }

    /// The pin `revision` (decimal u64) and `digest_hex` (32 bytes, lowercase
    /// hex), sealed for `entry` (base64).
    #[wasm_bindgen(js_name = sealPin)]
    pub fn seal_pin(
        &self,
        entry: &str,
        revision: &str,
        digest_hex: &str,
    ) -> Result<String, JsValue> {
        let revision = canonical_u64(revision)
            .ok_or_else(|| js_error("chain pin: revision is not a canonical u64"))?;
        let digest = canonical_hex_32(digest_hex)
            .ok_or_else(|| js_error("chain pin: digest is not 32 bytes of lowercase hex"))?;
        let sealed = self
            .keys
            .seal_pin(
                entry,
                &kutup_crypto::local_chain_pin::ChainPin { revision, digest },
            )
            .map_err(|error| js_error(&error.to_string()))?;
        Ok(STANDARD.encode(sealed))
    }

    /// `{ revision, digestHex }` sealed for `entry`; throws when it was moved,
    /// sealed for another account, or altered (the caller's "unseen").
    #[wasm_bindgen(js_name = openPin)]
    pub fn open_pin(&self, entry: &str, sealed_base64: &str) -> Result<JsValue, JsValue> {
        let sealed = decode_canonical_base64(sealed_base64, "chain pin")?;
        let pin = self
            .keys
            .open_pin(entry, &sealed)
            .map_err(|error| js_error(&error.to_string()))?;
        serde_wasm_bindgen::to_value(&OpenedChainPin {
            revision: pin.revision.to_string(),
            digest_hex: hex::encode(pin.digest),
        })
        .map_err(|error| js_error(&format!("encode: {error}")))
    }
}

/// `value` as a u64 written canonically in decimal (no sign, no leading zero).
fn canonical_u64(value: &str) -> Option<u64> {
    let canonical = !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    canonical.then(|| value.parse().ok()).flatten()
}

/// `value` as 32 bytes written in lowercase hex.
fn canonical_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(value).ok()?.try_into().ok()
}

// --- Collab senders (docs/plans/one-device-list.md §8, slice 3) --------------
// What a page knows of one sender account, kept here so a frame's check costs
// no copy of the account's manifests.

/// One sender account's manifests, as a page knows them
/// ([`kutup_chat_proto::SenderManifests`]).
#[wasm_bindgen]
pub struct CollabSender {
    inner: kutup_chat_proto::SenderManifests,
}

#[wasm_bindgen]
impl CollabSender {
    /// A record of `account` (`aci:<uuid>@<server>`) from the page's pin of
    /// it (null: none).
    #[wasm_bindgen(constructor)]
    pub fn new(account: &str, pin: JsValue) -> Result<CollabSender, JsValue> {
        let account: kutup_crypto::account_ref::AccountRef = account
            .parse()
            .map_err(|_| js_error("an account reference is malformed"))?;
        let pin = if pin.is_null() || pin.is_undefined() {
            None
        } else {
            Some(
                serde_wasm_bindgen::from_value(pin)
                    .map_err(|error| js_error(&format!("manifest pin: {error}")))?,
            )
        };
        Ok(Self {
            inner: kutup_chat_proto::SenderManifests::new(account, pin),
        })
    }

    /// Takes the account's head with the manifests after the pin up to it
    /// (`history`); throws on one that doesn't follow the pin. `newIncarnation`:
    /// the identity pins vouch for the head's authority (an accepted reset).
    #[wasm_bindgen(js_name = takeHead)]
    pub fn take_head(
        &mut self,
        head: JsValue,
        history: JsValue,
        new_incarnation: bool,
    ) -> Result<(), JsValue> {
        let head: kutup_chat_proto::AccountManifestV3 = serde_wasm_bindgen::from_value(head)
            .map_err(|error| manifest_error("account manifest", error))?;
        let history: Vec<kutup_chat_proto::AccountManifestV3> =
            if history.is_null() || history.is_undefined() {
                Vec::new()
            } else {
                serde_wasm_bindgen::from_value(history)
                    .map_err(|error| manifest_error("manifest history", error))?
            };
        self.inner
            .take_head(head, &history, new_incarnation)
            .map_err(|error| js_error(&error))
    }

    /// Takes earlier manifests of the account, for logged frames: the run a
    /// `needManifest` asked for, linked by `previous_hash` up to the head.
    #[wasm_bindgen(js_name = takeHistory)]
    pub fn take_history(&mut self, run: JsValue) -> Result<(), JsValue> {
        let run: Vec<kutup_chat_proto::AccountManifestV3> = serde_wasm_bindgen::from_value(run)
            .map_err(|error| manifest_error("manifest history", error))?;
        self.inner
            .take_history(&run)
            .map_err(|error| js_error(&error))
    }

    /// What to do with `delivered` (a frame as the server delivers it: its
    /// sender, then the packed frame): `{ kind: 'take' }`, `{ kind:
    /// 'needHead' }`, `{ kind: 'needManifest', sequence, through }` or `{ kind:
    /// 'refuse', reason }`. A frame of another sender is refused.
    pub fn check(&self, delivered: &[u8], live: bool) -> Result<JsValue, JsValue> {
        let verdict = match envelope::delivered(delivered) {
            Ok((sender, raw)) if sender == self.inner.account => self.inner.check(raw, live),
            Ok(_) => kutup_chat_proto::SenderVerdict::Refuse {
                reason: "the frame is another account's".into(),
            },
            Err(_) => kutup_chat_proto::SenderVerdict::Refuse {
                reason: "the frame is malformed".into(),
            },
        };
        serde_wasm_bindgen::to_value(&verdict)
            .map_err(|error| js_error(&format!("encode verdict: {error}")))
    }

    /// The pin to keep for the account (null: none yet).
    pub fn pin(&self) -> Result<JsValue, JsValue> {
        match &self.inner.pin {
            Some(pin) => serde_wasm_bindgen::to_value(pin)
                .map_err(|error| js_error(&format!("encode manifest pin: {error}"))),
            None => Ok(JsValue::NULL),
        }
    }

    /// The head's authority public key (canonical base64), for the identity
    /// pins; null before a head.
    #[wasm_bindgen(js_name = headAuthority)]
    pub fn head_authority(&self) -> JsValue {
        self.inner.head.as_ref().map_or(JsValue::NULL, |head| {
            JsValue::from_str(&head.self_authority_key)
        })
    }
}

/// The sender account (`aci:<uuid>@<server>`) a delivered frame names.
#[wasm_bindgen(js_name = deliveredFrameSender)]
pub fn delivered_frame_sender(delivered: &[u8]) -> Result<String, JsValue> {
    envelope::delivered(delivered)
        .map(|(sender, _)| sender.to_string())
        .map_err(|error| js_error(&error.to_string()))
}

// --- OPAQUE sign-in (docs/plans/opaque.md) -----------------------------------
// The client's state, the password and the export key stay inside these
// objects: JavaScript passes messages in and out, and gets the master key
// once the account's envelope opens.

fn opaque_error(error: kutup_crypto::error::CryptoError) -> JsValue {
    match error {
        kutup_crypto::error::CryptoError::AuthFailed => js_error("opaque: authentication failed"),
        other => js_error(&other.to_string()),
    }
}

/// A registration (sign-up, password change, recovery) in progress.
#[wasm_bindgen]
pub struct OpaqueRegistration {
    state: Option<kutup_crypto::opaque::ClientRegistering>,
    request: String,
    export: Option<kutup_crypto::opaque::ExportKey>,
}

#[wasm_bindgen]
impl OpaqueRegistration {
    /// Starts registering `password`; send `request` to the server.
    pub fn start(password: &str) -> Result<OpaqueRegistration, JsValue> {
        let (state, request) =
            kutup_crypto::opaque::client_registration_start(password).map_err(opaque_error)?;
        Ok(Self {
            state: Some(state),
            request: STANDARD.encode(request),
            export: None,
        })
    }

    /// The registration request (canonical base64).
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> String {
        self.request.clone()
    }

    /// Finishes with the server's response: the record to upload. Once.
    pub fn finish(&mut self, response_base64: &str) -> Result<String, JsValue> {
        let state = self
            .state
            .take()
            .ok_or_else(|| js_error("opaque: the registration is already finished"))?;
        let response = decode_canonical_base64(response_base64, "registration response")?;
        let done = state.finish(&response).map_err(opaque_error)?;
        self.export = Some(done.export_key);
        Ok(STANDARD.encode(done.record))
    }

    /// Seals the account's master key for this password: the password envelope.
    #[wasm_bindgen(js_name = sealMasterKey)]
    pub fn seal_master_key(
        &mut self,
        master_key_base64: &str,
        generation: u32,
        key_binding: &str,
    ) -> Result<String, JsValue> {
        // Once: the export key is wiped afterwards, sealed or not.
        let export = self
            .export
            .take()
            .ok_or_else(|| js_error("opaque: the registration is not finished"))?;
        export
            .seal_master_key(
                &*master_key_32(master_key_base64)?,
                master_key_generation(generation)?,
                key_binding,
            )
            .map_err(opaque_error)
    }

    /// Ends the registration: its state and export key are wiped.
    pub fn close(&mut self) {
        self.state = None;
        self.export = None;
    }
}

/// A sign-in (or reauthentication) in progress.
#[wasm_bindgen]
pub struct OpaqueLogin {
    state: Option<kutup_crypto::opaque::ClientSigningIn>,
    request: String,
    export: Option<kutup_crypto::opaque::ExportKey>,
}

#[wasm_bindgen]
impl OpaqueLogin {
    /// Starts signing in with `password`; send `request` to the server.
    pub fn start(password: &str) -> Result<OpaqueLogin, JsValue> {
        let (state, request) =
            kutup_crypto::opaque::client_login_start(password).map_err(opaque_error)?;
        Ok(Self {
            state: Some(state),
            request: STANDARD.encode(request),
            export: None,
        })
    }

    /// The credential request (canonical base64).
    #[wasm_bindgen(getter)]
    pub fn request(&self) -> String {
        self.request.clone()
    }

    /// Finishes with the server's response: the finalization to send. Throws
    /// "opaque: authentication failed" for a wrong password (or an unknown
    /// name, or a server other than the one registered with). Once.
    pub fn finish(&mut self, response_base64: &str) -> Result<String, JsValue> {
        let state = self
            .state
            .take()
            .ok_or_else(|| js_error("opaque: the sign-in is already finished"))?;
        let response = decode_canonical_base64(response_base64, "credential response")?;
        let done = state.finish(&response).map_err(opaque_error)?;
        self.export = Some(done.export_key);
        Ok(STANDARD.encode(done.finalization))
    }

    /// Opens the account's password envelope (sent once the server accepted
    /// the finalization): the master key, canonical base64, as the session
    /// layer holds it. Once it opens, the export key is wiped.
    #[wasm_bindgen(js_name = openMasterKey)]
    pub fn open_master_key(
        &mut self,
        envelope: &str,
        key_binding: &str,
    ) -> Result<String, JsValue> {
        let export = self
            .export
            .as_ref()
            .ok_or_else(|| js_error("opaque: the sign-in is not finished"))?;
        let master_key = export
            .open_master_key(envelope, key_binding)
            .map_err(opaque_error)?;
        // Opened: the export key is no longer needed.
        self.export = None;
        Ok(STANDARD.encode(master_key.as_slice()))
    }

    /// Ends the sign-in: its state and export key are wiped (a reauth, which
    /// opens nothing, or a sign-in given up).
    pub fn close(&mut self) {
        self.state = None;
        self.export = None;
    }
}

/// The server's half, for tests and tools (servers use kutup-crypto directly):
/// a sealed setup opened under its key.
#[wasm_bindgen]
pub struct OpaqueServer {
    secrets: kutup_crypto::opaque::ServerSecrets,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpaqueServerLoginJs {
    state: String,
    response: String,
}

#[wasm_bindgen]
impl OpaqueServer {
    /// Opens a setup sealed under `key` (canonical base64) for `key_id`.
    pub fn open(
        sealed_base64: &str,
        key_base64: &str,
        key_id: u16,
    ) -> Result<OpaqueServer, JsValue> {
        let sealed = decode_canonical_base64(sealed_base64, "sealed setup")?;
        let secrets =
            kutup_crypto::opaque::open_server_setup(&sealed, &*master_key_32(key_base64)?, key_id)
                .map_err(opaque_error)?;
        Ok(Self { secrets })
    }

    #[wasm_bindgen(js_name = registrationResponse)]
    pub fn registration_response(
        &self,
        request_base64: &str,
        key_binding: &str,
    ) -> Result<String, JsValue> {
        let request = decode_canonical_base64(request_base64, "registration request")?;
        kutup_crypto::opaque::server_registration_response(&self.secrets, &request, key_binding)
            .map(|response| STANDARD.encode(response))
            .map_err(opaque_error)
    }

    /// The record to store from a client's upload.
    pub fn record(upload_base64: &str) -> Result<String, JsValue> {
        let upload = decode_canonical_base64(upload_base64, "registration upload")?;
        kutup_crypto::opaque::server_registration_record(&upload)
            .map(|record| STANDARD.encode(record))
            .map_err(opaque_error)
    }

    /// Answers a sign-in request for the account with `key_binding` (its
    /// `record`), or, with no record, for the unknown `name`.
    #[wasm_bindgen(js_name = loginStart)]
    pub fn login_start(
        &self,
        record_base64: Option<String>,
        request_base64: &str,
        key_binding_or_name: &str,
    ) -> Result<JsValue, JsValue> {
        let request = decode_canonical_base64(request_base64, "credential request")?;
        let record = record_base64
            .map(|record| decode_canonical_base64(&record, "record"))
            .transpose()?;
        let credential = if record.is_some() {
            kutup_crypto::opaque::credential_identifier(key_binding_or_name)
                .map_err(opaque_error)?
        } else {
            kutup_crypto::opaque::unknown_credential_identifier(
                &kutup_crypto::opaque::CanonicalName::parse(key_binding_or_name)
                    .map_err(opaque_error)?,
            )
        };
        let started = kutup_crypto::opaque::server_login_start(
            &self.secrets,
            record.as_deref(),
            &request,
            &credential,
        )
        .map_err(opaque_error)?;
        serde_wasm_bindgen::to_value(&OpaqueServerLoginJs {
            state: STANDARD.encode(started.state),
            response: STANDARD.encode(started.response),
        })
        .map_err(|error| js_error(&format!("encode: {error}")))
    }

    /// Checks a client's finalization against the kept state.
    #[wasm_bindgen(js_name = loginFinish)]
    pub fn login_finish(state_base64: &str, finalization_base64: &str) -> Result<(), JsValue> {
        let state = decode_canonical_base64(state_base64, "login state")?;
        let finalization = decode_canonical_base64(finalization_base64, "finalization")?;
        kutup_crypto::opaque::server_login_finish(&state, &finalization).map_err(opaque_error)
    }
}

// --- the account head (docs/plans/rollback-protection.md) ---------------------

fn head_err(error: kutup_crypto::error::CryptoError) -> JsValue {
    js_error(&error.to_string())
}

fn index_arg(index_json: &str) -> Result<Vec<(String, u64)>, JsValue> {
    serde_json::from_str(index_json).map_err(|_| js_error("account head: invalid index"))
}

fn sealed_head(sealed_base64: &str) -> Result<Vec<u8>, JsValue> {
    decode_canonical_base64(sealed_base64, "account head")
}

fn anchor_arg(
    anchor_json: Option<String>,
) -> Result<Option<kutup_crypto::account_head::Anchor>, JsValue> {
    anchor_json
        .map(|json| {
            serde_json::from_str(&json).map_err(|_| js_error("account head: invalid anchor"))
        })
        .transpose()
}

fn segment_arg(segment_json: Option<String>) -> Result<Option<Vec<Vec<u8>>>, JsValue> {
    segment_json
        .map(|json| {
            let list: Vec<String> = serde_json::from_str(&json)
                .map_err(|_| js_error("account head: invalid segment"))?;
            list.iter()
                .map(|sealed| sealed_head(sealed))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
}

fn js_json<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .map_err(|error| js_error(&format!("encode: {error}")))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalAdvancedJs<'a> {
    state: &'a kutup_crypto::account_head::LocalHeadStateV1,
    changed: bool,
}

fn local_state_arg(
    state_json: &str,
    incarnation_id: &str,
) -> Result<kutup_crypto::account_head::LocalHeadStateV1, JsValue> {
    let state: kutup_crypto::account_head::LocalHeadStateV1 = serde_json::from_str(state_json)
        .map_err(|_| js_error("account head: invalid local state"))?;
    if state.incarnation_id != incarnation_id {
        return Err(js_error(
            "account head: the local state is another incarnation's",
        ));
    }
    Ok(state)
}

/// A head a check (or a re-anchoring, or this page's own committed write)
/// verified: the only kind an index is checked against, a next head written
/// on top of, or an anchor taken from. Each holder has its own (`copy`), so
/// a check elsewhere in the page cannot swap the one a write is using; free
/// it when done.
#[wasm_bindgen]
pub struct VerifiedAccountHead {
    inner: kutup_crypto::account_head::VerifiedHead,
}

#[wasm_bindgen]
impl VerifiedAccountHead {
    /// What to remember (`{ sequence, digest }`).
    pub fn anchor(&self) -> Result<JsValue, JsValue> {
        js_json(self.inner.anchor())
    }

    /// The head (JSON), for reading which scopes it covers and who wrote it.
    pub fn head(&self) -> Result<JsValue, JsValue> {
        js_json(self.inner.head())
    }

    /// Another handle to the same verified head, for another holder.
    pub fn copy(&self) -> VerifiedAccountHead {
        VerifiedAccountHead {
            inner: self.inner.clone(),
        }
    }
}

/// What a check found: the status, and the verified head when trusted.
#[wasm_bindgen]
pub struct AccountHeadChecked {
    status: kutup_crypto::account_head::HeadStatus,
    verified: Option<kutup_crypto::account_head::VerifiedHead>,
}

#[wasm_bindgen]
impl AccountHeadChecked {
    /// `{ kind }`: fresh, current, extends (trusted), rollback, fork, tooOld.
    pub fn status(&self) -> Result<JsValue, JsValue> {
        js_json(&self.status)
    }

    /// The verified head, when trusted (once: the caller owns it).
    #[wasm_bindgen(js_name = takeVerified)]
    pub fn take_verified(&mut self) -> Option<VerifiedAccountHead> {
        self.verified
            .take()
            .map(|inner| VerifiedAccountHead { inner })
    }
}

/// A re-anchoring: the record to log, and the head now verified.
#[wasm_bindgen]
pub struct AccountHeadReanchored {
    record: kutup_crypto::account_head::Reanchored,
    verified: Option<kutup_crypto::account_head::VerifiedHead>,
}

#[wasm_bindgen]
impl AccountHeadReanchored {
    pub fn record(&self) -> Result<JsValue, JsValue> {
        js_json(&self.record)
    }

    /// The verified head (once: the caller owns it).
    #[wasm_bindgen(js_name = takeVerified)]
    pub fn take_verified(&mut self) -> Option<VerifiedAccountHead> {
        self.verified
            .take()
            .map(|inner| VerifiedAccountHead { inner })
    }
}

/// The account's head keys, for one account (master keys, object-id root, key
/// binding, incarnation), made once per session. The keys never leave WASM. Heads are
/// verified into [`VerifiedAccountHead`]s the caller holds: an index is
/// checked, and a next head written, only against one of those.
#[wasm_bindgen]
pub struct AccountHeadKeys {
    keys: kutup_crypto::account_head::HeadKeys,
    binding: String,
    incarnation_id: String,
    /// The account's root generations in use, which the head must record.
    generations: kutup_crypto::account_head::RootGenerations,
}

#[wasm_bindgen]
impl AccountHeadKeys {
    #[wasm_bindgen(constructor)]
    /// `master_keys_base64`: the account's master-key set (heads are sealed
    /// under the current key and opened under the one they name);
    /// `object_id_key_base64`: its object-id root (`roots.objectIdKey`), which
    /// keys value ids, writers and local names. The generations are those of
    /// the account's roots in use (`roots.identityGeneration`,
    /// `roots.driveGeneration`, `roots.objectIdGeneration`,
    /// `roots.pseudonymGeneration`, `roots.callLinkGeneration`), which a head
    /// must record with the current master key's.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        master_keys_base64: &str,
        object_id_key_base64: &str,
        binding: &str,
        incarnation_id: &str,
        identity_generation: u32,
        drive_generation: u32,
        object_id_generation: u32,
        pseudonym_generation: u32,
        call_link_generation: u32,
    ) -> Result<AccountHeadKeys, JsValue> {
        let master_keys = master_keys_of(master_keys_base64)?;
        let object_id_key = object_id_key_of(object_id_key_base64)?;
        Ok(Self {
            keys: kutup_crypto::account_head::HeadKeys::derive(&master_keys, &object_id_key)
                .map_err(head_err)?,
            binding: binding.to_owned(),
            incarnation_id: incarnation_id.to_owned(),
            generations: kutup_crypto::account_head::RootGenerations {
                identity: identity_generation,
                drive: drive_generation,
                object_id: object_id_generation,
                pseudonym: pseudonym_generation,
                call_link: call_link_generation,
            },
        })
    }

    /// The name this device stores its state under, for this account and
    /// incarnation (hex).
    #[wasm_bindgen(js_name = localStateName)]
    pub fn local_state_name(&self) -> Result<String, JsValue> {
        self.keys
            .local_state_name(&self.incarnation_id)
            .map_err(head_err)
    }

    /// A device's state before it has seen any head, with a new random device id.
    #[wasm_bindgen(js_name = newLocalState)]
    pub fn new_local_state(&self) -> Result<JsValue, JsValue> {
        js_json(
            &kutup_crypto::account_head::LocalHeadStateV1::new(&self.incarnation_id)
                .map_err(head_err)?,
        )
    }

    /// Opens this device's sealed state (canonical base64); throws when it
    /// does not open (altered, another account's or incarnation's).
    #[wasm_bindgen(js_name = openLocalState)]
    pub fn open_local_state(&self, sealed_base64: &str) -> Result<JsValue, JsValue> {
        let sealed = decode_canonical_base64(sealed_base64, "local head state")?;
        js_json(
            &kutup_crypto::account_head::open_local_state(
                &self.keys,
                &self.binding,
                &self.incarnation_id,
                &sealed,
            )
            .map_err(head_err)?,
        )
    }

    /// Seals this device's state (JSON) for storing: canonical base64.
    #[wasm_bindgen(js_name = sealLocalState)]
    pub fn seal_local_state(&self, state_json: &str) -> Result<String, JsValue> {
        let state = local_state_arg(state_json, &self.incarnation_id)?;
        let sealed =
            kutup_crypto::account_head::seal_local_state(&self.keys, &self.binding, &state)
                .map_err(head_err)?;
        Ok(STANDARD.encode(sealed))
    }

    /// Moves the state's anchor to `verified` (never back): `{ state, changed }`.
    #[wasm_bindgen(js_name = advanceLocalState)]
    pub fn advance_local_state(
        &self,
        state_json: &str,
        verified: &VerifiedAccountHead,
        at_ms: f64,
    ) -> Result<JsValue, JsValue> {
        let mut state = local_state_arg(state_json, &self.incarnation_id)?;
        let changed = state.advance(&verified.inner, at_ms as u64);
        js_json(&LocalAdvancedJs {
            state: &state,
            changed,
        })
    }

    /// After `reanchor`: the state moves to its record's head (`verified`,
    /// which the re-anchoring gave), and logs it.
    #[wasm_bindgen(js_name = reanchoredLocalState)]
    pub fn reanchored_local_state(
        &self,
        state_json: &str,
        record_json: &str,
        verified: &VerifiedAccountHead,
    ) -> Result<JsValue, JsValue> {
        let mut state = local_state_arg(state_json, &self.incarnation_id)?;
        let record: kutup_crypto::account_head::Reanchored = serde_json::from_str(record_json)
            .map_err(|_| js_error("account head: invalid re-anchoring record"))?;
        if verified.inner.anchor() != &record.to {
            return Err(js_error(
                "account head: the record is not this re-anchoring's",
            ));
        }
        state.reanchored(&record);
        js_json(&state)
    }

    /// The server has no head at all and the person confirmed going on with
    /// its data: the state's anchor is dropped, and logged.
    #[wasm_bindgen(js_name = forgottenLocalState)]
    pub fn forgotten_local_state(&self, state_json: &str, at_ms: f64) -> Result<JsValue, JsValue> {
        let mut state = local_state_arg(state_json, &self.incarnation_id)?;
        state.forgotten(at_ms as u64);
        js_json(&state)
    }

    /// This device's writer tag in the heads it writes (hex).
    pub fn writer(&self, device_id: &str) -> Result<String, JsValue> {
        self.keys.writer(device_id).map_err(head_err)
    }

    /// A scope's entry for its whole index, `[[id, revision], …]` (JSON).
    pub fn scope(&self, scope: &str, index_json: &str) -> Result<JsValue, JsValue> {
        js_json(
            &self
                .keys
                .scope_digest(scope, &index_arg(index_json)?)
                .map_err(head_err)?,
        )
    }

    /// Checks the current head against `anchor_json` (absent: nothing
    /// remembered), given the chain segment from the anchor to it (JSON list
    /// of sealed heads; absent: the server did not show it). A trusted head
    /// (`fresh`, `current`, `extends`) comes with its verified head.
    pub fn check(
        &self,
        anchor_json: Option<String>,
        current_base64: &str,
        segment_json: Option<String>,
    ) -> Result<AccountHeadChecked, JsValue> {
        let segment = segment_arg(segment_json)?;
        let checked = kutup_crypto::account_head::check(
            &self.keys,
            &self.binding,
            &self.incarnation_id,
            self.generations,
            anchor_arg(anchor_json)?.as_ref(),
            &sealed_head(current_base64)?,
            segment.as_deref(),
        )
        .map_err(head_err)?;
        Ok(AccountHeadChecked {
            status: checked.status,
            verified: checked.verified,
        })
    }

    /// Re-anchors after a check did not trust the head: `tooOld` always,
    /// `rollback` and `fork` only when the person `confirmed` it. Runs the
    /// check again itself. Returns the record to log and the head now
    /// verified.
    pub fn reanchor(
        &self,
        anchor_json: &str,
        current_base64: &str,
        segment_json: Option<String>,
        confirmed: bool,
        at_ms: f64,
    ) -> Result<AccountHeadReanchored, JsValue> {
        let anchor = anchor_arg(Some(anchor_json.to_owned()))?.expect("given");
        let segment = segment_arg(segment_json)?;
        let (record, verified) = kutup_crypto::account_head::reanchor(
            &self.keys,
            &self.binding,
            &self.incarnation_id,
            self.generations,
            &anchor,
            &sealed_head(current_base64)?,
            segment.as_deref(),
            confirmed,
            at_ms as u64,
        )
        .map_err(head_err)?;
        Ok(AccountHeadReanchored {
            record,
            verified: Some(verified),
        })
    }

    /// Whether a scope's index (`[[id, revision], …]`) matches `verified`:
    /// `"matches"`, or `"uncovered"` (the head does not cover the scope yet);
    /// throws if it differs.
    #[wasm_bindgen(js_name = checkIndex)]
    pub fn check_index(
        &self,
        verified: &VerifiedAccountHead,
        scope: &str,
        index_json: &str,
    ) -> Result<JsValue, JsValue> {
        let checked = kutup_crypto::account_head::check_index(
            &self.keys,
            &verified.inner,
            scope,
            &index_arg(index_json)?,
        )
        .map_err(head_err)?;
        js_json(&checked)
    }

    /// The next head, sealed, on top of `verified`, written by `writer`, with
    /// the scope entries in `scopes_json` replaced.
    pub fn next(
        &self,
        verified: &VerifiedAccountHead,
        writer: &str,
        scopes_json: &str,
    ) -> Result<String, JsValue> {
        let scopes = serde_json::from_str(scopes_json)
            .map_err(|_| js_error("account head: invalid scopes"))?;
        let head = verified.inner.next(writer, scopes).map_err(head_err)?;
        kutup_crypto::account_head::seal(&self.keys, &self.binding, &head)
            .map(|sealed| STANDARD.encode(sealed))
            .map_err(head_err)
    }

    /// The account's first head (the server has none), sealed; verified once
    /// the server stores it (`committedFirst`).
    pub fn first(&self, writer: &str, scopes_json: &str) -> Result<String, JsValue> {
        let scopes = serde_json::from_str(scopes_json)
            .map_err(|_| js_error("account head: invalid scopes"))?;
        let (sealed, _) = kutup_crypto::account_head::first(
            &self.keys,
            &self.binding,
            &self.incarnation_id,
            self.generations,
            writer,
            scopes,
        )
        .map_err(head_err)?;
        Ok(STANDARD.encode(sealed))
    }

    /// After the server stored `sealed`, this page's next head on top of
    /// `verified`: the newly verified head (it must directly follow).
    pub fn committed(
        &self,
        verified: &VerifiedAccountHead,
        sealed_base64: &str,
    ) -> Result<VerifiedAccountHead, JsValue> {
        let sealed = sealed_head(sealed_base64)?;
        let inner = verified
            .inner
            .committed(&self.keys, &self.binding, &sealed)
            .map_err(head_err)?;
        Ok(VerifiedAccountHead { inner })
    }

    /// After the server stored `sealed`, this page's first head of the
    /// account: verified.
    #[wasm_bindgen(js_name = committedFirst)]
    pub fn committed_first(&self, sealed_base64: &str) -> Result<VerifiedAccountHead, JsValue> {
        let sealed = sealed_head(sealed_base64)?;
        let checked = kutup_crypto::account_head::check(
            &self.keys,
            &self.binding,
            &self.incarnation_id,
            self.generations,
            None,
            &sealed,
            None,
        )
        .map_err(head_err)?;
        let inner = checked.verified.expect("a fresh head is verified");
        if inner.head().sequence != 1 {
            return Err(js_error("account head: not the account's first head"));
        }
        Ok(VerifiedAccountHead { inner })
    }
}

/// The Yjs client id a file's first content is made under, from the file id
/// and that content's update made under client id 0
/// (`kutup_crypto::yjs_seed`). A whole number below 2^53.
#[wasm_bindgen(js_name = yjsSeedClientId)]
pub fn yjs_seed_client_id(file_id: &str, content: &[u8]) -> f64 {
    kutup_crypto::yjs_seed::seed_client_id(file_id, content) as f64
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RenameChainJs {
    incarnation_id: String,
    account_id: String,
    first: String,
    current: String,
    addresses: Vec<String>,
    sequence: u64,
    /// One hex digest per statement: what a client keeps of a verified chain.
    digests: Vec<String>,
}

/// One rename of the account `account_id` (the signed-in account's permanent
/// id, a lowercase UUID), signed with the account authority derived from the
/// identity root (docs/plans/username-renames.md). Returns the statement as
/// JSON.
#[wasm_bindgen(js_name = signAccountRename)]
pub fn sign_account_rename(
    identity_root_base64: &str,
    account_id: &str,
    sequence: f64,
    previous: &str,
    current: &str,
    issued_at_ms: f64,
) -> Result<String, JsValue> {
    let identity_root = identity_root_32(identity_root_base64)?;
    let identity = kutup_crypto::identity::AccountIdentityKeysV1::derive(&identity_root_of(
        &identity_root[..],
    )?)
    .map_err(|error| js_error(&error.to_string()))?;
    if sequence.fract() != 0.0 || !(1.0..=1000.0).contains(&sequence) {
        return Err(js_error("invalid rename sequence"));
    }
    if issued_at_ms.fract() != 0.0 || !issued_at_ms.is_finite() {
        return Err(js_error("invalid rename time"));
    }
    let account_id: kutup_crypto::account_ref::AccountId = account_id
        .parse()
        .map_err(|_| js_error("invalid account id"))?;
    let statement = kutup_crypto::account_rename::sign(
        &identity,
        account_id,
        sequence as u64,
        previous,
        current,
        issued_at_ms as i64,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    serde_json::to_string(&statement).map_err(|error| js_error(&error.to_string()))
}

/// Verifies an account's rename chain (JSON array) against its authority key
/// and the account id it was looked up for (every statement must name it).
/// With `known_digests_json` (the digests of a chain verified before, a JSON
/// array of hex), the chain must extend it: a server cannot roll a rename
/// back. Returns where the account is and every address it has had.
#[wasm_bindgen(js_name = verifyAccountRenameChain)]
pub fn verify_account_rename_chain(
    authority_public_base64: &str,
    account_id: &str,
    chain_json: &str,
    known_digests_json: Option<String>,
) -> Result<JsValue, JsValue> {
    let authority = public_key_32(authority_public_base64, "authority key")?;
    let account_id: kutup_crypto::account_ref::AccountId = account_id
        .parse()
        .map_err(|_| js_error("invalid account id"))?;
    let chain: Vec<kutup_crypto::account_rename::AccountRenameV1> =
        serde_json::from_str(chain_json).map_err(|_| js_error("invalid rename chain"))?;
    let view = kutup_crypto::account_rename::verify_chain(&authority, account_id, &chain)
        .map_err(|error| js_error(&error.to_string()))?;
    let digests: Vec<String> = view.digests.iter().map(hex::encode).collect();
    if let Some(known) = known_digests_json {
        let known: Vec<String> =
            serde_json::from_str(&known).map_err(|_| js_error("invalid known digests"))?;
        if known.len() > digests.len() || digests[..known.len()] != known[..] {
            return Err(js_error(
                "the rename chain does not extend the one seen before",
            ));
        }
    }
    serde_wasm_bindgen::to_value(&RenameChainJs {
        incarnation_id: view.incarnation_id,
        account_id: view.account_id,
        first: view.first,
        current: view.current,
        addresses: view.addresses,
        sequence: view.sequence,
        digests,
    })
    .map_err(|error| js_error(&format!("encode rename chain: {error}")))
}

/// A person across servers from its string form (`kutup_crypto::account_ref`):
/// exactly `aci:<lowercase uuid>@<canonical server>`, as `{ server, accountId }`.
/// Throws for anything else (a `username@server` included).
#[wasm_bindgen(js_name = parseAccountRef)]
pub fn parse_account_ref(value: &str) -> Result<JsValue, JsValue> {
    let person: kutup_crypto::account_ref::AccountRef = value
        .parse()
        .map_err(|error: kutup_crypto::error::CryptoError| js_error(&error.to_string()))?;
    serde_wasm_bindgen::to_value(&person).map_err(|error| js_error(&error.to_string()))
}

/// The string form `aci:<uuid>@<server>` of a person, after checking both
/// parts (`kutup_crypto::account_ref`).
#[wasm_bindgen(js_name = accountRefString)]
pub fn account_ref_string(server: &str, account_id: &str) -> Result<String, JsValue> {
    kutup_crypto::account_ref::AccountRef::new(server, account_id)
        .map(|person| person.to_string())
        .map_err(|error| js_error(&error.to_string()))
}

/// The folded form of a name (`kutup_crypto::names::fold`): lowercase,
/// without `.`, `_` and `-`. One account per folded name.
#[wasm_bindgen(js_name = foldName)]
pub fn fold_name(name: &str) -> String {
    kutup_crypto::names::fold(name)
}

/// The folded form of `local@domain` (`kutup_crypto::names::fold_address`):
/// the local part folded, the domain lowercase; `undefined` for a string
/// that is not an address. Every comparison of an address with a saved one
/// uses it.
#[wasm_bindgen(js_name = foldAddress)]
pub fn fold_address(address: &str) -> Option<String> {
    kutup_crypto::names::fold_address(address)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MailForwardingInstanceView {
    forwarder_fingerprint: String,
    forwardee_fingerprint: String,
    proxy_parameter: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MailForwardingMaterialView {
    forwardee_public_key: String,
    instances: Vec<MailForwardingInstanceView>,
    activation: String,
}

/// The material for an end-to-end forwarding (docs/plans/mail-forwarding.md):
/// the forwarder's address key is opened from its envelope here and never
/// leaves WASM. Returns `{ forwardeePublicKey, instances: [{
/// forwarderFingerprint, forwardeeFingerprint, proxyParameter }],
/// activation }`, the body of `POST /api/v1/mail/forwardings`' `endToEnd`. The
/// forwardee key itself leaves only sealed in the activation, to
/// `forwardee_public_key_base64` (the forwardee address's primary key, from
/// its verified key list), binding `forwarding_id` (a UUID v4 the client
/// chose) and the expiry.
#[wasm_bindgen(js_name = makeMailForwarding)]
#[allow(clippy::too_many_arguments)]
pub fn make_mail_forwarding(
    master_key_base64: &str,
    binding: &str,
    forwarder_address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    forwardee_address: &str,
    forwardee_public_key_base64: &str,
    forwarding_id: &str,
    created_at_secs: u32,
    expires_at_secs: f64,
) -> Result<JsValue, JsValue> {
    use kutup_crypto::mail_forwarding::{self as forwarding, ActivationTerms};
    let secret = open_mail_secret(
        master_key_base64,
        binding,
        forwarder_address,
        envelope_base64,
        fingerprint_hex,
    )?;
    let forwardee_key = decode_canonical_base64(forwardee_public_key_base64, "forwardee key")?;
    let material = forwarding::generate_material(&secret, forwardee_address, created_at_secs)
        .map_err(|error| js_error(&error.to_string()))?;
    let terms = ActivationTerms {
        forwarding_id: forwarding_id.to_owned(),
        forwarder_address: forwarder_address.to_owned(),
        forwardee_address: forwardee_address.to_owned(),
        expires_at_secs: expires_at_secs as u64,
    };
    let activation = forwarding::seal_activation(&forwardee_key, &secret, &terms, &material)
        .map_err(|error| js_error(&error.to_string()))?;
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    serde_wasm_bindgen::to_value(&MailForwardingMaterialView {
        forwardee_public_key: encode(&material.forwardee_public_key),
        instances: material
            .instances
            .iter()
            .map(|instance| MailForwardingInstanceView {
                forwarder_fingerprint: hex::encode(instance.forwarder_fingerprint),
                forwardee_fingerprint: hex::encode(instance.forwardee_fingerprint),
                proxy_parameter: encode(instance.proxy_parameter.as_slice()),
            })
            .collect(),
        activation,
    })
    .map_err(|error| js_error(&error.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AcceptedMailForwardingView {
    public_key: String,
    private_key_envelope: String,
    fingerprint: String,
}

/// The forwardee's accept: opens the activation with their address key
/// (opened from its envelope here), checks it is signed by
/// `forwarder_public_key_base64` (from the forwarder's verified key list,
/// not from the server), for this forwarding and addresses and unexpired at
/// `now_secs`, and that the key stands in for the forwarder's current key.
/// Returns `{ publicKey, privateKeyEnvelope, fingerprint }` for `POST
/// /api/v1/mail/forwardings/{id}/accept`; the key itself never leaves WASM
/// unsealed.
#[wasm_bindgen(js_name = acceptMailForwarding)]
#[allow(clippy::too_many_arguments)]
pub fn accept_mail_forwarding(
    master_keys_base64: &str,
    binding: &str,
    forwardee_address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    forwarder_address: &str,
    forwarder_public_key_base64: &str,
    forwarding_id: &str,
    now_secs: f64,
    activation: &str,
) -> Result<JsValue, JsValue> {
    use kutup_crypto::mail_forwarding::{self as forwarding, ActivationTerms};
    let secret = open_mail_secret(
        master_keys_base64,
        binding,
        forwardee_address,
        envelope_base64,
        fingerprint_hex,
    )?;
    let forwarder_key = decode_canonical_base64(forwarder_public_key_base64, "forwarder key")?;
    let expected = ActivationTerms {
        forwarding_id: forwarding_id.to_owned(),
        forwarder_address: forwarder_address.to_owned(),
        forwardee_address: forwardee_address.to_owned(),
        expires_at_secs: 0,
    };
    let key = forwarding::open_activation(
        &secret,
        &forwarder_key,
        &expected,
        now_secs as u64,
        activation.as_bytes(),
    )
    .map_err(|error| js_error(&error.to_string()))?;
    let public_key =
        forwarding::forwarding_public_key(&key).map_err(|error| js_error(&error.to_string()))?;
    let keys = master_keys_of(master_keys_base64)?;
    let envelope = kutup_crypto::mail_key::seal_address_key(
        keys.current(),
        keys.generation(),
        binding,
        forwardee_address,
        &key,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    let fingerprint =
        kutup_crypto::mail_key::inspect_forwarding_public_key(&public_key, forwardee_address)
            .map_err(|error| js_error(&error.to_string()))?
            .fingerprint;
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    serde_wasm_bindgen::to_value(&AcceptedMailForwardingView {
        public_key: encode(&public_key),
        private_key_envelope: encode(&envelope),
        fingerprint: hex::encode(fingerprint),
    })
    .map_err(|error| js_error(&error.to_string()))
}

/// Opens a message forwarded to the address (its row's `forwardedFrom` is
/// set) with the address's forwarding key, sealed in `envelope_base64`; no
/// other key opens one, and this opens nothing else.
#[wasm_bindgen(js_name = openForwardedMailMessage)]
#[allow(clippy::too_many_arguments)]
pub fn open_forwarded_mail_message(
    master_key_base64: &str,
    binding: &str,
    address: &str,
    envelope_base64: &str,
    fingerprint_hex: &str,
    message: &[u8],
    sender_public_key_base64: Option<String>,
) -> Result<OpenedMailJs, JsValue> {
    let secret = open_mail_secret(
        master_key_base64,
        binding,
        address,
        envelope_base64,
        fingerprint_hex,
    )?;
    let sender = sender_public_key_base64
        .map(|key| decode_canonical_base64(&key, "sender public key"))
        .transpose()?;
    let opened =
        kutup_crypto::mail_forwarding::decrypt_forwarded(&secret, message, sender.as_deref())
            .map_err(|error| js_error(&error.to_string()))?;
    Ok(OpenedMailJs {
        data: opened.data.to_vec(),
        signed: opened.signed,
        verified: opened.verified,
    })
}

// --- profiles (docs/plans/unified-profile.md, docs/plans/chat-crypto-move.md)

/// A profile as the apps show it (the same as the Chat WASM's).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountProfileView {
    display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    about: Option<String>,
    /// Standard base64.
    #[serde(skip_serializing_if = "Option::is_none")]
    avatar: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    avatar_content_type: Option<String>,
    revision: String,
}

impl From<chat_profile::OpenedProfile> for AccountProfileView {
    fn from(opened: chat_profile::OpenedProfile) -> Self {
        Self {
            display_name: opened.contents.display_name,
            about: opened.contents.about,
            avatar: opened.contents.avatar.map(|bytes| STANDARD.encode(bytes)),
            avatar_content_type: opened.contents.avatar_content_type,
            revision: opened.revision.to_string(),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountProfileInput {
    display_name: String,
    #[serde(default)]
    about: Option<String>,
    /// Standard base64.
    #[serde(default)]
    avatar: Option<String>,
    #[serde(default)]
    avatar_content_type: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProfileLookup {
    /// Standard base64 of the 32-byte profile key.
    key: String,
    version: String,
    /// Standard base64; sent as the access header when fetching.
    access_key: String,
}

/// What the account's own copy of its profile key is sealed for: the master
/// key at `generation`, and the key binding.
fn profile_owner(
    master_keys: Vec<u8>,
    binding: &str,
) -> Result<chat_profile::ProfileOwnerKey, JsValue> {
    let master_keys = zeroize::Zeroizing::new(master_keys);
    let keys = kutup_crypto::master_keys::MasterKeys::decode(&master_keys)
        .map_err(|_| js_error("the account's master keys are malformed"))?;
    chat_profile::ProfileOwnerKey::from_keys(&keys, binding)
        .map_err(|error| js_error(&error.to_string()))
}

fn profile_account(account: &str) -> Result<kutup_crypto::account_ref::AccountRef, JsValue> {
    account
        .parse()
        .map_err(|error| js_error(&format!("not an account: {error}")))
}

fn sealed_profile(value: JsValue) -> Result<chat_profile::SealedProfile, JsValue> {
    serde_wasm_bindgen::from_value(value)
        .map_err(|error| js_error(&format!("not a sealed profile: {error}")))
}

fn profile_output<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(value).map_err(|error| js_error(&error.to_string()))
}

fn profile_lookup_of(key: &[u8]) -> Result<ProfileLookup, JsValue> {
    Ok(ProfileLookup {
        key: STANDARD.encode(key),
        version: chat_profile::profile_version(key).map_err(|e| js_error(&e.to_string()))?,
        access_key: STANDARD
            .encode(chat_profile::profile_access_key(key).map_err(|e| js_error(&e.to_string()))?),
    })
}

/// The account's own profile, opened with its master keys (`MasterKeys::encode`).
#[wasm_bindgen(js_name = accountProfileOpen)]
pub fn account_profile_open(
    master_keys: Vec<u8>,
    current: JsValue,
    account: String,
    binding: String,
) -> Result<JsValue, JsValue> {
    let opened = chat_profile::open_own_profile(
        &sealed_profile(current)?,
        &profile_owner(master_keys, &binding)?,
        &profile_account(&account)?,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    profile_output(&AccountProfileView::from(opened))
}

/// The account's own profile key (to give to the people it shares files
/// with), opened with its master keys.
#[wasm_bindgen(js_name = accountProfileKey)]
pub fn account_profile_key(
    master_keys: Vec<u8>,
    current: JsValue,
    account: String,
    binding: String,
) -> Result<JsValue, JsValue> {
    let opened = chat_profile::open_own_profile(
        &sealed_profile(current)?,
        &profile_owner(master_keys, &binding)?,
        &profile_account(&account)?,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    profile_output(&profile_lookup_of(opened.key.as_slice())?)
}

/// Where to fetch someone's profile, from their profile key.
#[wasm_bindgen(js_name = profileLookup)]
pub fn profile_lookup(key: String) -> Result<JsValue, JsValue> {
    let key = STANDARD
        .decode(key)
        .map_err(|_| js_error("a profile key is standard base64"))?;
    profile_output(&profile_lookup_of(&key)?)
}

/// Open someone's fetched profile with their profile key.
#[wasm_bindgen(js_name = profileOpenPeer)]
pub fn profile_open_peer(
    peer: String,
    encrypted: JsValue,
    key: String,
) -> Result<JsValue, JsValue> {
    let key = STANDARD
        .decode(key)
        .map_err(|_| js_error("a profile key is standard base64"))?;
    let opened = chat_profile::open_peer_profile(
        &sealed_profile(encrypted)?,
        &profile_account(&peer)?,
        &key,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    profile_output(&AccountProfileView::from(opened))
}

/// The account's next profile revision, sealed under its current master
/// key: the exact upload.
#[wasm_bindgen(js_name = accountProfileSeal)]
pub fn account_profile_seal(
    master_keys: Vec<u8>,
    current: JsValue,
    update: JsValue,
    account: String,
    binding: String,
) -> Result<JsValue, JsValue> {
    let current = if current.is_null() || current.is_undefined() {
        None
    } else {
        Some(sealed_profile(current)?)
    };
    let update: AccountProfileInput = serde_wasm_bindgen::from_value(update)
        .map_err(|error| js_error(&format!("not a profile update: {error}")))?;
    let avatar = update
        .avatar
        .map(|value| STANDARD.decode(value))
        .transpose()
        .map_err(|_| js_error("the avatar is standard base64"))?;
    let upload = chat_profile::seal_account_profile(
        &profile_owner(master_keys, &binding)?,
        current.as_ref(),
        &chat_profile::ProfileContents {
            display_name: update.display_name,
            avatar,
            avatar_content_type: update.avatar_content_type,
            about: update.about,
        },
        &profile_account(&account)?,
    )
    .map_err(|error| js_error(&error.to_string()))?;
    profile_output(&upload)
}
