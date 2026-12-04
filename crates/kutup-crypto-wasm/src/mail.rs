//! Mail's OpenPGP in the browser (docs/plans/crypto-wasm-split.md): address
//! and group keys, encrypt, decrypt, sign, verify, key lists and forwarding,
//! over `kutup_crypto::mail_key` (rPGP). Only the `mail` feature builds it:
//! the `crypto-mail` and `crypto-calendar` runtimes, never the base `crypto`.

use super::*;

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
