//! Purpose-separated, object-bound persistent Drive envelopes.
//!
//! V1 uses a fixed-width canonical header because every encrypted Drive object
//! is identified by UUID. The complete header is AEAD associated data and its
//! stable scope fields also derive a purpose-specific subkey from the caller's
//! root key. Raw master, collection, file, and link keys are never used as an
//! AEAD key directly.

use crate::primitives::{Aead, Hasher, Kdf, Suite};
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::account_roots::{DriveRoot, RootGeneration};
use crate::drive_object::{parse_canonical_uuid, DriveObjectSuiteId};
use crate::error::{CryptoError, Result};
use crate::padding::Length;
use crate::thumbnail::{ThumbnailVariant, MAX_THUMBNAIL_PLAINTEXT_BYTES};

const MAGIC: &[u8; 8] = b"KUTPDE1\0";
const HEADER_LEN: usize = 8 + 2 + 1 + 1 + 4 + 8 + 16 + 16 + 24 + 4;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;
/// A folder name, in bytes.
pub const MAX_COLLECTION_NAME_BYTES: usize = 1024;
/// A file's metadata, in bytes: the metadata format's own cap.
pub const MAX_FILE_METADATA_BYTES: usize = crate::file_metadata::MAX_METADATA_BYTES;
/// A revision's content commitment, in bytes (`crate::revision_content`).
pub const MAX_REVISION_CONTENT_BYTES: usize = crate::revision_content::MAX_ENCODED_BYTES;
/// A sealed revision commitment's exact length: the purpose pads to one size.
pub const REVISION_CONTENT_ENVELOPE_BYTES: usize =
    HEADER_LEN + MAX_REVISION_CONTENT_BYTES + 1 + TAG_LEN;
/// Names and metadata are padded to a multiple of this many bytes.
const NAME_BUCKET: usize = 256;
const KEY_DERIVATION_SALT: &[u8] = crate::labels::DRIVE_ENVELOPE_KEY_V1;
const WHITEBOARD_ASSET_BINDING_LABEL: &[u8] = crate::labels::DRIVE_ENVELOPE_WHITEBOARD_ASSET_V2;
const THUMBNAIL_BINDING_LABEL: &[u8] = crate::labels::DRIVE_ENVELOPE_THUMBNAIL_V2;
pub const MAX_WHITEBOARD_ASSET_PLAINTEXT_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_WHITEBOARD_ASSET_ENVELOPE_BYTES: usize =
    HEADER_LEN + MAX_WHITEBOARD_ASSET_PLAINTEXT_BYTES + TAG_LEN;

/// The complete envelope for a thumbnail of `variant`: what the server
/// accepts on upload, checked before it reads the body.
pub const fn max_thumbnail_envelope_bytes(variant: ThumbnailVariant) -> usize {
    HEADER_LEN + variant.max_plaintext_bytes() + TAG_LEN
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DriveEnvelopePurpose {
    /// An owned folder's key, sealed for its owner under their Drive root:
    /// object = folder, parent = owner, epoch = the folder key's epoch,
    /// revision = the Drive root's generation
    /// ([`DriveEnvelopeContextV1::owner_collection_key`]).
    CollectionKey = 1,
    CollectionName = 2,
    FileKey = 3,
    FileMetadata = 4,
    PublicLinkCollectionKey = 5,
    WhiteboardAsset = 6,
    /// A file's preview picture (`crate::thumbnail`), under the file key.
    Thumbnail = 7,
    /// The key of epoch `e − 1` sealed under the key of epoch `e` (the
    /// context's epoch): object = collection, parent = owner. Holders of
    /// the current key walk down to every older one
    /// (docs/plans/drive-share-revocation.md).
    PreviousCollectionKey = 8,
    /// A public link's key, sealed for the folder owner under their Drive
    /// root: object = link id, parent = owner, epoch 1, revision = the Drive
    /// root's generation. Lets the owner list, copy and re-wrap the link
    /// ([`DriveEnvelopeContextV1::owner_link_key`]).
    PublicLinkKey = 9,
    /// A file key of generation `g − 1` sealed under the key of generation
    /// `g` (the context's epoch): object = parent = file. Holders of the
    /// current file key walk down to every older one, in whichever folder
    /// the file is (docs/plans/drive-move.md).
    PreviousFileKey = 10,
    /// A file's key of generation `g` (the context's epoch), sealed under a
    /// public link's key: object = file, parent = owner. A link to one file
    /// (docs/plans/drive-file-sharing.md, slice 3); a new generation needs a
    /// new wrap.
    PublicLinkFileKey = 11,
    /// A photo's file key, sealed under an album's key (docs/plans/photos.md):
    /// object = file, parent = album, epoch = the album's key epoch, revision
    /// = the file key's generation. An album holds references, not files.
    AlbumFileKey = 12,
    /// What one content revision of a file is (`crate::revision_content`):
    /// its revision id, its sealed manifest's SHA-256 and its size, under the
    /// file key. object = file, parent = the revision id, epoch = the
    /// generation of the file key that seals the revision's object, revision
    /// = 1. History versions, note snapshots and the original upload open
    /// against it (docs/plans/drive-block-format.md §2).
    RevisionContent = 13,
    /// A password-protected public link's key, sealed under the wrap key
    /// its URL secret and password derive (`crate::link_password`): object
    /// = link id, parent = owner, epoch 1, revision = the link's key
    /// revision (docs/plans/drive-link-password.md).
    PublicLinkPasswordKey = 14,
    /// A password-protected link's URL secret and password, sealed for its
    /// owner under their Drive root (`crate::link_password::LinkSecret`):
    /// object = link id, parent = owner, epoch 1, revision = the Drive
    /// root's generation. Lets the owner copy the link and see its password.
    PublicLinkSecret = 15,
    /// An album's record (`crate::album_record`): its cover and photo
    /// order, under the album's key of the epoch it was written at. object
    /// = album, parent = owner, epoch = that key epoch, revision = the
    /// record's revision (docs/plans/photos-tags-album-details.md).
    AlbumRecord = 16,
}

impl DriveEnvelopePurpose {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// The plaintext lengths this purpose seals.
    fn plaintext_range(self) -> std::ops::RangeInclusive<usize> {
        match self {
            Self::CollectionKey
            | Self::FileKey
            | Self::PublicLinkCollectionKey
            | Self::PreviousCollectionKey
            | Self::PublicLinkKey
            | Self::PreviousFileKey
            | Self::PublicLinkFileKey
            | Self::AlbumFileKey
            | Self::PublicLinkPasswordKey => KEY_LEN..=KEY_LEN,
            Self::PublicLinkSecret => {
                KEY_LEN + 1..=KEY_LEN + crate::link_password::MAX_PASSWORD_BYTES
            }
            Self::CollectionName => 1..=MAX_COLLECTION_NAME_BYTES,
            Self::AlbumRecord => 1..=crate::album_record::MAX_ALBUM_RECORD_BYTES,
            Self::FileMetadata => 1..=MAX_FILE_METADATA_BYTES,
            Self::WhiteboardAsset => 1..=MAX_WHITEBOARD_ASSET_PLAINTEXT_BYTES,
            // The per-variant cap is the container's to enforce; this is the largest.
            Self::Thumbnail => 1..=MAX_THUMBNAIL_PLAINTEXT_BYTES,
            Self::RevisionContent => 1..=MAX_REVISION_CONTENT_BYTES,
        }
    }

    /// How much of the plaintext's length the envelope shows. Names and file
    /// metadata are padded (crate::padding), so the server cannot tell a
    /// name's length; keys are always 32 bytes; assets and thumbnails are
    /// content, sealed as they are (as file blobs).
    pub const fn padding(self) -> Option<Length> {
        match self {
            // A link's secret and password: the password's length never shows.
            Self::CollectionName
            | Self::FileMetadata
            | Self::PublicLinkSecret
            | Self::AlbumRecord => Some(Length::Bucket(NAME_BUCKET)),
            // Always one length: the size's digits never show.
            Self::RevisionContent => Some(Length::Fixed(MAX_REVISION_CONTENT_BYTES + 1)),
            Self::WhiteboardAsset | Self::Thumbnail => None,
            _ => Some(Length::Exact(KEY_LEN)),
        }
    }

    /// Whether `len` bytes (padding included) can be what this purpose seals:
    /// checked before any decryption.
    fn validate_sealed_len(self, len: usize) -> Result<()> {
        let range = self.plaintext_range();
        let valid = match self.padding() {
            Some(policy @ (Length::Bucket(_) | Length::Fixed(_))) => {
                policy.allows_padded_len(len)
                    && policy
                        .padded_len(*range.end())
                        .is_some_and(|max| len <= max)
            }
            _ => range.contains(&len),
        };
        if valid {
            return Ok(());
        }
        Err(CryptoError::InvalidInput(format!(
            "invalid sealed length for Drive envelope purpose {}",
            self.as_u8()
        )))
    }

    fn validate_plaintext_len(self, len: usize) -> Result<()> {
        let valid = self.plaintext_range().contains(&len);
        if !valid {
            return Err(CryptoError::InvalidInput(format!(
                "invalid plaintext length for Drive envelope purpose {}",
                self.as_u8()
            )));
        }
        Ok(())
    }
}

impl TryFrom<u8> for DriveEnvelopePurpose {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::CollectionKey),
            2 => Ok(Self::CollectionName),
            3 => Ok(Self::FileKey),
            4 => Ok(Self::FileMetadata),
            5 => Ok(Self::PublicLinkCollectionKey),
            6 => Ok(Self::WhiteboardAsset),
            7 => Ok(Self::Thumbnail),
            8 => Ok(Self::PreviousCollectionKey),
            9 => Ok(Self::PublicLinkKey),
            10 => Ok(Self::PreviousFileKey),
            11 => Ok(Self::PublicLinkFileKey),
            12 => Ok(Self::AlbumFileKey),
            13 => Ok(Self::RevisionContent),
            14 => Ok(Self::PublicLinkPasswordKey),
            15 => Ok(Self::PublicLinkSecret),
            16 => Ok(Self::AlbumRecord),
            // Code point 0 is reserved (crypto-agility.md): corrupt, not newer.
            0 => Err(CryptoError::InvalidInput("reserved code point 0".into())),
            _ => Err(CryptoError::NewerThanMe(format!(
                "unknown Drive envelope purpose {value}"
            ))),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriveEnvelopeContextV1 {
    pub purpose: DriveEnvelopePurpose,
    pub epoch: u32,
    pub revision: u64,
    pub object_id: [u8; 16],
    pub parent_id: [u8; 16],
}

impl DriveEnvelopeContextV1 {
    pub fn new(
        purpose: DriveEnvelopePurpose,
        epoch: u32,
        revision: u64,
        object_id: &str,
        parent_id: &str,
    ) -> Result<Self> {
        if epoch == 0 || revision == 0 {
            return Err(CryptoError::InvalidInput(
                "Drive envelope epoch and revision must be non-zero".into(),
            ));
        }
        Ok(Self {
            purpose,
            epoch,
            revision,
            object_id: parse_canonical_uuid(object_id, "object")?,
            parent_id: parse_canonical_uuid(parent_id, "parent")?,
        })
    }

    /// A file's key, sealed under its folder's key at `folder_epoch`. The
    /// only file object that names the folder: a move re-seals this alone.
    /// The revision carries the file key's generation.
    pub fn file_key(
        file_id: &str,
        collection_id: &str,
        folder_epoch: u32,
        generation: u32,
    ) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::FileKey,
            folder_epoch,
            u64::from(generation),
            file_id,
            collection_id,
        )
    }

    /// A file's metadata, under the file key of `generation`. Bound to the
    /// file alone (object = parent = file).
    pub fn file_metadata(file_id: &str, generation: u32, revision: u64) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::FileMetadata,
            generation,
            revision,
            file_id,
            file_id,
        )
    }

    /// The file key of `generation − 1`, sealed under that of `generation`.
    pub fn previous_file_key(file_id: &str, generation: u32) -> Result<Self> {
        if generation < 2 {
            return Err(CryptoError::InvalidInput(
                "file key generation 1 has no previous key".into(),
            ));
        }
        Self::new(
            DriveEnvelopePurpose::PreviousFileKey,
            generation,
            1,
            file_id,
            file_id,
        )
    }

    /// One content revision's commitment (`crate::revision_content`), under
    /// the file key of `generation`, the generation that seals the
    /// revision's object: bound to the file and the revision.
    pub fn revision_content(file_id: &str, revision_id: &str, generation: u32) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::RevisionContent,
            generation,
            1,
            file_id,
            revision_id,
        )
    }

    /// A file's key of `generation`, under a public link's key: bound to the
    /// file, its owner and the generation.
    pub fn public_link_file_key(file_id: &str, owner_id: &str, generation: u32) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::PublicLinkFileKey,
            generation,
            1,
            file_id,
            owner_id,
        )
    }

    /// A photo's file key of `generation`, under an album's key at
    /// `album_epoch`: bound to the file, the album, the epoch and generation.
    pub fn album_file_key(
        file_id: &str,
        album_id: &str,
        album_epoch: u32,
        generation: u32,
    ) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::AlbumFileKey,
            album_epoch,
            u64::from(generation),
            file_id,
            album_id,
        )
    }

    /// An album's record (`crate::album_record`) of `revision`, under the
    /// album's key of `epoch`.
    pub fn album_record(album_id: &str, owner_id: &str, epoch: u32, revision: u64) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::AlbumRecord,
            epoch,
            revision,
            album_id,
            owner_id,
        )
    }

    /// A whiteboard's embedded file, under the file key of `generation`.
    /// The asset id takes the parent slot as a derived id.
    pub fn whiteboard_asset(file_id: &str, asset_id: &str, generation: u32) -> Result<Self> {
        if generation == 0 {
            return Err(CryptoError::InvalidInput(
                "Drive whiteboard asset key generation must be non-zero".into(),
            ));
        }
        if asset_id.is_empty()
            || asset_id.len() > 128
            || asset_id.contains('/')
            || asset_id.contains('\\')
            || asset_id.contains("..")
        {
            return Err(CryptoError::InvalidInput(
                "Drive whiteboard asset id is invalid".into(),
            ));
        }
        let file_id = parse_canonical_uuid(file_id, "whiteboard file")?;
        let mut digest = Hasher::new(Suite::V1);
        digest.update(WHITEBOARD_ASSET_BINDING_LABEL);
        digest.update((asset_id.len() as u16).to_be_bytes());
        digest.update(asset_id.as_bytes());
        let digest = digest.finish();
        Ok(Self {
            purpose: DriveEnvelopePurpose::WhiteboardAsset,
            epoch: generation,
            revision: 1,
            object_id: file_id,
            parent_id: digest[..16].try_into().expect("sixteen-byte digest prefix"),
        })
    }
}

impl DriveEnvelopeContextV1 {
    /// An owned folder's key at `epoch`, sealed for its owner under their
    /// Drive root of `root_generation` (docs/plans/identity-rotation.md §3).
    /// The revision slot carries the generation, so a reader finds the root
    /// that opens it after the Drive root rotates.
    pub fn owner_collection_key(
        collection_id: &str,
        owner_id: &str,
        epoch: u32,
        root_generation: RootGeneration,
    ) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::CollectionKey,
            epoch,
            u64::from(root_generation.get()),
            collection_id,
            owner_id,
        )
    }

    /// A public link's key, sealed for its owner under their Drive root of
    /// `root_generation` (epoch 1, the generation in the revision slot).
    pub fn owner_link_key(
        link_id: &str,
        owner_id: &str,
        root_generation: RootGeneration,
    ) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::PublicLinkKey,
            1,
            u64::from(root_generation.get()),
            link_id,
            owner_id,
        )
    }

    /// A password-protected link's URL secret and password, sealed for its
    /// owner under their Drive root of `root_generation`.
    pub fn owner_link_secret(
        link_id: &str,
        owner_id: &str,
        root_generation: RootGeneration,
    ) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::PublicLinkSecret,
            1,
            u64::from(root_generation.get()),
            link_id,
            owner_id,
        )
    }

    /// A password-protected link's key under its password wrap key: bound
    /// to the link, its owner and the link's key revision.
    pub fn link_password_key(link_id: &str, owner_id: &str, key_revision: u32) -> Result<Self> {
        Self::new(
            DriveEnvelopePurpose::PublicLinkPasswordKey,
            1,
            u64::from(key_revision),
            link_id,
            owner_id,
        )
    }

    /// The Drive root generation an owner envelope of this context is
    /// sealed under, for the purposes sealed under the Drive root.
    pub fn drive_root_generation(&self) -> Result<RootGeneration> {
        if !self.purpose.is_under_drive_root() {
            return Err(CryptoError::InvalidInput(format!(
                "Drive envelope purpose {} is not sealed under the Drive root",
                self.purpose.as_u8()
            )));
        }
        let generation = u32::try_from(self.revision)
            .map_err(|_| CryptoError::InvalidInput("a Drive root generation is a u32".into()))?;
        RootGeneration::new(generation)
    }
}

impl DriveEnvelopePurpose {
    /// The purposes sealed for the account itself under its Drive root
    /// (owned folder keys and link owner copies); nothing else is.
    pub const fn is_under_drive_root(self) -> bool {
        matches!(
            self,
            Self::CollectionKey | Self::PublicLinkKey | Self::PublicLinkSecret
        )
    }
}

/// Seals a key for its owner under their Drive root: `context` is an
/// [`DriveEnvelopeContextV1::owner_collection_key`] or
/// [`DriveEnvelopeContextV1::owner_link_key`] at the root's generation.
pub fn seal_under_drive_root(
    key: &[u8],
    drive_root: &DriveRoot,
    context: DriveEnvelopeContextV1,
) -> Result<String> {
    context.drive_root_generation()?;
    seal_b64(key, drive_root.as_bytes(), context)
}

/// Opens an owner envelope sealed under `drive_root`; `expected` names the
/// root's generation, which must be the one the envelope names.
pub fn open_under_drive_root(
    envelope_b64: &str,
    drive_root: &DriveRoot,
    expected: DriveEnvelopeContextV1,
) -> Result<Zeroizing<Vec<u8>>> {
    expected.drive_root_generation()?;
    open_b64(envelope_b64, drive_root.as_bytes(), expected).map(Zeroizing::new)
}

impl DriveEnvelopeContextV1 {
    /// A file's thumbnail of one content revision. Bound to the file and its
    /// key generation; the parent slot commits to `SHA-256(label ‖ variant ‖
    /// revision id)` (as whiteboard assets derive theirs), so a small preview
    /// never opens as a large one and a thumbnail of older content no longer
    /// opens once the file's metadata names a newer revision, and is drawn
    /// again (docs/plans/drive-block-format.md §2). The envelope's revision
    /// is fixed at 1: freshness comes from the content revision.
    pub fn thumbnail(
        file_id: &str,
        revision_id: &str,
        variant: ThumbnailVariant,
        generation: u32,
    ) -> Result<Self> {
        if generation == 0 {
            return Err(CryptoError::InvalidInput(
                "Drive thumbnail key generation must be non-zero".into(),
            ));
        }
        let file_id = parse_canonical_uuid(file_id, "thumbnail file")?;
        let revision_id = parse_canonical_uuid(revision_id, "thumbnail revision")?;
        let mut digest = Hasher::new(Suite::V1);
        digest.update(THUMBNAIL_BINDING_LABEL);
        digest.update(variant.as_str().as_bytes());
        digest.update(revision_id);
        let digest = digest.finish();
        Ok(Self {
            purpose: DriveEnvelopePurpose::Thumbnail,
            epoch: generation,
            revision: 1,
            object_id: file_id,
            parent_id: digest[..16].try_into().expect("sixteen-byte digest prefix"),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriveEnvelopeHeaderV1 {
    pub suite: DriveObjectSuiteId,
    pub context: DriveEnvelopeContextV1,
    pub ciphertext_len: u32,
}

struct ParsedEnvelope<'a> {
    header: DriveEnvelopeHeaderV1,
    aad: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

fn key_info(context: DriveEnvelopeContextV1) -> Vec<u8> {
    let mut info = Vec::with_capacity(2 + 1 + 4 + 8 + 16 + 16);
    info.extend_from_slice(&DriveObjectSuiteId::KutupDriveV1.as_u16().to_be_bytes());
    info.push(context.purpose.as_u8());
    info.extend_from_slice(&context.epoch.to_be_bytes());
    info.extend_from_slice(&context.revision.to_be_bytes());
    info.extend_from_slice(&context.object_id);
    info.extend_from_slice(&context.parent_id);
    info
}

pub fn derive_key(
    root_key: &[u8],
    context: DriveEnvelopeContextV1,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if root_key.len() != KEY_LEN {
        return Err(CryptoError::InvalidLength {
            expected: KEY_LEN,
            got: root_key.len(),
        });
    }
    let hkdf = Kdf::new(Suite::V1, KEY_DERIVATION_SALT, root_key);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(&key_info(context), key.as_mut_slice())
        .map_err(|_| CryptoError::Backend("Drive envelope HKDF expand".into()))?;
    Ok(key)
}

fn build_header(
    context: DriveEnvelopeContextV1,
    nonce: &[u8; NONCE_LEN],
    ciphertext_len: u32,
) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&DriveObjectSuiteId::KutupDriveV1.as_u16().to_be_bytes());
    header.push(context.purpose.as_u8());
    header.push(0);
    header.extend_from_slice(&context.epoch.to_be_bytes());
    header.extend_from_slice(&context.revision.to_be_bytes());
    header.extend_from_slice(&context.object_id);
    header.extend_from_slice(&context.parent_id);
    header.extend_from_slice(nonce);
    header.extend_from_slice(&ciphertext_len.to_be_bytes());
    debug_assert_eq!(header.len(), HEADER_LEN);
    header
}

pub fn seal(plaintext: &[u8], root_key: &[u8], context: DriveEnvelopeContextV1) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    crate::primitives::random(&mut nonce);
    seal_with_nonce(plaintext, root_key, context, &nonce)
}

/// Deterministic-nonce entry point for checked-in vectors only.
pub fn seal_with_nonce(
    plaintext: &[u8],
    root_key: &[u8],
    context: DriveEnvelopeContextV1,
    nonce: &[u8],
) -> Result<Vec<u8>> {
    context.purpose.validate_plaintext_len(plaintext.len())?;
    let padded = match context.purpose.padding() {
        Some(policy) => policy.pad(plaintext)?,
        None => plaintext.to_vec(),
    };
    seal_body(&padded, root_key, context, nonce)
}

/// Seals `plaintext` as given (any padding already applied).
fn seal_body(
    plaintext: &[u8],
    root_key: &[u8],
    context: DriveEnvelopeContextV1,
    nonce: &[u8],
) -> Result<Vec<u8>> {
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::InvalidLength {
        expected: NONCE_LEN,
        got: nonce.len(),
    })?;
    let ciphertext_len = u32::try_from(plaintext.len() + TAG_LEN)
        .map_err(|_| CryptoError::InvalidInput("Drive envelope plaintext is too long".into()))?;
    let header = build_header(context, &nonce, ciphertext_len);
    let key = derive_key(root_key, context)?;
    let cipher = Aead::new(Suite::V1, key.as_slice())
        .map_err(|_| CryptoError::Backend("Drive envelope AEAD init".into()))?;
    let ciphertext = cipher
        .seal_with_nonce(&nonce, &header, plaintext)
        .map_err(|_| CryptoError::Backend("Drive envelope seal".into()))?;
    let mut envelope = header;
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

fn parse(envelope: &[u8]) -> Result<ParsedEnvelope<'_>> {
    if envelope.len() < HEADER_LEN + TAG_LEN + 1 || envelope.get(..MAGIC.len()) != Some(MAGIC) {
        return Err(CryptoError::TooShort);
    }
    let suite = DriveObjectSuiteId::try_from(u16::from_be_bytes([envelope[8], envelope[9]]))?;
    let purpose = DriveEnvelopePurpose::try_from(envelope[10])?;
    if envelope[11] != 0 {
        return Err(CryptoError::InvalidInput(
            "Drive envelope reserved byte is non-zero".into(),
        ));
    }
    let epoch = u32::from_be_bytes(envelope[12..16].try_into().expect("four-byte slice"));
    let revision = u64::from_be_bytes(envelope[16..24].try_into().expect("eight-byte slice"));
    if epoch == 0 || revision == 0 {
        return Err(CryptoError::InvalidInput(
            "Drive envelope epoch and revision must be non-zero".into(),
        ));
    }
    let object_id: [u8; 16] = envelope[24..40].try_into().expect("sixteen-byte slice");
    let parent_id: [u8; 16] = envelope[40..56].try_into().expect("sixteen-byte slice");
    let ciphertext_len = u32::from_be_bytes(envelope[80..84].try_into().expect("four-byte slice"));
    let ciphertext_len_usize = usize::try_from(ciphertext_len)
        .map_err(|_| CryptoError::InvalidInput("Drive envelope ciphertext is too long".into()))?;
    if HEADER_LEN.checked_add(ciphertext_len_usize) != Some(envelope.len()) {
        return Err(CryptoError::InvalidInput(
            "Drive envelope ciphertext length is invalid".into(),
        ));
    }
    purpose.validate_sealed_len(ciphertext_len_usize.saturating_sub(TAG_LEN))?;
    Ok(ParsedEnvelope {
        header: DriveEnvelopeHeaderV1 {
            suite,
            context: DriveEnvelopeContextV1 {
                purpose,
                epoch,
                revision,
                object_id,
                parent_id,
            },
            ciphertext_len,
        },
        aad: &envelope[..HEADER_LEN],
        nonce: &envelope[56..80],
        ciphertext: &envelope[HEADER_LEN..],
    })
}

pub fn inspect(envelope: &[u8]) -> Result<DriveEnvelopeHeaderV1> {
    Ok(parse(envelope)?.header)
}

pub fn validate(envelope: &[u8], expected: DriveEnvelopeContextV1) -> Result<()> {
    if parse(envelope)?.header.context != expected {
        return Err(CryptoError::InvalidInput(
            "Drive envelope context does not match".into(),
        ));
    }
    Ok(())
}

pub fn open(envelope: &[u8], root_key: &[u8], expected: DriveEnvelopeContextV1) -> Result<Vec<u8>> {
    let parsed = parse(envelope)?;
    if parsed.header.context != expected {
        return Err(CryptoError::AuthFailed);
    }
    let key = derive_key(root_key, expected)?;
    let cipher = Aead::new(Suite::V1, key.as_slice())
        .map_err(|_| CryptoError::Backend("Drive envelope AEAD init".into()))?;
    let body = cipher
        .open_with_nonce(parsed.nonce, parsed.aad, parsed.ciphertext)
        .map_err(|_| CryptoError::AuthFailed)
        .map(crate::primitives::into_vec)?;
    let plaintext = match expected.purpose.padding() {
        Some(policy) => policy.unpad(body)?,
        None => body,
    };
    expected.purpose.validate_plaintext_len(plaintext.len())?;
    Ok(plaintext)
}

/// An envelope sealed as given, without the purpose's checks or padding:
/// for negative vectors only, which need well-encrypted envelopes of the
/// wrong shape.
#[cfg(any(test, feature = "test-vectors"))]
pub fn seal_unchecked_for_vectors(
    body: &[u8],
    root_key: &[u8],
    context: DriveEnvelopeContextV1,
    nonce: &[u8],
) -> Result<Vec<u8>> {
    seal_body(body, root_key, context, nonce)
}

pub fn seal_b64(
    plaintext: &[u8],
    root_key: &[u8],
    context: DriveEnvelopeContextV1,
) -> Result<String> {
    Ok(base64::engine::general_purpose::STANDARD.encode(seal(plaintext, root_key, context)?))
}

pub fn open_b64(
    envelope_b64: &str,
    root_key: &[u8],
    expected: DriveEnvelopeContextV1,
) -> Result<Vec<u8>> {
    let envelope = base64::engine::general_purpose::STANDARD.decode(envelope_b64)?;
    if base64::engine::general_purpose::STANDARD.encode(&envelope) != envelope_b64 {
        return Err(CryptoError::InvalidInput(
            "Drive envelope must use canonical base64".into(),
        ));
    }
    open(&envelope, root_key, expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(purpose: DriveEnvelopePurpose) -> DriveEnvelopeContextV1 {
        DriveEnvelopeContextV1::new(
            purpose,
            7,
            11,
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
        )
        .unwrap()
    }

    #[test]
    fn purpose_context_and_epoch_are_both_key_and_aad_bound() {
        let scope = context(DriveEnvelopePurpose::CollectionName);
        let envelope = seal_with_nonce(b"projects", &[0x33; 32], scope, &[0x44; 24]).unwrap();
        assert_eq!(inspect(&envelope).unwrap().context, scope);
        assert_eq!(open(&envelope, &[0x33; 32], scope).unwrap(), b"projects");

        let mut moved = scope;
        moved.revision += 1;
        assert!(open(&envelope, &[0x33; 32], moved).is_err());
        moved = scope;
        moved.epoch += 1;
        assert!(open(&envelope, &[0x33; 32], moved).is_err());
        moved = scope;
        moved.object_id = [0u8; 16];
        assert!(open(&envelope, &[0x33; 32], moved).is_err());
    }

    #[test]
    fn unknown_fields_lengths_and_tampering_fail_closed() {
        let scope = context(DriveEnvelopePurpose::FileKey);
        let envelope = seal_with_nonce(&[0x55; 32], &[0x33; 32], scope, &[0x44; 24]).unwrap();

        let mut unknown_suite = envelope.clone();
        unknown_suite[9] = 2;
        assert!(inspect(&unknown_suite).is_err());
        let mut reserved = envelope.clone();
        reserved[11] = 1;
        assert!(inspect(&reserved).is_err());
        let mut tampered = envelope.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&tampered, &[0x33; 32], scope).is_err());
        let mut trailing = envelope;
        trailing.push(0);
        assert!(inspect(&trailing).is_err());
    }

    #[test]
    fn purpose_limits_and_canonical_uuid_are_strict() {
        let scope = context(DriveEnvelopePurpose::CollectionKey);
        assert!(seal(&[0u8; 31], &[0u8; 32], scope).is_err());
        assert!(DriveEnvelopeContextV1::new(
            DriveEnvelopePurpose::CollectionName,
            1,
            1,
            "11111111-1111-4111-8111-111111111111",
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
                .to_uppercase()
                .as_str(),
        )
        .is_err());
    }

    #[test]
    fn an_owner_key_opens_only_under_its_drive_root_and_generation() {
        let folder = "11111111-1111-4111-8111-111111111111";
        let owner = "22222222-2222-4222-8222-222222222222";
        let root = DriveRoot::from_bytes([0x21; 32]);
        let first = RootGeneration::FIRST;
        let second = RootGeneration::new(2).unwrap();
        let scope = DriveEnvelopeContextV1::owner_collection_key(folder, owner, 3, first).unwrap();
        assert_eq!(scope.revision, 1);
        assert_eq!(scope.drive_root_generation().unwrap(), first);
        let sealed = seal_under_drive_root(&[0x55; 32], &root, scope).unwrap();
        assert_eq!(
            inspect(
                &base64::engine::general_purpose::STANDARD
                    .decode(&sealed)
                    .unwrap()
            )
            .unwrap()
            .context
            .drive_root_generation()
            .unwrap(),
            first
        );
        assert_eq!(
            open_under_drive_root(&sealed, &root, scope)
                .unwrap()
                .as_slice(),
            &[0x55; 32]
        );
        // Another root, another generation, another epoch: refused.
        assert!(open_under_drive_root(&sealed, &DriveRoot::from_bytes([0x22; 32]), scope).is_err());
        let later = DriveEnvelopeContextV1::owner_collection_key(folder, owner, 3, second).unwrap();
        assert!(open_under_drive_root(&sealed, &root, later).is_err());
        let rotated =
            DriveEnvelopeContextV1::owner_collection_key(folder, owner, 4, first).unwrap();
        assert!(open_under_drive_root(&sealed, &root, rotated).is_err());
        // A link's owner copy is a different thing.
        let link = DriveEnvelopeContextV1::owner_link_key(folder, owner, first).unwrap();
        assert_eq!((link.epoch, link.revision), (1, 1));
        assert!(open_under_drive_root(&sealed, &root, link).is_err());
        // Only the owner purposes go under the Drive root.
        let name =
            DriveEnvelopeContextV1::new(DriveEnvelopePurpose::CollectionName, 1, 1, folder, owner)
                .unwrap();
        assert!(seal_under_drive_root(b"x", &root, name).is_err());
    }

    #[test]
    fn a_file_link_opens_only_for_its_file_owner_and_generation() {
        let file = "11111111-1111-4111-8111-111111111111";
        let owner = "22222222-2222-4222-8222-222222222222";
        let other = "33333333-3333-4333-8333-333333333333";
        let (file_key, link_key) = ([0x55; 32], [0x66; 32]);
        let scope = DriveEnvelopeContextV1::public_link_file_key(file, owner, 3).unwrap();
        assert_eq!(scope.purpose, DriveEnvelopePurpose::PublicLinkFileKey);
        let sealed = seal_b64(&file_key, &link_key, scope).unwrap();
        assert_eq!(open_b64(&sealed, &link_key, scope).unwrap(), file_key);
        for wrong in [
            DriveEnvelopeContextV1::public_link_file_key(file, owner, 4).unwrap(),
            DriveEnvelopeContextV1::public_link_file_key(other, owner, 3).unwrap(),
            DriveEnvelopeContextV1::public_link_file_key(file, other, 3).unwrap(),
            // A folder link's wrap is a different thing.
            DriveEnvelopeContextV1::new(
                DriveEnvelopePurpose::PublicLinkCollectionKey,
                3,
                1,
                file,
                owner,
            )
            .unwrap(),
        ] {
            assert!(open_b64(&sealed, &link_key, wrong).is_err());
        }
        // Only a key fits.
        assert!(seal_b64(b"short", &link_key, scope).is_err());
    }

    #[test]
    fn an_album_opens_a_photo_only_as_itself() {
        let file = "11111111-1111-4111-8111-111111111111";
        let album = "22222222-2222-4222-8222-222222222222";
        let other = "33333333-3333-4333-8333-333333333333";
        let (file_key, album_key) = ([0x55; 32], [0x77; 32]);
        let scope = DriveEnvelopeContextV1::album_file_key(file, album, 2, 3).unwrap();
        assert_eq!(scope.purpose, DriveEnvelopePurpose::AlbumFileKey);
        let sealed = seal_b64(&file_key, &album_key, scope).unwrap();
        assert_eq!(open_b64(&sealed, &album_key, scope).unwrap(), file_key);
        for wrong in [
            DriveEnvelopeContextV1::album_file_key(file, album, 1, 3).unwrap(),
            DriveEnvelopeContextV1::album_file_key(file, album, 2, 4).unwrap(),
            DriveEnvelopeContextV1::album_file_key(other, album, 2, 3).unwrap(),
            DriveEnvelopeContextV1::album_file_key(file, other, 2, 3).unwrap(),
            // A folder's wrap of a file key is a different thing.
            DriveEnvelopeContextV1::new(DriveEnvelopePurpose::FileKey, 2, 3, file, album).unwrap(),
        ] {
            assert!(open_b64(&sealed, &album_key, wrong).is_err());
        }
        assert!(seal_b64(b"short", &album_key, scope).is_err());
    }
}
