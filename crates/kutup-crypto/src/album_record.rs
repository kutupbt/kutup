//! An album's record (docs/plans/photos-tags-album-details.md, slice 3): its
//! cover photo and the order of its photos, beside its name. It is sealed as
//! a Drive envelope (purpose `AlbumRecord`) under the album's key of the
//! epoch it was written at: object = album, parent = owner, epoch = that key
//! epoch, revision = the record's revision. Members read it with the key of
//! that epoch (an older one by the key chain); only the owner writes it.
//!
//! The server learns that an album has a record and how often it changes,
//! never the cover or the order (the plaintext is padded to name buckets).

use serde::{Deserialize, Serialize};

use crate::drive_object::parse_canonical_uuid;
use crate::error::{CryptoError, Result};
use crate::format::{self, Extra};

/// The newest album record version this reader knows.
pub const ALBUM_RECORD_VERSION: u16 = 1;
/// A record is a few fields; a newer writer's additions fit too.
pub const MAX_ALBUM_RECORD_BYTES: usize = 1024;

/// How an album's photos are ordered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlbumOrder {
    /// By the time taken, newest first (the default, as before records).
    #[default]
    Newest,
    /// By the time taken, oldest first.
    Oldest,
    /// By when each photo was put in the album, latest first.
    Added,
}

/// What the record holds: `v` first (docs/plans/format-evolution.md), then
/// the cover (a file id, or none for the newest photo) and the order, then
/// any fields a newer writer added, kept and written back.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlbumRecordV1 {
    pub v: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cover_file_id: Option<String>,
    pub order: AlbumOrder,
    #[serde(flatten, default, skip_serializing_if = "Extra::is_empty")]
    pub extra: Extra,
}

impl Default for AlbumRecordV1 {
    fn default() -> Self {
        Self {
            v: ALBUM_RECORD_VERSION,
            min: None,
            cover_file_id: None,
            order: AlbumOrder::Newest,
            extra: Extra::new(),
        }
    }
}

impl AlbumRecordV1 {
    pub fn validate(&self) -> Result<()> {
        format::check_version("album record", self.v, self.min, ALBUM_RECORD_VERSION)?;
        format::check_extra("album record", &self.extra)?;
        if let Some(id) = &self.cover_file_id {
            parse_canonical_uuid(id, "album cover")?;
        }
        Ok(())
    }
}

pub fn encode_album_record(record: &AlbumRecordV1) -> Result<Vec<u8>> {
    record.validate()?;
    let bytes = serde_json::to_vec(record)
        .map_err(|_| CryptoError::InvalidInput("encode album record".into()))?;
    if bytes.len() > MAX_ALBUM_RECORD_BYTES {
        return Err(CryptoError::InvalidInput("album record is too long".into()));
    }
    Ok(bytes)
}

/// The record as stored: *newer than me* when its minimum reader is above
/// this one, refused when corrupt, unknown fields kept.
pub fn decode_album_record(bytes: &[u8]) -> Result<AlbumRecordV1> {
    if bytes.len() > MAX_ALBUM_RECORD_BYTES {
        return Err(CryptoError::InvalidInput("album record is too long".into()));
    }
    format::check_json_version("album record", bytes, ALBUM_RECORD_VERSION)?;
    let record: AlbumRecordV1 = serde_json::from_slice(bytes)
        .map_err(|_| CryptoError::InvalidInput("album record is not valid".into()))?;
    record.validate()?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn the_record_is_canonical() {
        let record = AlbumRecordV1 {
            cover_file_id: Some(A.into()),
            order: AlbumOrder::Added,
            ..Default::default()
        };
        let bytes = encode_album_record(&record).unwrap();
        assert_eq!(
            std::str::from_utf8(&bytes).unwrap(),
            format!(r#"{{"v":1,"coverFileId":"{A}","order":"added"}}"#)
        );
        assert_eq!(decode_album_record(&bytes).unwrap(), record);
        assert_eq!(
            encode_album_record(&AlbumRecordV1::default()).unwrap(),
            br#"{"v":1,"order":"newest"}"#
        );
        for bad in [
            r#"{"v":1,"coverFileId":"x","order":"newest"}"#,
            r#"{"v":1,"coverFileId":"22222222-2222-4222-8222-22222222222A","order":"newest"}"#,
            r#"{"v":1,"order":"sideways"}"#,
            r#"{"v":1}"#,
            r#"{"order":"newest"}"#,
            "garbage",
        ] {
            assert!(
                !decode_album_record(bad.as_bytes()).unwrap_err().is_newer(),
                "{bad}"
            );
        }
        // A newer writer's fields survive this reader's rewrite.
        let newer = decode_album_record(br#"{"v":1,"order":"oldest","title":{"x":1}}"#).unwrap();
        assert_eq!(
            encode_album_record(&newer).unwrap(),
            br#"{"v":1,"order":"oldest","title":{"x":1}}"#
        );
        for newer in [
            &br#"{"v":2,"order":"newest"}"#[..],
            br#"{"v":3,"min":2,"sort":"x"}"#,
        ] {
            assert!(decode_album_record(newer).unwrap_err().is_newer());
        }
        let long = format!(r#"{{"v":1,"order":"newest","x":"{}"}}"#, "a".repeat(1100));
        assert!(decode_album_record(long.as_bytes()).is_err());
    }
}
