-- An album's record (docs/plans/photos-tags-album-details.md, slice 3): its
-- cover and photo order, sealed under the album's key of `key_epoch` (Drive
-- envelope purpose 16). Only the owner writes it; each write advances the
-- revision by one. It goes with its album.
CREATE TABLE photos_album_records (
    album_id uuid PRIMARY KEY REFERENCES drive_collections(id) ON DELETE CASCADE,
    envelope bytea NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    key_epoch integer NOT NULL CHECK (key_epoch > 0),
    updated_at timestamptz NOT NULL DEFAULT NOW()
);
