# Photos: type filters and album details (proposal)

Status: **proposed 2026-12-02**, for the user's approval. Nothing is built yet.

This covers two gaps from docs/plans/photos-parity.md that change what is sealed, so they get a note first:

- **Gap 4:** type filters (videos, live, screenshots, RAW, panoramas, motion photos, portraits, selfies).
- **Gap 6:** album cover, description, photo order, and the sort of the album list.

## 1. Type filters (Proton's `PhotoTag`)

Proton's filter row has All, Favorites, Screenshots, Videos, Live photos, Motion photos, Selfies, Portraits, Bursts, Panoramas and RAW (`Tags.tsx`). Its upload detects them in `tagDetector.ts`:

- **From the file:** RAW (by type or extension), Videos (by type), Screenshots (an XMP comment, or "screenshot" in the name).
- **From XMP:** Panoramas (`ProjectionType` equirectangular), Motion photos (`MotionPhoto` 1), Portraits (Android's `SpecialTypeID` PORTRAIT).
- **From Apple's maker note:** Portraits and Selfies.

**Kutup proposal:**

- **Read from what Kutup already holds, so nothing new is stored:**
  - Videos: `kind`.
  - Live photos: `live`.
  - RAW: the extension, as the viewer already reads it.
  - Screenshots: "screenshot" in the name. Proton's XMP comment needs stored tags; see below.
- **Stored as tags:** Panoramas, Motion photos, Portraits and Selfies need the XMP and the maker note, read once at upload. The media record (`MediaMetadataV1`, sealed in the file's metadata) gains an optional `tags` list, with values `screenshot`, `panorama`, `motion`, `portrait`, `selfie`.
  - **Old clients:** the record already keeps fields a newer writer added (`extra`), so they read and rewrite it without losing tags. This is format-evolution rule 3: no new suite, and no wipe.
  - **Rust owns it:** `kutup-crypto` `file_metadata` gains the field and its limits (at most 8 tags, each one of the known words, unknown words kept as they are). The vectors gain a record with tags.
  - **Photos uploaded before this:** `catchUp.ts`, which already re-reads an original on this device when its record lacks details, also reads the tags. A library fills in as its photos are opened or caught up.
- **The filter row:** chips above the timeline, as Proton's: All, Favourites, Videos, Live, Screenshots, RAW, Panoramas, Portraits, Selfies, Motion photos.
  - A chip shows only when the library has at least one such photo.
  - Bursts are left out: they need grouping by burst id, Proton's newest.

## 2. Album details (Ente's and Proton's)

- **Ente:** an album has a cover photo, a sort order (newest first, oldest first) and a name. The album list sorts by name, newest or oldest.
- **Proton:** albums have a cover photo; the list sorts by recent or name.

An album is a Drive collection whose name is sealed in its name envelope (`ownedCollection.ts`, `nameEnvelope`). It holds only the name.

**Kutup proposal:**

- **Album record:** a sealed **album record** beside the name, `albumMetadataV1`. It holds:
  - `description`: up to 1000 characters;
  - `coverFileId`: a file of the album;
  - `order`: `newest`, `oldest` or `added`.

  It is sealed under the album's key like its items, so members read it and only those who may edit the album write it. It sits on the collection with a revision, like the name.
  - **Schema:** one nullable column on the collection plus its revision. This is additive, which is fine after the wipe.
  - **Format:** a new sealed record kind in `kutup-crypto`, with vectors.
- **Cover:** "Set as cover" in an album photo's menu. Without a cover, the newest photo is shown, as today.
- **Album list sort:** this is the account's preference, not the album's. It goes in the Photos library record the account already keeps (`photos.records.library`): name, recently added, newest or oldest.

## Slices

1. **Derived filters, no format change:** the filter row with Videos, Live, Screenshots by name, RAW, and Favourites.
2. **Media tags:** the format field, upload detection (XMP and maker note), catch-up for existing photos, and the remaining chips.
3. **Album record:** schema and format, then description, cover and order.
4. **Album list sort,** in the library record.

## Questions for the user

1. **Screenshots by name alone in slice 1**, before tags exist, as a first step: fine, or wait for the tags so they are found the way Proton finds them?
2. **Album order:** `newest`, `oldest` and `added` (Ente has the first two; `added` is the order photos were put in). Keep all three?
3. **Description length:** 1000 characters (Ente has no description; Proton's albums have none either), or leave the description out?
