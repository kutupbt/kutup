# Photos: type filters and album details (proposal)

Status: **approved 2026-12-02**, with the user's answers below. Slices 1 and 2 built on `feat/photos-editor`.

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
3. **Album record:** schema and format, then cover and order.
4. **Album list sort,** in the library record.

## Decisions (the user, 2026-12-02)

1. **Screenshots:** found by "screenshot" in the name in slice 1; slice 2 adds Proton's XMP comment through the tags.
2. **Album order:** `newest`, `oldest` and `added`.
3. **Description:** left out, as in Ente and Proton. The album record holds the cover and the order only.

## As built (2026-12-02)

- **Slice 1:** the timeline's chips (`timeline/types.ts`), the type kept in `?type=`.
- **Slice 2:** `MediaMetadataV1.tags` in `kutup-crypto` (`MAX_TAGS` 8, `MAX_TAG_CHARS` 16, lowercase letters, digits and hyphens, once each), with a canonical vector. Detection is `photoTags` in `packages/files/src/media/exif.ts`. Two limits:
  - **Selfies:** found from an EXIF lens model naming the front camera, because ExifReader leaves Apple's maker note undecoded.
  - **Apple portraits:** not found yet, for the same reason. Android portraits are found.
