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

## Slice 3 as built

- **Format:** `kutup-crypto` `album_record`: `{"v":1,"coverFileId"?,"order"}`,
  `order` one of `newest`, `oldest`, `added`; a newer writer's fields are
  kept; at most 1 KiB. It is sealed as Drive envelope purpose 16
  (`AlbumRecord`): object = album, parent = owner, epoch = the album key's
  epoch when written, revision = the record's revision; padded to name
  buckets. Vectors: `crypto.json` `albumRecord`; WASM `sealAlbumRecord`,
  `openAlbumRecord` (the generic envelope path refuses the purpose).
- **Schema:** its own table, `photos_album_records` (album, envelope,
  revision, key epoch), not columns on `drive_collections`: folders never
  carry it, and the collection row, federation invites and rotation stay as
  they are. It goes with its album (`ON DELETE CASCADE`).
- **Writes:** `PUT /api/v1/photos/albums/:id/record`, the owner only, sealed
  at the album's current epoch, one revision above the stored one.
- **Rotation:** the record stays at the epoch it was sealed at. Members open
  it with that epoch's key through the album's key history; the owner's app
  seals it again at the new epoch when it next lists its albums. A public
  link reads it only at the link's epoch, so between a rotation and that
  re-seal a link shows the album newest first.
- **Reads:** the album list (owner and members), `GET …/album-record` across
  servers (a server without it answers `404`: newest first), and the public
  link's share info. Items carry `addedAt` on every path, for the `added`
  order.
- **App:** the album menu's "Sort photos" (owner), "Set as cover" in the
  selection menu (owner, one photo). `added` shows one grid without day
  headings; `oldest` keeps them. Without a record, or one that does not
  open, an album shows as before.
- **Tests:** `album_record` unit tests and vectors (Rust and WASM),
  `albums_live` (owner only, revision by one, current epoch, exact context,
  members read it, it goes with the album), `order.test.ts`, and spec 121's
  "an album keeps its owner's order and cover".
- **Not covered by a test:** the cross-server read (`…/album-record`) and
  `addedAt` on federated items. No test crosses servers for albums yet (their
  items have none either); a two-server album case in
  `scripts/test-chat-federation.sh` would cover both.

## Slice 4 as built

- The Photos library record (`photos_library`) gains `albumSort`: `updated`
  (the default: the album changed last, photos put in or renamed, first),
  `name`, `newest` or `oldest` (by when the album was made). It is a typed
  field after the marks; an older reader keeps it among the fields it does
  not know, as format-evolution rule 3 says. No schema, no new record.
- The Albums page's "Sort" menu sets it; every device of the account
  follows. Ties fall to the name.
- Tests: the record's unit test, `order.test.ts`, and the end of spec 121's
  album test (the sort survives a reload).

## Decisions (the user, 2026-12-02)

1. **Screenshots:** found by "screenshot" in the name in slice 1; slice 2 adds Proton's XMP comment through the tags.
2. **Album order:** `newest`, `oldest` and `added`.
3. **Description:** left out, as in Ente and Proton. The album record holds the cover and the order only.

## As built (2026-12-02)

- **Slice 1:** the timeline's chips (`timeline/types.ts`), the type kept in `?type=`.
- **Slice 2:** `MediaMetadataV1.tags` in `kutup-crypto` (`MAX_TAGS` 8, `MAX_TAG_CHARS` 16, lowercase letters, digits and hyphens, once each), with a canonical vector. Detection is `photoTags` in `packages/files/src/media/exif.ts`. Two limits:
  - **Selfies:** found from an EXIF lens model naming the front camera, because ExifReader leaves Apple's maker note undecoded.
  - **Apple portraits:** not found yet, for the same reason. Android portraits are found.
