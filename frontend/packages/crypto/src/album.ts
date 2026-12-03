import { toBase64 } from './base64'
import { openDriveEnvelope, sealDriveEnvelope, DRIVE_ENVELOPE_PURPOSE } from './driveEnvelope'
import { getCryptoWasm } from './rustWasm'

/**
 * A photo in an album (docs/plans/photos.md): the album holds a reference
 * to the file and the file's key sealed under the album's key, bound to the
 * file, the album, the album's key epoch and the file key's generation.
 */
export interface AlbumFileContextV1 {
  fileId: string
  albumId: string
  albumEpoch: number
  generation: number
}

function context(c: AlbumFileContextV1) {
  return {
    purpose: DRIVE_ENVELOPE_PURPOSE.albumFileKey,
    epoch: c.albumEpoch,
    revision: BigInt(c.generation),
    objectId: c.fileId,
    parentId: c.albumId,
  } as const
}

export function sealAlbumFileKeyV1(fileKey: Uint8Array, albumKey: Uint8Array, c: AlbumFileContextV1): Promise<string> {
  return sealDriveEnvelope(fileKey, albumKey, context(c))
}

/** Open only as exactly the file, album, epoch and generation its row names. */
export function openAlbumFileKeyV1(envelope: string, albumKey: Uint8Array, c: AlbumFileContextV1): Promise<Uint8Array> {
  return openDriveEnvelope(envelope, albumKey, context(c))
}

/** How an album's photos are ordered: by the time taken, or by when each was put in. */
export type AlbumOrder = 'newest' | 'oldest' | 'added'

/**
 * An album's record (docs/plans/photos-tags-album-details.md): its cover and
 * the order of its photos. An opened record also carries whatever a newer
 * client added, which a spread keeps for the next seal
 * (docs/plans/format-evolution.md). Rust owns the format.
 */
export interface AlbumRecordV1 {
  v?: number
  coverFileId?: string
  order: AlbumOrder
}

/** Where a record sits: the album, its owner, the key epoch it is sealed at and its revision. */
export interface AlbumRecordContextV1 {
  albumId: string
  ownerId: string
  epoch: number
  revision: number
}

export async function sealAlbumRecordV1(record: AlbumRecordV1, albumKey: Uint8Array, c: AlbumRecordContextV1): Promise<string> {
  return (await getCryptoWasm()).sealAlbumRecord(
    JSON.stringify({ v: 1, ...record }),
    toBase64(albumKey),
    c.epoch,
    c.revision,
    c.albumId,
    c.ownerId,
  )
}

/** Open only as exactly the album, owner, epoch and revision its row names. */
export async function openAlbumRecordV1(envelope: string, albumKey: Uint8Array, c: AlbumRecordContextV1): Promise<AlbumRecordV1> {
  const text = (await getCryptoWasm()).openAlbumRecord(envelope, toBase64(albumKey), c.epoch, c.revision, c.albumId, c.ownerId)
  return JSON.parse(text) as AlbumRecordV1
}
