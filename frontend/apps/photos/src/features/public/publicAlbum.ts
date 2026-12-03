import { openFileMetadataV1, openPublicLinkCollectionKeyV1 } from '@kutup/crypto'
import { openAlbumFileKeyV1, openAlbumRecordV1, type AlbumRecordV1 } from '@kutup/crypto/album'
import { DRIVE_ENVELOPE_PURPOSE, openDriveEnvelope } from '@kutup/crypto/driveEnvelope'
import { toDriveFile } from '@kutup/drive-core/files'
import { currentContentOf } from '@kutup/drive-core/keyring'
import { acceptFileMetadata } from '@kutup/drive-core/metadataGuard'
import type { DriveFile } from '@kutup/drive-core/model'
import { thumbnailUrl } from '@kutup/drive-core/thumbnails'
import { fetchDecryptedChunks } from '@kutup/files/download/fetchDecrypt'
import { openPublicPlayback, type Playback, type PlaybackFallback } from '@kutup/drive-core/playback'
import { mediaKindOf } from '@kutup/files/media'
import type { MediaMetadataV1 } from '@kutup/crypto'
import { resolveApiBase } from '@kutup/session/apiBase'
import api from '@kutup/session/client'
import { getAccessToken } from '@kutup/session/store'
import type { FileRow } from '@kutup/session/api-types'
import { joinLivePhotos, type Photo } from '../library/library'
import { inAlbumOrder } from '../albums/order'
import { parseLinkFragment } from '@kutup/crypto/linkFragment'
import { goToLinkHome } from '@kutup/session/apps'
import { forgetLink, linkHeaders, linkKeyOf, linkPasswordFailure, linkRetryAfter, unlockLink } from '@kutup/drive-core/publicLinkPassword'

// An album's public link (docs/plans/photos.md): the album key sealed under
// a link key that lives only in the URL fragment, so the server never holds
// it; the page opens the album and its photos in the browser.

export type PublicFailure =
  | 'missingKey'
  | 'newerLink'
  | 'notFound'
  | 'expired'
  | 'removed'
  | 'blocked'
  | 'blockedLegal'
  | 'sharingOff'
  | 'signInRequired'
  | 'badKey'
  | 'notAlbum'
  | 'passwordRequired'
  | 'passwordWrong'
  | 'passwordLocked'
  | 'other'

export class PublicAlbumError extends Error {
  constructor(
    public readonly failure: PublicFailure,
    /** A locked link's wait, in seconds (`Retry-After`). */
    public readonly retryAfter: number | null = null,
  ) {
    super(failure)
  }
}

interface ShareInfo {
  id: string
  /** The link key's revision; a protected link's key envelope is bound to it. */
  keyRevision: number
  /** A protected link opened with its password (docs/plans/drive-link-password.md). */
  passwordLinkKeyEnvelope?: string
  shareType: string
  targetId: string
  collectionKeyEnvelope: string
  collectionKeyEpoch: number
  ownerAccountId: string
  /** Who shared it (`alice@example.org`): the page says so. */
  ownerAccount: string
  expiresAt: string | null
  collectionKind?: string
  nameEnvelope?: string
  nameRevision?: number
  /** The album's cover and photo order, sealed under its key of `keyEpoch`. */
  albumRecord?: { envelope: string; revision: number; keyEpoch: number }
}

interface PublicItem {
  file: Omit<FileRow, 'uploaderAccountId' | 'updatedAt' | 'thumbnails'>
  thumbnails: DriveFile['thumbnails']
  fileKeyEnvelope: string
  keyGeneration: number
  albumEpoch: number
  addedAt?: string
}

/** A photo as the link page shows it: a library photo without a folder of its own. */
export type PublicPhoto = Photo

export interface PublicAlbum {
  name: string
  /** Who shared it (`alice@example.org`). */
  owner: string
  photos: PublicPhoto[]
}

/** The link's secret, from the fragment (`#v1.…`), which browsers never send. */
function linkKey(): Uint8Array | null {
  const fragment = parseLinkFragment(window.location.hash)
  if (fragment.kind === 'newer') throw new PublicAlbumError('newerLink')
  return fragment.kind === 'key' ? fragment.key : null
}

const base = (token: string) => `/drive/public-links/${encodeURIComponent(token)}`

/** The album, opened with the fragment's secret; a protected link needs `password` too (the page asks for it). */
export async function loadPublicAlbum(token: string, password?: string): Promise<PublicAlbum> {
  const secret = linkKey()
  if (!secret) throw new PublicAlbumError('missingKey')
  let share: ShareInfo
  try {
    if (password) await unlockLink(token, secret, password)
    share = (await api.get<ShareInfo>(base(token), { headers: linkHeaders(token) })).data
  } catch (error) {
    const refused = linkPasswordFailure(error)
    if (refused) {
      if (refused !== 'passwordLocked') forgetLink(token)
      throw new PublicAlbumError(refused, linkRetryAfter(error))
    }
    const response = (error as { response?: { status?: number; data?: { code?: unknown } } }).response
    const status = response?.status
    const code = response?.data?.code
    // The server's controls on public links (docs/plans/server-personal-data.md, A11).
    if (code === 'linkBlocked') throw new PublicAlbumError(status === 451 ? 'blockedLegal' : 'blocked')
    if (code === 'sharingOff') throw new PublicAlbumError('sharingOff')
    if (code === 'signInRequired') throw new PublicAlbumError('signInRequired')
    // Taken down by the server's administrators: `410` `linkRemoved`.
    const gone = code === 'linkRemoved' ? 'removed' : 'expired'
    throw new PublicAlbumError(status === 404 ? 'notFound' : status === 410 ? gone : 'other')
  }
  // A folder's or a file's link shows in Drive (docs/plans/api-surface.md §7).
  if (share.collectionKind !== 'album' && (await goToLinkHome('drive', token))) return new Promise<PublicAlbum>(() => undefined)
  if (share.collectionKind !== 'album' || !share.nameEnvelope || !share.nameRevision) throw new PublicAlbumError('notAlbum')
  let albumKey: Uint8Array
  let name: string
  try {
    const key = await linkKeyOf(token, share, secret)
    albumKey = await openPublicLinkCollectionKeyV1(share.collectionKeyEnvelope, key, {
      collectionId: share.targetId,
      ownerAccountId: share.ownerAccountId,
      epoch: share.collectionKeyEpoch,
    })
    name = new TextDecoder().decode(
      await openDriveEnvelope(share.nameEnvelope, albumKey, {
        purpose: DRIVE_ENVELOPE_PURPOSE.collectionName,
        epoch: share.collectionKeyEpoch,
        revision: BigInt(share.nameRevision),
        objectId: share.targetId,
        parentId: share.ownerAccountId,
      }),
    )
  } catch {
    throw new PublicAlbumError('badKey')
  }
  const { data } = await api.get<PublicItem[]>(`${base(token)}/album`, { headers: linkHeaders(token) })
  const photos = await Promise.all(
    data.map(async (item): Promise<PublicPhoto | null> => {
      try {
        if (item.keyGeneration !== item.file.keyGeneration) return null
        const fileKey = await openAlbumFileKeyV1(item.fileKeyEnvelope, albumKey, {
          fileId: item.file.id,
          albumId: share.targetId,
          albumEpoch: item.albumEpoch,
          generation: item.keyGeneration,
        })
        const metadata = await openFileMetadataV1(item.file, fileKey)
        // Older metadata than this device has seen of the file does not open.
        await acceptFileMetadata(item.file.id, item.file.metadataRevision)
        const kind = mediaKindOf(metadata.name, metadata.mimeType)
        if (!kind) return null
        const file = toDriveFile({ ...item.file, thumbnails: item.thumbnails }, { fileKey, metadata })
        const media: MediaMetadataV1 | null = file.media
        const taken = media?.takenAt
        return {
          id: file.id,
          // No folder here: the link reaches the photo, nothing around it.
          folder: {
            source: 'shared', id: item.file.collectionId, parentId: null, name: null, key: null, keyEpoch: item.file.keyEpoch,
            ownerAccountId: share.ownerAccountId, ownerAuthorityPublicKey: '', epochStatementHash: '', nameRevision: 1, color: null,
            createdAt: item.file.createdAt, updatedAt: item.file.createdAt, ownerAccount: null,
            canUpload: false, canDelete: false, canManage: false, isRoot: false,
          },
          file,
          kind,
          media,
          takenAt: taken ?? Date.parse(item.file.createdAt),
          takenOffset: taken !== undefined ? media?.takenOffset : undefined,
          dated: taken !== undefined,
          addedAt: item.addedAt,
        }
      } catch {
        return null
      }
    }),
  )
  const shown = joinLivePhotos(photos.filter((p): p is PublicPhoto => Boolean(p)))
  return { name, owner: share.ownerAccount, photos: inAlbumOrder(shown, (await publicRecord(share, albumKey))?.order) }
}

/**
 * The album's record when it is sealed at the link's epoch. One sealed
 * before the album moved to a new key is left out until its owner seals it
 * again (they do when they next open their albums): the photos show newest
 * first meanwhile.
 */
async function publicRecord(share: ShareInfo, albumKey: Uint8Array): Promise<AlbumRecordV1 | null> {
  const wire = share.albumRecord
  if (!wire || wire.keyEpoch !== share.collectionKeyEpoch) return null
  try {
    return await openAlbumRecordV1(wire.envelope, albumKey, {
      albumId: share.targetId,
      ownerId: share.ownerAccountId,
      epoch: wire.keyEpoch,
      revision: wire.revision,
    })
  } catch {
    return null
  }
}

/** A photo's thumbnail through the link. */
export function publicThumbnail(token: string, photo: PublicPhoto, variant: 'sm' | 'lg'): Promise<string | null> {
  return thumbnailUrl(photo.file, variant, `${base(token)}/files/${photo.id}/thumbnails/${variant}`)
}

/** A photo's content through the link, decrypted as it streams. */
export async function readPublicOriginal(token: string, photo: PublicPhoto, signal?: AbortSignal): Promise<Blob> {
  const file = photo.file
  const current = await currentContentOf(file)
  const url = `${await resolveApiBase()}${base(token)}/files/${file.id}/download`
  const parts: BlobPart[] = []
  for await (const { plain } of fetchDecryptedChunks(url, current.fileKey, current.expected, getAccessToken() ?? '', signal, linkHeaders(token))) {
    parts.push(new Blob([plain as BlobPart]))
  }
  return new Blob(parts, { type: file.mimeType })
}

/**
 * A video through the link, for its player: streamed by block through the
 * service worker (docs/plans/drive-block-format.md §4) with the link's key
 * and the default limits, or read whole where no worker controls the page.
 */
export async function openPublicVideo(
  token: string,
  photo: PublicPhoto,
  signal?: AbortSignal,
  onProgress?: (read: number) => void,
  onFallback?: (next: PlaybackFallback) => void,
): Promise<Playback> {
  const url = `${await resolveApiBase()}${base(token)}/files/${photo.file.id}/download`
  return openPublicPlayback(
    {
      url,
      size: photo.file.size,
      mimeType: photo.file.mimeType,
      content: () => currentContentOf(photo.file),
      accessToken: getAccessToken() ?? '',
      headers: linkHeaders(token),
      readWhole: (readSignal) => readPublicOriginal(token, photo, readSignal),
    },
    signal,
    onProgress,
    onFallback,
  )
}
