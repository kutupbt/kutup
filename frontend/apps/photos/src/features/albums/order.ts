import type { AlbumOrder, AlbumRecordV1 } from '@kutup/crypto/album'
import type { Photo } from '../library/library'
import { newestFirst } from '../library/timeline'

// An album's order and cover (docs/plans/photos-tags-album-details.md), as
// its record sets them; the album page, its card and its public link use
// them alike.

/** The photos in the album's order: by the time taken, newest or oldest first, or as put in, latest first. */
export function inAlbumOrder(photos: readonly Photo[], order: AlbumOrder | undefined): Photo[] {
  if (order === 'oldest') return newestFirst(photos).reverse()
  if (order === 'added') {
    return newestFirst(photos).sort((a, b) => (b.addedAt ?? '').localeCompare(a.addedAt ?? ''))
  }
  return newestFirst(photos)
}

/** The album's cover: the photo its owner chose while it is in the album, else the newest. */
export function coverOf(record: AlbumRecordV1 | null, photos: readonly Photo[]): Photo | undefined {
  const chosen = record?.coverFileId
  return (chosen ? photos.find((p) => p.id === chosen || p.live?.id === chosen) : undefined) ?? newestFirst(photos)[0]
}
