import type { AlbumOrder, AlbumRecordV1 } from '@kutup/crypto/album'
import type { AlbumSort } from '@kutup/crypto/photosLibrary'
import type { Photo } from '../library/library'
import { newestFirst } from '../library/timeline'
import type { Album } from './albums'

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

/** The album list in the account's sort (slice 4); ties fall to the name. */
export function sortAlbums(albums: readonly Album[], sort: AlbumSort, locale?: string): Album[] {
  const byName = (a: Album, b: Album) => a.name.localeCompare(b.name, locale, { sensitivity: 'base', numeric: true }) || a.id.localeCompare(b.id)
  const by: Record<AlbumSort, (a: Album, b: Album) => number> = {
    updated: (a, b) => b.updatedAt.localeCompare(a.updatedAt) || byName(a, b),
    name: byName,
    newest: (a, b) => b.folder.createdAt.localeCompare(a.folder.createdAt) || byName(a, b),
    oldest: (a, b) => a.folder.createdAt.localeCompare(b.folder.createdAt) || byName(a, b),
  }
  return [...albums].sort(by[sort])
}

/** The album list's filters (Proton's album tags): all, yours, yours that you share, others' shared with you. */
export const ALBUM_FILTERS = ['all', 'mine', 'shared', 'sharedWithMe'] as const
export type AlbumFilter = (typeof ALBUM_FILTERS)[number]

/** The albums `filter` keeps; `shared` holds the ids of your albums shared with people, other servers or by link. */
export function filterAlbums(albums: readonly Album[], filter: AlbumFilter, shared: ReadonlySet<string>): Album[] {
  switch (filter) {
    case 'all':
      return [...albums]
    case 'mine':
      return albums.filter((a) => a.owned)
    case 'shared':
      return albums.filter((a) => a.owned && shared.has(a.id))
    case 'sharedWithMe':
      return albums.filter((a) => !a.owned)
  }
}
