import { filesOf, type Photo } from '../library/library'

// Large files (Ente's "Large files"; docs/plans/photos-parity.md, gap 9):
// the photos and videos in your own storage, biggest first, to free space by
// moving some to the trash. A live photo is its still and its video
// together. Ente lists files over 10 MiB; here every one is listed, biggest
// first, so there is no cut-off to choose.

export type LargeFilter = 'all' | 'photos' | 'videos'

export interface LargeItem {
  photo: Photo
  /** What it takes in storage: a live photo's still and video together. */
  size: number
}

/** The size of a photo as stored: its files' sizes added up. */
export function storedSize(photo: Photo): number {
  return filesOf(photo).reduce((n, p) => n + p.file.size, 0)
}

/** Photos in this account's own storage that match `filter`, biggest first. */
export function largeItems(photos: readonly Photo[], filter: LargeFilter): LargeItem[] {
  return photos
    .filter((p) => p.folder.source === 'owned')
    .filter((p) => filter === 'all' || (filter === 'videos' ? p.kind === 'video' : p.kind === 'image'))
    .map((photo) => ({ photo, size: storedSize(photo) }))
    .sort((a, b) => b.size - a.size || (a.photo.id < b.photo.id ? -1 : 1))
}
