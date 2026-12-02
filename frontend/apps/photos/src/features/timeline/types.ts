import { isRawName } from '@kutup/files/media/raw'
import type { Photo } from '../library/library'

// Type filters (Proton's PhotoTag row; docs/plans/photos-tags-album-details.md,
// slice 1): what can be told from what each photo's record already holds.
// Panoramas, portraits, selfies and motion photos wait for the media tags
// (slice 2).

export const TYPES = ['favourites', 'videos', 'live', 'screenshots', 'raw'] as const
export type PhotoType = (typeof TYPES)[number]

/** Whether `photo` is of `type`; `favourites` is the account's mark. */
export function isOfType(photo: Photo, type: PhotoType, favourites: ReadonlySet<string>): boolean {
  switch (type) {
    case 'favourites':
      return favourites.has(photo.id)
    case 'videos':
      return photo.kind === 'video'
    case 'live':
      return photo.live !== undefined
    case 'screenshots':
      // Proton's name rule; its XMP comment comes with the tags.
      return (photo.file.name ?? '').toLowerCase().includes('screenshot')
    case 'raw':
      return isRawName(photo.file.name ?? '')
  }
}

/** The types the library has at least one photo of, in the row's order. */
export function typesPresent(photos: readonly Photo[], favourites: ReadonlySet<string>): PhotoType[] {
  return TYPES.filter((type) => photos.some((photo) => isOfType(photo, type, favourites)))
}

export function parseType(value: string | null): PhotoType | null {
  return TYPES.includes(value as PhotoType) ? (value as PhotoType) : null
}
