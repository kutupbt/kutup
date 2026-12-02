import { isRawName } from '@kutup/files/media/raw'
import type { Photo } from '../library/library'

// Type filters (Proton's PhotoTag row; docs/plans/photos-tags-album-details.md):
// favourites, videos, live, RAW from what each record holds (slice 1);
// screenshots by name or tag; panoramas, portraits, selfies and motion photos
// from the media tags read at upload (slice 2).

export const TYPES = ['favourites', 'videos', 'live', 'screenshots', 'raw', 'panoramas', 'portraits', 'selfies', 'motion'] as const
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
      // Proton's name rule, and its XMP comment through the tags.
      return (photo.file.name ?? '').toLowerCase().includes('screenshot') || tagged(photo, 'screenshot')
    case 'raw':
      return isRawName(photo.file.name ?? '')
    case 'panoramas':
      return tagged(photo, 'panorama')
    case 'portraits':
      return tagged(photo, 'portrait')
    case 'selfies':
      return tagged(photo, 'selfie')
    case 'motion':
      return tagged(photo, 'motion')
  }
}

/** The types the library has at least one photo of, in the row's order. */
export function typesPresent(photos: readonly Photo[], favourites: ReadonlySet<string>): PhotoType[] {
  return TYPES.filter((type) => photos.some((photo) => isOfType(photo, type, favourites)))
}

export function parseType(value: string | null): PhotoType | null {
  return TYPES.includes(value as PhotoType) ? (value as PhotoType) : null
}

function tagged(photo: Photo, tag: string): boolean {
  return photo.media?.tags?.includes(tag) ?? false
}
