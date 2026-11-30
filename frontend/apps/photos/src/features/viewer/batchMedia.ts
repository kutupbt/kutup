import type { MediaMetadataV1 } from '@kutup/crypto'
import type { Photo } from '../library/library'

// Fixing the date and place of many photos at once (Ente's "Fix time" and
// "Edit location"; docs/plans/photos-parity.md, gap 7): the same change to
// each, sealed in each one's record as the one-photo edit does.

export type DateChange =
  | { kind: 'keep' }
  /** All of them taken at this wall-clock time, in this zone (minutes east of UTC). */
  | { kind: 'set'; when: string; offset: number }
  /** Each moved by this many minutes (a camera's clock that was wrong). */
  | { kind: 'shift'; minutes: number }

export type PlaceChange = { kind: 'keep' } | { kind: 'set'; lat: number; lon: number } | { kind: 'remove' }

/** A photo's details after the change, or null when nothing changes for it. */
export function batchMedia(photo: Pick<Photo, 'media' | 'takenAt' | 'dated'>, date: DateChange, place: PlaceChange): MediaMetadataV1 | null {
  const next: MediaMetadataV1 = { ...(photo.media ?? {}) }
  let changed = false
  if (date.kind === 'set') {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(date.when)
    if (!m) throw new Error('not a date and time')
    next.takenAt = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5])) - date.offset * 60_000
    next.takenOffset = date.offset
    next.takenFrom = 'edited'
    changed = true
  } else if (date.kind === 'shift' && date.minutes !== 0) {
    // A photo whose date is unknown has nothing to shift: it is left as it is.
    if (photo.dated) {
      next.takenAt = photo.takenAt + date.minutes * 60_000
      next.takenFrom = 'edited'
      changed = true
    }
  }
  if (place.kind === 'set') {
    if (Math.abs(place.lat) > 90 || Math.abs(place.lon) > 180) throw new Error('not a place')
    next.lat = place.lat
    next.lon = place.lon
    changed = true
  } else if (place.kind === 'remove' && (next.lat !== undefined || next.lon !== undefined)) {
    delete next.lat
    delete next.lon
    changed = true
  }
  return changed ? next : null
}
