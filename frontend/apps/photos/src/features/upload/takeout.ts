import type { MediaMetadataV1 } from '@kutup/crypto'

// Google Takeout's sidecars (docs/plans/photos-parity.md, gap 13; Ente's
// metadata-json.ts): each photo of an export has a `.json` beside it with
// when and where it was taken and its description. They are read on this
// device when chosen with the photos (or in a folder), matched by Google's
// naming quirks, and win over the file's own EXIF, as in Ente.

/** What a sidecar says, as Kutup's media record holds it. */
export interface Sidecar {
  /** UTC milliseconds. */
  takenAt?: number
  lat?: number
  lon?: number
  caption?: string
}

function timestamp(o: unknown): number | undefined {
  if (!o || typeof o !== 'object' || !('timestamp' in o)) return undefined
  const value = (o).timestamp
  // Google writes strings (seconds); old Ente desktop exports wrote numbers.
  const seconds = typeof value === 'string' ? parseInt(value, 10) : typeof value === 'number' ? Math.floor(value) : NaN
  return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : undefined
}

function place(o: unknown): { lat: number; lon: number } | undefined {
  if (!o || typeof o !== 'object') return undefined
  const { latitude, longitude } = o as { latitude?: unknown; longitude?: unknown }
  if (typeof latitude !== 'number' || typeof longitude !== 'number') return undefined
  // Takeout writes (0, 0) for none.
  if (latitude === 0 && longitude === 0) return undefined
  if (Math.abs(latitude) > 90 || Math.abs(longitude) > 180) return undefined
  return { lat: latitude, lon: longitude }
}

/** A sidecar's details, or null when the text is not one. */
export function parseSidecar(text: string): Sidecar | null {
  let json: unknown
  try {
    json = JSON.parse(text)
  } catch {
    return null
  }
  if (!json || typeof json !== 'object' || Array.isArray(json)) return null
  const o = json as Record<string, unknown>
  const where = place(o.geoData) ?? place(o.geoDataExif)
  const out: Sidecar = {
    takenAt: timestamp(o.photoTakenTime) ?? timestamp(o.creationTime),
    ...(where ?? {}),
    caption: typeof o.description === 'string' && o.description.trim() ? o.description.trim() : undefined,
  }
  return out.takenAt !== undefined || where || out.caption ? out : null
}

/** A sidecar's key: its folder and its name without `.json`. */
export function sidecarKey(dir: string, jsonName: string): string {
  return `${dir}/${jsonName.replace(/\.json$/i, '')}`
}

/** Google clips a sidecar's base name to this many characters. */
const CLIP = 46
const SUPPLEMENTAL = '.supplemental-metadata'

/** The sidecar of `fileName` in `dir`, by Takeout's naming quirks (Ente's `matchJSONMetadata`). */
export function matchSidecar(dir: string, fileName: string, sidecars: ReadonlyMap<string, Sidecar>): Sidecar | undefined {
  const dot = fileName.lastIndexOf('.')
  const original = dot > 0 ? fileName.slice(0, dot) : fileName
  const extension = dot > 0 ? fileName.slice(dot) : ''
  let name = original
  // "(n)" moves to after the clipped suffix: IMG(1).jpg → IMG.jpg(1).json.
  const numbered = /\(\d+\)$/.exec(name)
  const suffix = numbered ? numbered[0] : ''
  if (numbered) name = name.slice(0, -suffix.length)
  // An edited copy shares its original's sidecar.
  if (name.endsWith('-edited')) name = name.slice(0, -'-edited'.length)
  const find = (base: string) => sidecars.get(`${dir}/${base}`)
  const plain = `${name}${extension}`
  const supplemental = `${plain}${SUPPLEMENTAL}`
  return (
    find(`${plain}${suffix}`) ??
    find(`${plain.slice(0, CLIP)}${suffix}`) ??
    find(`${supplemental.slice(0, CLIP)}${suffix}`) ??
    (suffix ? find(`${original}${extension}${SUPPLEMENTAL}`.slice(0, CLIP)) : undefined) ??
    find(`${supplemental}${suffix}`) ??
    (suffix ? find(`${original}${extension}${SUPPLEMENTAL}`) : undefined)
  )
}

/**
 * A photo's details with its Takeout sidecar's over them, as Ente does: the
 * sidecar's time and place win (Google's record of the capture, so its time
 * is filed as from the camera, `exif`), its description is the caption when
 * the photo has none.
 */
export function withSidecar(media: MediaMetadataV1 | undefined, sidecar: Sidecar | undefined): MediaMetadataV1 | undefined {
  if (!sidecar) return media
  const next: MediaMetadataV1 = { ...(media ?? {}) }
  if (sidecar.takenAt !== undefined) {
    next.takenAt = sidecar.takenAt
    next.takenFrom = 'exif'
  }
  if (sidecar.lat !== undefined && sidecar.lon !== undefined) {
    next.lat = sidecar.lat
    next.lon = sidecar.lon
  }
  if (sidecar.caption && !next.caption) next.caption = [...sidecar.caption].slice(0, 2000).join('')
  return next
}
