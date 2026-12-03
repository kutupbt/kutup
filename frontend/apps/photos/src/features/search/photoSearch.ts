import { isRawName } from '@kutup/files/media/raw'
import type { Photo } from '../library/library'

// Search in Photos (Ente's search bar; docs/plans/photos-parity.md, gap 1):
// on this device, over what each photo's sealed record already says. Every
// word typed must be found in a photo's words: its name, caption, camera,
// kind, and when it was taken (year, month in this language and English,
// day). Places are not searched: the device has coordinates, not names.

/** Lowercased, accents and Turkish dotted/dotless i folded: "Gün" finds "gun", "İzmir" "izmir". */
export function fold(text: string): string {
  return text
    .normalize('NFD')
    .replace(/\p{Diacritic}/gu, '')
    .replace(/ı/g, 'i')
    .toLocaleLowerCase('en')
}

const KIND_WORDS: Record<string, string[]> = {
  image: ['photo', 'image', 'fotograf', 'resim'],
  video: ['video'],
}

/** When it was taken, as wall-clock parts where it was taken. */
function takenParts(photo: Photo): { year: number; month: number; day: number } | null {
  if (!photo.dated) return null
  const local = new Date(photo.takenAt + (photo.media?.takenOffset ?? 0) * 60_000)
  return { year: local.getUTCFullYear(), month: local.getUTCMonth(), day: local.getUTCDate() }
}

const monthNames = new Map<string, string[]>()
function monthsIn(locale: string): string[] {
  let names = monthNames.get(locale)
  if (!names) {
    const format = new Intl.DateTimeFormat(locale, { month: 'long', timeZone: 'UTC' })
    names = Array.from({ length: 12 }, (_, month) => fold(format.format(new Date(Date.UTC(2000, month, 1)))))
    monthNames.set(locale, names)
  }
  return names
}

/** A photo's searchable words, folded. */
export function photoWords(photo: Photo, locale: string): string {
  const words = [photo.file.name ?? '', photo.media?.caption ?? '', photo.media?.camera ?? '', ...(KIND_WORDS[photo.kind] ?? [])]
  if (photo.live) words.push('live', 'canli')
  if (isRawName(photo.file.name ?? '')) words.push('raw')
  const taken = takenParts(photo)
  if (taken) {
    words.push(String(taken.year), String(taken.day), monthsIn(locale)[taken.month], monthsIn('en')[taken.month])
    words.push(`${taken.year}-${String(taken.month + 1).padStart(2, '0')}-${String(taken.day).padStart(2, '0')}`)
  }
  return fold(words.join(' '))
}

/** The words of a query, folded; empty when nothing is asked. */
export function queryWords(query: string): string[] {
  return fold(query).split(/\s+/).filter(Boolean)
}

/** The photos holding every word asked, newest first as the library is. */
export function searchPhotos(photos: readonly Photo[], query: string, locale: string): Photo[] {
  const wanted = queryWords(query)
  if (!wanted.length) return []
  return photos.filter((photo) => {
    const words = photoWords(photo, locale)
    return wanted.every((word) => words.includes(word))
  })
}
