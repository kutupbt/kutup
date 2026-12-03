import type { Photo } from '../library/library'

// Finding duplicates already in the library (Ente's dedup;
// docs/plans/photos-parity.md, gap 9): photos with the same content (the
// SHA-256 sealed in each record) and size. One is kept, the others go to
// the trash; the kept one is put in every album the others were in first.

export interface DuplicateGroup {
  /** The content's SHA-256. */
  hash: string
  /** The one kept (Ente's rule: a caption, else an edit, else the oldest). */
  keep: Photo
  /** The ones that would go. */
  remove: Photo[]
}

/** Which copy stays: one with a caption, else one with an edited date, else the first uploaded. */
export function keeper(items: readonly Photo[]): Photo {
  const byAge = [...items].sort((a, b) => a.file.createdAt.localeCompare(b.file.createdAt))
  return byAge.find((p) => p.media?.caption) ?? byAge.find((p) => p.media?.takenFrom === 'edited') ?? byAge[0]
}

/**
 * Groups of two or more copies among `photos` that `mayRemove` allows (your
 * own), largest saving first.
 */
export function duplicateGroups(photos: readonly Photo[], mayRemove: (photo: Photo) => boolean): DuplicateGroup[] {
  const byContent = new Map<string, Photo[]>()
  for (const photo of photos) {
    const hash = photo.file.sha256
    if (!hash || !mayRemove(photo)) continue
    const key = `${hash}:${photo.file.size}`
    byContent.set(key, [...(byContent.get(key) ?? []), photo])
  }
  const groups: DuplicateGroup[] = []
  for (const [key, items] of byContent) {
    if (items.length < 2) continue
    const keep = keeper(items)
    groups.push({ hash: key.split(':')[0], keep, remove: items.filter((p) => p.id !== keep.id) })
  }
  return groups.sort((a, b) => b.remove.length * b.keep.file.size - a.remove.length * a.keep.file.size)
}

/**
 * The albums the kept photo must join: those holding a removed copy and not
 * the kept one. `members` maps each album to the file ids it holds.
 */
export function albumsToJoin(group: DuplicateGroup, members: ReadonlyMap<string, ReadonlySet<string>>): string[] {
  const out: string[] = []
  for (const [album, ids] of members) {
    if (ids.has(group.keep.id)) continue
    if (group.remove.some((p) => ids.has(p.id))) out.push(album)
  }
  return out
}
