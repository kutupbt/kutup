import { describe, expect, it } from 'vitest'
import type { Photo } from '../library/library'
import { albumsToJoin, duplicateGroups, keeper } from './dedup'

function photo(id: string, hash: string | null, createdAt: string, media: Photo['media'] = null, size = 100): Photo {
  return { id, kind: 'image', dated: false, takenAt: 0, media, folder: {} as Photo['folder'], file: { id, sha256: hash, size, createdAt } as Photo['file'] }
}

describe('duplicates in the library', () => {
  const a1 = photo('a1', 'aa', '2024-01-02T00:00:00Z')
  const a2 = photo('a2', 'aa', '2024-01-01T00:00:00Z')
  const a3 = photo('a3', 'aa', '2024-01-03T00:00:00Z', { caption: 'Kaş' })
  const b1 = photo('b1', 'bb', '2024-01-01T00:00:00Z', null, 5000)
  const b2 = photo('b2', 'bb', '2024-01-02T00:00:00Z', null, 5000)
  const lone = photo('c', 'cc', '2024-01-01T00:00:00Z')
  const unhashed = photo('d', null, '2024-01-01T00:00:00Z')

  it('keeps a captioned copy, else an edited one, else the oldest', () => {
    expect(keeper([a1, a2, a3]).id).toBe('a3')
    expect(keeper([a1, a2]).id).toBe('a2')
    const edited = photo('e', 'aa', '2025-01-01T00:00:00Z', { takenFrom: 'edited' })
    expect(keeper([a1, a2, edited]).id).toBe('e')
  })

  it('groups same content and size, own only, largest saving first', () => {
    const groups = duplicateGroups([a1, a2, a3, b1, b2, lone, unhashed], (p) => p.id !== 'a1')
    expect(groups.map((g) => [g.keep.id, g.remove.map((p) => p.id)])).toEqual([
      ['b1', ['b2']],
      ['a3', ['a2']],
    ])
    // Same hash, another size: not the same file.
    expect(duplicateGroups([a1, photo('a9', 'aa', '2024-01-05T00:00:00Z', null, 7)], () => true)).toEqual([])
  })

  it('puts the kept copy in the albums of those removed', () => {
    const [group] = duplicateGroups([a1, a2], () => true)
    const members = new Map([
      ['trip', new Set(['a1'])],
      ['both', new Set(['a1', 'a2'])],
      ['other', new Set(['x'])],
    ])
    expect(albumsToJoin(group, members)).toEqual(['trip'])
  })
})
