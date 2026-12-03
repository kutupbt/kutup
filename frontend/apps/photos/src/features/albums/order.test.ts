import { describe, expect, it } from 'vitest'
import type { Photo } from '../library/library'
import { coverOf, inAlbumOrder } from './order'

const photo = (id: string, takenAt: number, addedAt?: string) => ({ id, takenAt, addedAt }) as Photo

const a = photo('a', 300, '2026-01-01T00:00:00Z')
const b = photo('b', 100, '2026-03-01T00:00:00Z')
const c = photo('c', 200, '2026-02-01T00:00:00Z')

describe('an album in its order', () => {
  it('sorts by the time taken, newest or oldest first, or as put in', () => {
    expect(inAlbumOrder([b, a, c], undefined).map((p) => p.id)).toEqual(['a', 'c', 'b'])
    expect(inAlbumOrder([b, a, c], 'newest').map((p) => p.id)).toEqual(['a', 'c', 'b'])
    expect(inAlbumOrder([b, a, c], 'oldest').map((p) => p.id)).toEqual(['b', 'c', 'a'])
    expect(inAlbumOrder([b, a, c], 'added').map((p) => p.id)).toEqual(['b', 'c', 'a'])
  })

  it('puts photos without an added time last, newest first among them', () => {
    const d = photo('d', 400)
    const e = photo('e', 50)
    expect(inAlbumOrder([e, a, d], 'added').map((p) => p.id)).toEqual(['a', 'd', 'e'])
  })
})

describe("an album's cover", () => {
  it('is the chosen photo while it is in the album, else the newest', () => {
    expect(coverOf({ order: 'oldest', coverFileId: 'b' }, [a, b, c])?.id).toBe('b')
    expect(coverOf({ order: 'newest', coverFileId: 'gone' }, [b, c, a])?.id).toBe('a')
    expect(coverOf(null, [b, c])?.id).toBe('c')
    expect(coverOf(null, [])).toBeUndefined()
  })

  it("is a live photo's still when its video was chosen", () => {
    const live = { ...a, live: photo('a-video', 300) } as Photo
    expect(coverOf({ order: 'newest', coverFileId: 'a-video' }, [b, live])?.id).toBe('a')
  })
})
