import { describe, expect, it } from 'vitest'
import type { Photo } from '../library/library'
import type { Album } from './albums'
import { coverOf, filterAlbums, inAlbumOrder, sortAlbums } from './order'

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

describe('the album list', () => {
  const album = (id: string, name: string, createdAt: string, updatedAt: string) =>
    ({ id, name, updatedAt, folder: { createdAt } }) as Album
  const trip = album('1', 'Trip 10', '2026-01-01', '2026-01-05')
  const alps = album('2', 'alps', '2026-02-01', '2026-02-02')
  const trip2 = album('3', 'Trip 9', '2026-03-01', '2026-03-01')
  const ids = (list: Album[]) => list.map((a) => a.id)

  it("sorts by the account's choice", () => {
    expect(ids(sortAlbums([trip, alps, trip2], 'updated'))).toEqual(['3', '2', '1'])
    expect(ids(sortAlbums([trip, alps, trip2], 'name', 'en'))).toEqual(['2', '3', '1'])
    expect(ids(sortAlbums([trip, alps, trip2], 'newest'))).toEqual(['3', '2', '1'])
    expect(ids(sortAlbums([trip2, alps, trip], 'oldest'))).toEqual(['1', '2', '3'])
  })
})

describe('the album filters', () => {
  const album = (id: string, owned: boolean) => ({ id, owned }) as Album
  const albums = [album('mine', true), album('shared', true), album('theirs', false)]
  const shared = new Set(['shared', 'theirs'])
  const ids = (list: Album[]) => list.map((a) => a.id)

  it("keeps yours, yours that you share, or others'", () => {
    expect(ids(filterAlbums(albums, 'all', shared))).toEqual(['mine', 'shared', 'theirs'])
    expect(ids(filterAlbums(albums, 'mine', shared))).toEqual(['mine', 'shared'])
    expect(ids(filterAlbums(albums, 'shared', shared))).toEqual(['shared'])
    expect(ids(filterAlbums(albums, 'sharedWithMe', shared))).toEqual(['theirs'])
  })
})
