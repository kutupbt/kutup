import { describe, expect, it } from 'vitest'
import type { Photo } from './library'
import { notYours } from './saveToLibrary'

const photo = (id: string, source: string) => ({ id, folder: { source } }) as unknown as Photo

describe('saving to your library', () => {
  it("offers only someone else's photos", () => {
    const list = [photo('mine', 'owned'), photo('album', 'shared'), photo('remote', 'remote'), photo('file', 'file')]
    expect(notYours(list).map((p) => p.id)).toEqual(['album', 'remote', 'file'])
  })
})
