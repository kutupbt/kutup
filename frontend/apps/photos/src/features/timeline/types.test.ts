import { describe, expect, it } from 'vitest'
import type { Photo } from '../library/library'
import { isOfType, parseType, typesPresent } from './types'

const photo = (id: string, name: string, over: Partial<Photo> = {}): Photo => ({ id, kind: 'image', file: { name } as Photo['file'], ...over }) as Photo

describe('type filters', () => {
  const still = photo('a', 'IMG_0001.jpg')
  const clip = photo('b', 'clip.mp4', { kind: 'video' })
  const live = photo('c', 'IMG_0002.HEIC', { live: photo('c2', 'IMG_0002.MOV', { kind: 'video' }) })
  const shot = photo('d', 'Screenshot 2026-12-02 at 10.00.png')
  const raw = photo('e', 'DSC0001.NEF')
  const favourites = new Set(['a'])

  it('tells each type from the record', () => {
    expect(isOfType(still, 'favourites', favourites)).toBe(true)
    expect(isOfType(clip, 'videos', favourites)).toBe(true)
    expect(isOfType(live, 'live', favourites)).toBe(true)
    expect(isOfType(shot, 'screenshots', favourites)).toBe(true)
    expect(isOfType(raw, 'raw', favourites)).toBe(true)
    expect(isOfType(still, 'screenshots', favourites)).toBe(false)
  })

  it('offers only the types the library has', () => {
    expect(typesPresent([still, clip], favourites)).toEqual(['favourites', 'videos'])
    expect(typesPresent([still, clip, live, shot, raw], new Set())).toEqual(['videos', 'live', 'screenshots', 'raw'])
  })

  it('reads a type from the address', () => {
    expect(parseType('raw')).toBe('raw')
    expect(parseType('bursts')).toBeNull()
    expect(parseType(null)).toBeNull()
  })

  it('reads the media tags read at upload', () => {
    const pano = photo('p', 'PANO_1.jpg', { media: { tags: ['panorama'] } })
    const selfie = photo('s', 'IMG_9.jpg', { media: { tags: ['selfie', 'screenshot'] } })
    expect(isOfType(pano, 'panoramas', favourites)).toBe(true)
    expect(isOfType(selfie, 'selfies', favourites)).toBe(true)
    // A screenshot by its XMP comment, whatever its name.
    expect(isOfType(selfie, 'screenshots', favourites)).toBe(true)
    expect(typesPresent([pano, selfie], new Set())).toEqual(['screenshots', 'panoramas', 'selfies'])
  })
})
