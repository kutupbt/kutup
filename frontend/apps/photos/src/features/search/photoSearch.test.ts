import { describe, expect, it } from 'vitest'
import type { Photo } from '../library/library'
import { fold, photoWords, searchPhotos } from './photoSearch'

function photo(name: string, over: Partial<Photo> = {}, media: Photo['media'] = null): Photo {
  return {
    id: name,
    takenAt: Date.UTC(2023, 5, 15, 10, 0),
    dated: true,
    kind: 'image',
    file: { name } as Photo['file'],
    folder: {} as Photo['folder'],
    media,
    ...over,
  }
}

const beach = photo('IMG_0001.jpg', {}, { caption: 'Kaş beach with Ayşe', camera: 'Canon EOS R6' })
const clip = photo('clip.mp4', { kind: 'video', takenAt: Date.UTC(2021, 11, 31, 22, 30) }, { takenOffset: 180 })
const raw = photo('DSC0042.NEF', { dated: false, takenAt: Date.UTC(2024, 0, 1) })

describe('search in Photos', () => {
  it('folds case, accents and the Turkish i', () => {
    expect(fold('İzmir Kaş GÜN ılık')).toBe('izmir kas gun ilik')
  })

  it('finds by caption, camera, name and kind, every word', () => {
    expect(searchPhotos([beach, clip, raw], 'kas ayse', 'en')).toEqual([beach])
    expect(searchPhotos([beach, clip, raw], 'canon', 'en')).toEqual([beach])
    expect(searchPhotos([beach, clip, raw], 'video', 'en')).toEqual([clip])
    expect(searchPhotos([beach, clip, raw], 'raw', 'en')).toEqual([raw])
    expect(searchPhotos([beach, clip, raw], 'beach canon 2022', 'en')).toEqual([])
  })

  it('finds by when it was taken, where it was taken, in this language or English', () => {
    expect(searchPhotos([beach, clip], 'june 2023', 'en')).toEqual([beach])
    expect(searchPhotos([beach, clip], 'haziran', 'tr')).toEqual([beach])
    // 22:30 UTC on 31 December was 01:30 on 1 January in UTC+3.
    expect(searchPhotos([beach, clip], 'january 2022', 'tr')).toEqual([clip])
    expect(photoWords(beach, 'en')).toContain('2023-06-15')
  })

  it('leaves an undated photo out of dates, and asks nothing for an empty query', () => {
    expect(searchPhotos([raw], '2024', 'en')).toEqual([])
    expect(searchPhotos([beach], '   ', 'en')).toEqual([])
  })
})
