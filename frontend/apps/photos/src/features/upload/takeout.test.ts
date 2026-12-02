import { describe, expect, it } from 'vitest'
import { matchSidecar, parseSidecar, sidecarKey, withSidecar, type Sidecar } from './takeout'

describe('Google Takeout sidecars', () => {
  it('reads when, where and the description; (0, 0) is no place', () => {
    expect(
      parseSidecar(JSON.stringify({ photoTakenTime: { timestamp: '1688725800' }, geoData: { latitude: 36.2, longitude: 29.64 }, description: ' Kaş ' })),
    ).toEqual({ takenAt: 1688725800000, lat: 36.2, lon: 29.64, caption: 'Kaş' })
    expect(parseSidecar(JSON.stringify({ photoTakenTime: { timestamp: 1688725800 }, geoData: { latitude: 0, longitude: 0 }, geoDataExif: { latitude: 41, longitude: 29 } }))).toEqual({
      takenAt: 1688725800000,
      lat: 41,
      lon: 29,
      caption: undefined,
    })
    // An album's metadata.json, or not JSON at all: not a sidecar.
    expect(parseSidecar(JSON.stringify({ title: 'Trip' }))).toBeNull()
    expect(parseSidecar('not json')).toBeNull()
  })

  const one: Sidecar = { takenAt: 1 }
  const map = (...names: string[]) => new Map(names.map((n) => [sidecarKey('Photos from 2023', `${n}.json`), one]))

  it('matches a photo to its sidecar by Takeout’s naming', () => {
    expect(matchSidecar('Photos from 2023', 'IMG_1234.jpg', map('IMG_1234.jpg'))).toBe(one)
    // Edited copies share the original's.
    expect(matchSidecar('Photos from 2023', 'IMG_1234-edited.jpg', map('IMG_1234.jpg'))).toBe(one)
    // "(1)" moves after the extension.
    expect(matchSidecar('Photos from 2023', 'IMG_1234(1).jpg', map('IMG_1234.jpg(1)'))).toBe(one)
    // The newer suffix, clipped to 46 characters.
    expect(matchSidecar('Photos from 2023', 'PXL_20230707_101010123.jpg', map('PXL_20230707_101010123.jpg.supplemental-metada'))).toBe(one)
    // A long name clipped.
    const long = 'a-very-long-camera-file-name-that-google-clips-at-46.jpg'
    expect(matchSidecar('Photos from 2023', long, map(long.slice(0, 46)))).toBe(one)
    // Another folder's sidecar is not this photo's.
    expect(matchSidecar('Other', 'IMG_1234.jpg', map('IMG_1234.jpg'))).toBeUndefined()
  })

  it("puts the sidecar's time and place over the photo's, and its description where there is no caption", () => {
    const exif = { takenAt: 5, takenOffset: 180, takenFrom: 'exif' as const, camera: 'Pixel 7', caption: 'mine' }
    expect(withSidecar(exif, { takenAt: 9, lat: 41, lon: 29, caption: 'theirs' })).toEqual({ takenAt: 9, takenOffset: 180, takenFrom: 'exif', camera: 'Pixel 7', caption: 'mine', lat: 41, lon: 29 })
    expect(withSidecar(undefined, { caption: 'Kaş' })).toEqual({ caption: 'Kaş' })
    expect(withSidecar(exif, undefined)).toBe(exif)
  })
})
