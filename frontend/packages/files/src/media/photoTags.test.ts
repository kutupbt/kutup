import { describe, expect, it } from 'vitest'
import { photoTags } from './exif'

type Tags = Parameters<typeof photoTags>[0]
const tags = (o: object) => o as Tags

describe("a photo's kind, as Proton reads it", () => {
  it('reads XMP: screenshot, panorama, motion, Android portrait', () => {
    expect(photoTags(tags({ xmp: { UserComment: { value: 'Screenshot' } } }))).toEqual(['screenshot'])
    expect(photoTags(tags({ xmp: { ProjectionType: { value: 'equirectangular' } } }))).toEqual(['panorama'])
    expect(photoTags(tags({ xmp: { MotionPhoto: { value: '1' } } }))).toEqual(['motion'])
    expect(photoTags(tags({ xmp: { MicroVideo: { value: '1' } } }))).toEqual(['motion'])
    expect(
      photoTags(tags({ xmp: { SpecialTypeID: { value: [{ value: 'com.google.android.apps.camera.gallery.specialtype.SpecialType-PORTRAIT' }] } } })),
    ).toEqual(['portrait'])
  })

  it('reads a selfie from the front camera lens, and nothing from a plain photo', () => {
    expect(photoTags(tags({ exif: { LensModel: { value: 'iPhone 13 front camera 2.71mm f/2.2', description: 'iPhone 13 front camera 2.71mm f/2.2' } } }))).toEqual(['selfie'])
    expect(photoTags(tags({ exif: { LensModel: { value: 'iPhone 13 back camera 5.1mm f/1.6' } } }))).toEqual([])
    expect(photoTags(tags({}))).toEqual([])
  })
})
