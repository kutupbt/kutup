import { describe, expect, it } from 'vitest'
import { clampCrop, cropToRatio, editedName, filterOf, flip, isEdited, NO_EDIT, outputSize, rotate, turnedSize } from './edit'

describe('the image editor', () => {
  it('turns the size with a quarter turn and crops it', () => {
    expect(turnedSize(4000, 3000, 90)).toEqual({ width: 3000, height: 4000 })
    expect(outputSize(4000, 3000, { ...NO_EDIT, crop: { x: 0.25, y: 0, w: 0.5, h: 1 } })).toEqual({ width: 2000, height: 3000 })
  })

  it('keeps the same part cropped through a turn, and four turns are none', () => {
    const cropped = { ...NO_EDIT, crop: { x: 0.1, y: 0.2, w: 0.3, h: 0.4 } }
    const once = rotate(cropped, 90)
    expect(once.rotation).toBe(90)
    // The top-left part, turned clockwise, sits at the top right.
    expect(once.crop).toEqual({ x: 0.4, y: 0.1, w: 0.4, h: 0.3 })
    expect(rotate(once, 270)).toEqual(cropped)
    expect(rotate(rotate(rotate(rotate(cropped, 90), 90), 90), 90)).toEqual(cropped)
  })

  it('mirrors the crop, and under one mirror turns the photo the other way', () => {
    const cropped = { ...NO_EDIT, crop: { x: 0.1, y: 0.2, w: 0.3, h: 0.4 } }
    expect(flip(cropped, 'h').crop).toEqual({ x: 0.6, y: 0.2, w: 0.3, h: 0.4 })
    expect(flip(cropped, 'v').crop).toEqual({ x: 0.1, y: 0.4, w: 0.3, h: 0.4 })
    expect(rotate(flip(NO_EDIT, 'h'), 90).rotation).toBe(270)
    expect(rotate(flip(flip(NO_EDIT, 'h'), 'v'), 90).rotation).toBe(90)
    expect(flip(flip(cropped, 'h'), 'h')).toEqual(cropped)
  })

  it('crops to a ratio, centred, and keeps a crop inside the photo', () => {
    expect(cropToRatio(4000, 3000, 1)).toEqual({ x: 0.125, y: 0, w: 0.75, h: 1 })
    expect(cropToRatio(3000, 4000, 16 / 9)).toEqual({ x: 0, y: 0.289063, w: 1, h: 0.421875 })
    expect(clampCrop({ x: 0.9, y: -0.2, w: 0.5, h: 0.001 })).toEqual({ x: 0.5, y: 0, w: 0.5, h: 0.05 })
  })

  it('writes the colours as a canvas filter and knows an untouched edit', () => {
    expect(filterOf({ brightness: 120, contrast: 90, saturation: 0, blur: 1, invert: true }, 1000)).toBe('brightness(120%) contrast(90%) saturate(0%) blur(10.00px) invert(100%)')
    expect(isEdited(NO_EDIT)).toBe(false)
    expect(isEdited(flip(NO_EDIT, 'h'))).toBe(true)
  })

  it('names the copy after the original, in its type', () => {
    expect(editedName('IMG_0001.JPG', 'image/jpeg')).toBe('IMG_0001 (edited).jpg')
    expect(editedName('screen.heic', 'image/png')).toBe('screen (edited).png')
  })
})
