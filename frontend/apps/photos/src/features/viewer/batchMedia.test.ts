import { describe, expect, it } from 'vitest'
import { batchMedia } from './batchMedia'

const dated = { media: { takenAt: Date.UTC(2024, 6, 1, 16, 45), takenOffset: 180, camera: 'X' }, takenAt: Date.UTC(2024, 6, 1, 16, 45), dated: true }
const undated = { media: null, takenAt: Date.UTC(2025, 0, 1), dated: false }

describe('fixing many photos at once', () => {
  it('sets one time, in its zone, keeping what else the record says', () => {
    const next = batchMedia(dated, { kind: 'set', when: '2024-07-02T10:00', offset: 120 }, { kind: 'keep' })
    expect(next).toEqual({ takenAt: Date.UTC(2024, 6, 2, 8, 0), takenOffset: 120, takenFrom: 'edited', camera: 'X' })
    // An undated one gets the date too.
    expect(batchMedia(undated, { kind: 'set', when: '2024-07-02T10:00', offset: 0 }, { kind: 'keep' })?.takenAt).toBe(Date.UTC(2024, 6, 2, 10, 0))
  })

  it('shifts dated photos and leaves undated ones', () => {
    expect(batchMedia(dated, { kind: 'shift', minutes: -90 }, { kind: 'keep' })?.takenAt).toBe(Date.UTC(2024, 6, 1, 15, 15))
    expect(batchMedia(undated, { kind: 'shift', minutes: 60 }, { kind: 'keep' })).toBeNull()
    expect(batchMedia(dated, { kind: 'shift', minutes: 0 }, { kind: 'keep' })).toBeNull()
  })

  it('sets or removes the place', () => {
    expect(batchMedia(dated, { kind: 'keep' }, { kind: 'set', lat: 41.01, lon: 28.97 })).toMatchObject({ lat: 41.01, lon: 28.97, camera: 'X' })
    const placed = { ...dated, media: { ...dated.media, lat: 1, lon: 2 } }
    expect(batchMedia(placed, { kind: 'keep' }, { kind: 'remove' })).not.toHaveProperty('lat')
    expect(batchMedia(dated, { kind: 'keep' }, { kind: 'remove' })).toBeNull()
    expect(() => batchMedia(dated, { kind: 'keep' }, { kind: 'set', lat: 95, lon: 0 })).toThrow()
  })
})
