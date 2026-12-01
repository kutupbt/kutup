import { describe, expect, it } from 'vitest'
import { gmtLabel, shiftedHour } from './secondaryZone'

describe('the second zone column', () => {
  it('names the zone by its offset from UTC', () => {
    expect(gmtLabel(0)).toBe('GMT')
    expect(gmtLabel(180)).toBe('GMT+3')
    expect(gmtLabel(-240)).toBe('GMT-4')
    expect(gmtLabel(330)).toBe('GMT+5:30')
    expect(gmtLabel(-570)).toBe('GMT-9:30')
  })

  it('shows each hour on the second clock, round the day', () => {
    expect(shiftedHour(9, 180)).toBe('2000-01-01T12:00:00')
    expect(shiftedHour(1, -240)).toBe('2000-01-01T21:00:00')
    expect(shiftedHour(23, 330)).toBe('2000-01-01T04:30:00')
    expect(shiftedHour(0, 0)).toBe('2000-01-01T00:00:00')
  })
})
