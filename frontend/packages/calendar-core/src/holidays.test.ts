import { describe, expect, it } from 'vitest'
import { holidayCountries, preferredHoliday, type HolidaySource } from './holidays'

const source = (country: string, language: string): HolidaySource => ({ id: `${country}-${language}`, country, language, name: '', url: '' })
const sources = [source('TR', 'tr'), source('TR', 'en'), source('US', 'en'), source('DE', 'de')]

describe('holiday calendars on offer', () => {
  it('lists each country once, in order', () => {
    expect(holidayCountries(sources)).toEqual(['TR', 'US', 'DE'])
  })

  it("offers the browser's country in its language first", () => {
    expect(preferredHoliday(sources, 'tr-TR')?.id).toBe('TR-tr')
    expect(preferredHoliday(sources, 'en-TR')?.id).toBe('TR-en')
    expect(preferredHoliday(sources, 'de')?.id).toBe('DE-de')
    expect(preferredHoliday(sources, 'fr-FR')?.id).toBe('TR-tr')
    expect(preferredHoliday([], 'tr-TR')).toBeUndefined()
  })
})
