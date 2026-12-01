import api from '@kutup/session/client'

/**
 * A holiday calendar on offer (docs/plans/calendar.md, D-4): the
 * administrator's directory of public `.ics` feeds, one added as a calendar
 * from a URL (E5a).
 */
export interface HolidaySource {
  id: string
  /** ISO 3166-1 alpha-2: `TR`. */
  country: string
  /** The language its names are in: `tr`. */
  language: string
  name: string
  url: string
}

export async function loadHolidaySources(): Promise<HolidaySource[]> {
  const { data } = await api.get<{ holidays: HolidaySource[] }>('/calendar/holidays')
  return data.holidays
}

/** The countries on offer, each once, in the directory's order. */
export function holidayCountries(sources: readonly HolidaySource[]): string[] {
  return [...new Set(sources.map((source) => source.country))]
}

/**
 * The entry to offer first: the country of this browser's language (`tr-TR`
 * → TR) in its language, else the country in any language, else the first.
 */
export function preferredHoliday(sources: readonly HolidaySource[], locale: string): HolidaySource | undefined {
  const [language, region] = locale.split('-')
  const country = region?.toUpperCase()
  return (
    sources.find((s) => s.country === country && s.language === language?.toLowerCase()) ??
    sources.find((s) => s.country === country) ??
    sources.find((s) => s.language === language?.toLowerCase()) ??
    sources[0]
  )
}
