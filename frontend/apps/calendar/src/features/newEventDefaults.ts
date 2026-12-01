import { PERMISSION, useCalendars, type Calendar } from '@kutup/calendar-core/api'
import { DEFAULT_DURATION_MINUTES } from './gridInteraction'
import { useCalendarPrefs } from './prefs'

/**
 * Where a new event goes (Proton's default calendar, E2 §7): the account's
 * choice while it is still a calendar written to, else the first one.
 */
export function defaultCalendarOf(writable: Calendar[], defaultCalendarId: string | null): Calendar | undefined {
  return writable.find((calendar) => calendar.id === defaultCalendarId) ?? writable[0]
}

/** The calendars written to, the default one, and its length for new events. */
export function useNewEventDefaults(): { writable: Calendar[]; calendar: Calendar | undefined; duration: number } {
  const calendars = useCalendars()
  const prefs = useCalendarPrefs()
  const writable = (calendars.data?.calendars ?? []).filter((calendar) => (calendar.permissions & PERMISSION.write) !== 0)
  const calendar = defaultCalendarOf(writable, prefs.defaultCalendarId)
  return { writable, calendar, duration: calendar?.defaultDuration ?? DEFAULT_DURATION_MINUTES }
}
