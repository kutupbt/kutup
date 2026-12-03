import { useSyncExternalStore } from 'react'
import { localeWeekStart } from '@kutup/calendar-core/time'

// How calendars are shown: the account's settings (`/api/v1/calendar/settings`,
// Proton's calendar user settings; docs/plans/calendar.md, E2 §7), the same
// on every device. This device keeps a copy for the first render, and may
// choose its own zone (all-day reminders fire in the account's).

export interface CalendarPrefs {
  /** An IANA zone; the browser's by default. */
  zone: string
  /** 0 Sunday … 6 Saturday; the locale's by default. */
  weekStart: number
  /** null: the locale's clock. */
  hour12: boolean | null
  /** ISO week numbers beside the weeks. */
  weekNumbers: boolean
  /** The view an address without one opens. */
  defaultView: 'day' | 'week' | 'month'
  /** Where new events go, if it is still one written to. */
  defaultCalendarId: string | null
  /** Ask to update the account's zone when this device's changed. */
  askZone: boolean
  /** The zone shown beside the hours in the day and week views; null: none. */
  secondaryZone: string | null
}

/** The account's settings, once read (`useAccountSettings`). */
export interface AccountSettings {
  zone: string | null
  weekStart: number | null
  hour12: boolean | null
  weekNumbers: boolean
  defaultView: 'day' | 'week' | 'month' | null
  defaultCalendarId: string | null
  askZone: boolean
  secondaryZone: string | null
  showSecondaryZone: boolean
}

const KEY = 'kutup.calendar.prefs'
const listeners = new Set<() => void>()
let cached: CalendarPrefs | null = null
/** The account's settings, once read; this device's copy until then. */
let account: AccountSettings | null = null

function defaults(): CalendarPrefs {
  return {
    zone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
    weekStart: localeWeekStart(navigator.language),
    hour12: null,
    weekNumbers: false,
    defaultView: 'week',
    defaultCalendarId: null,
    askZone: true,
    secondaryZone: null,
  }
}

/** What this device chose, as stored. */
function stored(): Partial<CalendarPrefs> {
  try {
    return JSON.parse(localStorage.getItem(KEY) ?? '{}') as Partial<CalendarPrefs>
  } catch {
    return {}
  }
}

function read(): CalendarPrefs {
  if (cached) return cached
  const own = stored()
  const base = defaults()
  // The account's values, else this device's copy of them, else the defaults.
  const copy = own
  const weekStart = account?.weekStart ?? (typeof copy.weekStart === 'number' && copy.weekStart >= 0 && copy.weekStart <= 6 ? copy.weekStart : null)
  cached = {
    // A zone chosen here, else the account's, else the browser's.
    zone: typeof own.zone === 'string' && own.zone ? own.zone : (account?.zone ?? base.zone),
    weekStart: weekStart ?? base.weekStart,
    hour12: account?.hour12 ?? (typeof copy.hour12 === 'boolean' ? copy.hour12 : null),
    weekNumbers: account?.weekNumbers ?? copy.weekNumbers === true,
    defaultView: account?.defaultView ?? (copy.defaultView === 'day' || copy.defaultView === 'month' ? copy.defaultView : base.defaultView),
    defaultCalendarId: account ? account.defaultCalendarId : typeof copy.defaultCalendarId === 'string' ? copy.defaultCalendarId : null,
    askZone: account?.askZone ?? copy.askZone !== false,
    secondaryZone: account ? (account.showSecondaryZone ? account.secondaryZone : null) : typeof copy.secondaryZone === 'string' ? copy.secondaryZone : null,
  }
  return cached
}

function changed(): void {
  cached = null
  for (const listener of listeners) listener()
}

/** Whether this device chose its zone in the settings (else it shows the account's, or the browser's). */
export function zoneChosen(): boolean {
  const own = stored()
  return typeof own.zone === 'string' && own.zone !== ''
}

/** The week start and clock this device had chosen (before they moved to the account). */
export function deviceChoices(): { weekStart: number | null; hour12: boolean | null } {
  const own = stored()
  return {
    weekStart: typeof own.weekStart === 'number' && own.weekStart >= 0 && own.weekStart <= 6 ? own.weekStart : null,
    hour12: typeof own.hour12 === 'boolean' ? own.hour12 : null,
  }
}

/** The account's zone (where this device chose none), or null before it is read. */
export function accountZone(): string | null {
  return account?.zone ?? null
}

/**
 * Takes the account's settings: shown at once, and copied to this device for
 * the next first render (the zone stays this device's own choice only).
 */
export function setAccountSettings(next: AccountSettings, cleared: readonly ('weekStart' | 'hour12')[] = []): void {
  account = next
  try {
    const own = stored()
    // A value the account doesn't have yet keeps this device's (it is sent
    // up once: `useAccountSettings`), unless it was just cleared.
    const keep = (key: 'weekStart' | 'hour12') => (cleared.includes(key) ? null : (own[key] ?? null))
    const copy = {
      weekStart: next.weekStart ?? keep('weekStart'),
      hour12: next.hour12 ?? keep('hour12'),
      weekNumbers: next.weekNumbers,
      defaultView: next.defaultView,
      defaultCalendarId: next.defaultCalendarId,
      askZone: next.askZone,
      secondaryZone: next.showSecondaryZone ? next.secondaryZone : null,
    }
    localStorage.setItem(KEY, JSON.stringify({ ...copy, ...(own.zone ? { zone: own.zone } : {}) }))
  } catch {
    // Not kept (private window): the account's are read again next time.
  }
  changed()
}

/** This device's choices (the settings): only what is passed is stored as chosen. */
export function setPrefs(change: Partial<CalendarPrefs>): void {
  try {
    localStorage.setItem(KEY, JSON.stringify({ ...stored(), ...change }))
  } catch {
    // Not kept (private window): it holds for this tab.
    cached = { ...read(), ...change }
    for (const listener of listeners) listener()
    return
  }
  changed()
}

/** The settings as shown now (outside React). */
export function calendarPrefs(): CalendarPrefs {
  return read()
}

export function useCalendarPrefs(): CalendarPrefs {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    read,
    read,
  )
}
