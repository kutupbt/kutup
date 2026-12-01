import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'
import { loadCalendarSettings, saveCalendarSettings, type CalendarUserSettings } from '@kutup/calendar-core/api'
import { deviceChoices, setAccountSettings, useCalendarPrefs } from '../prefs'

const KEY = ['calendar', 'settings'] as const

/**
 * The account's calendar settings (Proton's calendar user settings; E2 §7),
 * shown on every device. The zone is the account's primary zone: the server
 * fires all-day reminders in it, and a device shows it unless it chose its
 * own. An account without one yet takes this device's, once (as Proton's is
 * set from the browser's at the start).
 */
export function useAccountSettings(): void {
  const prefs = useCalendarPrefs()
  const account = useQuery({ queryKey: KEY, queryFn: loadCalendarSettings, staleTime: 5 * 60_000 })
  const settings = account.data
  const { refetch } = account
  useEffect(() => {
    if (!settings) return
    setAccountSettings(settings)
    // What the account has never had, it takes from this device once: the
    // zone, and the week start and clock chosen here before E2 §7.
    const own = deviceChoices()
    const missing = {
      ...(settings.zone === null ? { zone: prefs.zone } : {}),
      ...(settings.weekStart === null && own.weekStart !== null ? { weekStart: own.weekStart } : {}),
      ...(settings.hour12 === null && own.hour12 !== null ? { hour12: own.hour12 } : {}),
    }
    if (Object.keys(missing).length > 0) void saveCalendarSettings(missing).then(() => refetch())
  }, [settings, prefs.zone, refetch])
}

/** Saves a change to the account's settings and shows it at once. */
export function useSaveSettings(): (change: Partial<CalendarUserSettings>) => Promise<void> {
  const queryClient = useQueryClient()
  return async (change) => {
    const before = queryClient.getQueryData<CalendarUserSettings>(KEY)
    // "As my language does" clears this device's copy too.
    const cleared = (['weekStart', 'hour12'] as const).filter((key) => key in change && change[key] === null)
    if (before) setAccountSettings({ ...before, ...change }, cleared)
    try {
      const saved = await saveCalendarSettings(change)
      queryClient.setQueryData(KEY, saved)
      setAccountSettings(saved, cleared)
    } catch (error) {
      if (before) setAccountSettings(before)
      throw error
    }
  }
}
