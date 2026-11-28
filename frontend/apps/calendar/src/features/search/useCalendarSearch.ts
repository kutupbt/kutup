import { useEffect, useState, useSyncExternalStore } from 'react'
import { useCalendars } from '@kutup/calendar-core/api'
import { CalendarSearch, type SearchState } from '@kutup/calendar-core/search'
import { useMailAccount } from '@kutup/mail-core/api'
import { useRequiredSession } from '@kutup/session/store'

/** How often the index follows the calendars' changes while Calendar is open. */
const FOLLOW_MS = 5 * 60_000

const opened = new Map<string, Promise<CalendarSearch>>()
const OFF: SearchState = { status: 'off', indexed: 0, revision: 0 }

/**
 * The account's calendar search in this browser (docs/plans/calendar.md,
 * "Search"), kept current: built or followed when Calendar opens, when the
 * calendars change, and every few minutes.
 */
export function useCalendarSearch(): CalendarSearch | null {
  const search = useOpenSearch()
  const account = useMailAccount()
  const calendars = useCalendars()
  const state = useSearchState(search)
  const list = calendars.data?.calendars
  useEffect(() => {
    if (!search || !account.data || !list || state.status === 'off') return
    const follow = () => void search.sync(account.data, list).catch(() => undefined)
    follow()
    const timer = window.setInterval(follow, FOLLOW_MS)
    return () => window.clearInterval(timer)
  }, [search, account.data, list, state.status])
  return search
}

/** The account's calendar search, opened (once per account and page), not followed. */
export function useOpenSearch(): CalendarSearch | null {
  const session = useRequiredSession()
  const [search, setSearch] = useState<CalendarSearch | null>(null)
  useEffect(() => {
    if (typeof indexedDB === 'undefined') return
    let live = true
    let promise = opened.get(session.accountId)
    if (!promise) {
      promise = CalendarSearch.open(session.masterKeys, session.roots.objectIdKey, session.envelopeBinding)
      opened.set(session.accountId, promise)
      promise.catch(() => opened.delete(session.accountId))
    }
    promise.then((s) => live && setSearch(s)).catch(() => undefined)
    return () => {
      live = false
    }
  }, [session.accountId, session.masterKeys, session.roots.objectIdKey, session.envelopeBinding])
  return search
}

export function useSearchState(search: CalendarSearch | null): SearchState {
  return useSyncExternalStore(
    (listener) => (search ? search.subscribe(listener) : () => undefined),
    () => (search ? search.current() : OFF),
  )
}
