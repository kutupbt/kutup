import { useQuery } from '@tanstack/react-query'
import { Search, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { toast } from 'sonner'
import { useCalendars } from '@kutup/calendar-core/api'
import { useMailAccount } from '@kutup/mail-core/api'
import type { CalendarSearch } from '@kutup/calendar-core/search'
import { isShortcutKey } from '@kutup/session/shortcuts'
import { Button } from '@kutup/ui/components/button'
import { Popover, PopoverAnchor, PopoverContent } from '@kutup/ui/components/popover'
import { formatLongDate, formatTime } from '../format'
import { useCalendarPrefs } from '../prefs'
import { useSearchState } from './useCalendarSearch'
import { utcToLocal } from '@kutup/crypto/calendar'

/**
 * Proton's calendar search: a box in the toolbar (`/` goes to it), the
 * events found listed by date, one opened in its day. Answered by this
 * browser's encrypted index; while search is off, the box offers to turn it
 * on (Proton's first search).
 */
export function SearchBox({ search }: { search: CalendarSearch | null }) {
  const { t, i18n } = useTranslation()
  const prefs = useCalendarPrefs()
  const navigate = useNavigate()
  const calendars = useCalendars()
  const account = useMailAccount()
  const state = useSearchState(search)
  const input = useRef<HTMLInputElement>(null)
  const [query, setQuery] = useState('')
  const [asked, setAsked] = useState('')
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== '/' || !isShortcutKey(event)) return
      event.preventDefault()
      input.current?.focus()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  const hits = useQuery({
    queryKey: ['calendar', 'search', asked, state.revision],
    enabled: !!search && state.status !== 'off' && asked.trim() !== '',
    queryFn: async () => {
      // Brought up to date first (one revisions read a calendar): what was
      // saved a moment ago is found.
      if (account.data && calendars.data) await search!.sync(account.data, calendars.data.calendars).catch(() => undefined)
      const found = await search!.search(asked)
      return Promise.all(found.map(async (hit) => ({ ...hit, local: hit.fullDay ? `${hit.startUtc.slice(0, 10)}T00:00:00` : await utcToLocal(hit.startUtc, prefs.zone) })))
    },
  })
  const colors = new Map((calendars.data?.calendars ?? []).map((calendar) => [calendar.id, calendar.color]))
  const open = asked.trim() !== ''
  const close = () => {
    setAsked('')
    setQuery('')
  }
  return (
    <Popover open={open} onOpenChange={(next) => !next && close()}>
      <PopoverAnchor asChild>
        <form
          role="search"
          className="relative flex items-center"
          onSubmit={(e) => {
            e.preventDefault()
            if (query === asked) void hits.refetch()
            else setAsked(query)
          }}
        >
          <Search className="pointer-events-none absolute left-2.5 size-4 text-muted-foreground" aria-hidden />
          <input
            ref={input}
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                close()
                input.current?.blur()
              }
            }}
            placeholder={t('search.placeholder')}
            aria-label={t('search.label')}
            className="h-8 w-48 rounded-md border border-input bg-background pl-8 pr-2 text-sm"
            data-testid="calendar-search"
          />
        </form>
      </PopoverAnchor>
      <PopoverContent align="end" className="w-96 p-2" data-testid="calendar-search-results">
        {state.status === 'off' ? (
          <div className="space-y-2 p-2 text-sm">
            <p>{t('search.off')}</p>
            <Button
              size="sm"
              onClick={() =>
                void search
                  ?.setEnabled(true)
                  .then(() => toast.success(t('search.turnedOn')))
                  .catch(() => toast.error(t('search.failed')))
              }
              disabled={!search}
              data-testid="calendar-search-enable"
            >
              {t('search.turnOn')}
            </Button>
          </div>
        ) : (
          <div className="space-y-1">
            {state.status === 'building' ? (
              <p className="px-2 py-1 text-xs text-muted-foreground" data-testid="calendar-search-building">
                {t('search.building', { count: state.indexed })}
              </p>
            ) : null}
            {hits.isPending ? <p className="px-2 py-1 text-sm text-muted-foreground">{t('search.searching')}</p> : null}
            {hits.data && hits.data.length === 0 ? <p className="px-2 py-1 text-sm text-muted-foreground">{t('search.none')}</p> : null}
            <ul className="max-h-96 overflow-y-auto">
              {(hits.data ?? []).map((hit) => (
                <li key={hit.eventId}>
                  <button
                    type="button"
                    className="flex w-full items-start gap-2 rounded px-2 py-1.5 text-left text-sm hover:bg-accent"
                    onClick={() => {
                      close()
                      void navigate(`/?view=day&date=${hit.local.slice(0, 10)}&event=${hit.eventId}`)
                    }}
                    data-testid="calendar-search-hit"
                  >
                    <span className="mt-1.5 size-2 shrink-0 rounded-full" style={{ background: colors.get(hit.calendarId) ?? '#8080ff' }} aria-hidden />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-medium">{hit.title || t('search.untitled')}</span>
                      <span className="block text-xs text-muted-foreground">
                        {formatLongDate(hit.local.slice(0, 10), i18n.language)}
                        {hit.fullDay ? '' : ` · ${formatTime(hit.local, i18n.language, prefs.hour12)}`}
                      </span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}
        <button type="button" className="sr-only" onClick={close} aria-label={t('search.close')}>
          <X />
        </button>
      </PopoverContent>
    </Popover>
  )
}
