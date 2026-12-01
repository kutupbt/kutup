import { useQuery } from '@tanstack/react-query'
import { isCommanderKey, isShortcutKey } from '@kutup/session/shortcuts'
import { Commander } from '@kutup/ui/components/commander'
import type { CommanderItem } from '@kutup/ui/lib/commanderItems'
import { useNewEventDefaults } from './newEventDefaults'
import { openShortcuts } from './shortcutsState'
import { Calendar as MonthIcon, List as ListIcon, Search as SearchIcon, CalendarCheck, CalendarDays, CalendarRange, ChevronLeft, ChevronRight, Plus } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useCalendars, useEvents, type Calendar } from '@kutup/calendar-core/api'
import { addDays, isoWeek, rowWeek, type CivilDate } from '@kutup/calendar-core/time'
import { localToUtc } from '@kutup/crypto/calendar'
import { Alert } from '@kutup/ui/components/alert'
import { Button } from '@kutup/ui/components/button'
import { CalendarSkeleton } from '@kutup/ui/components/skeleton'
import { apiErrorMessage } from '@kutup/ui/lib/apiError'
import { cn } from '@kutup/ui/lib/cn'
import { useAutoAdd } from './invitations/useAutoAdd'
import { CalendarPopovers } from './CalendarPopovers'
import { draftCovers, ghostCovers, pressDays, pressShiftDays, type DaySpanGhost } from './DaySpan'
import { EventChip } from './EventChip'
import { formatDayNumber, formatLongDate, formatTitle, formatWeekday } from './format'
import { newEventStart } from './gridInteraction'
import { openMoved, openNew } from './moves'
import { covers, placeAll, type Placed } from './placement'
import { openPopover, usePopover } from './popoverState'
import { holdTouches, pressActive } from './press'
import { useNarrow } from './narrow'
import { useCalendarPrefs } from './prefs'
import { SearchBox } from './search/SearchBox'
import { useCalendarSearch } from './search/useCalendarSearch'
import { TimeGrid } from './TimeGrid'
import { AgendaView } from './AgendaView'
import { useNowMinutes, useToday } from './today'
import { shownDays, stepDate, useCalendarLocation, VIEWS } from './viewState'

/** The calendar: a day, a week or a month of the shown calendars' events. */
export function CalendarPage() {
  const { t, i18n } = useTranslation()
  const prefs = useCalendarPrefs()
  const search = useCalendarSearch()
  const today = useToday(prefs.zone)
  const nowMinutes = useNowMinutes(prefs.zone)
  const location = useCalendarLocation(today)
  const { date, go } = location
  // Week and month are for wider screens (Proton's): a phone shows one day.
  const narrow = useNarrow()
  const view = narrow ? 'day' : location.view
  const customRange = narrow ? 0 : location.range

  const days = useMemo(() => (date ? shownDays(view, date, customRange, prefs.weekStart) : []), [view, date, customRange, prefs.weekStart])
  // Proton's `handleClickDateWeekView`: a day's header opens that day.
  const openDay = (day: CivilDate) => go({ view: 'day', date: day, range: 0 })
  const range = useQuery({
    queryKey: ['calendar', 'range', prefs.zone, days[0], days.at(-1)],
    enabled: days.length > 0,
    queryFn: async () => ({
      start: await localToUtc(`${days[0]}T00:00:00`, prefs.zone),
      end: await localToUtc(`${addDays(days.at(-1)!, 1)}T00:00:00`, prefs.zone),
    }),
  })
  const calendars = useCalendars()
  useAutoAdd(calendars.data?.calendars)
  const events = useEvents(calendars.data?.calendars, range.data?.start ?? '', range.data?.end ?? '')
  const colors = useMemo(() => new Map((calendars.data?.calendars ?? []).map((c: Calendar) => [c.id, c.color])), [calendars.data])
  const placed = useQuery({
    queryKey: ['calendar', 'placed', prefs.zone, events.dataUpdatedAt],
    enabled: !!events.data && !!range.data,
    // Repeating events drawn occurrence by occurrence in the shown days.
    queryFn: () => placeAll(events.data!.events, (event) => colors.get(event.calendarId) ?? '#8080ff', prefs.zone, range.data!.start, range.data!.end),
  })

  const newEvents = useNewEventDefaults()
  // Proton's shortcuts (and D W M): ← → through time, T today, the views,
  // N a new event, ? the list. Off for the account: none of them.
  // At the next half hour from now in the calendar's zone, as Proton's new
  // event: tomorrow's first once today's last has begun.
  const newEventNow = () => {
    if (!today) return
    const next = newEventStart(nowMinutes, newEvents.duration)
    void openNew(addDays(today, next.dayOffset), next.start, next.end, prefs.zone)
  }
  // Proton's quick actions (Meta+K), its list.
  const [commander, setCommander] = useState(false)
  const commanderItems: CommanderItem[] = date
    ? [
        { id: 'new-event', label: t('keys.newEvent'), icon: Plus, keys: ['N'], action: newEventNow },
        { id: 'today', label: t('keys.today'), icon: CalendarCheck, keys: ['T'], action: () => today && go({ date: today, range: 0 }) },
        { id: 'day', label: t('keys.day'), icon: CalendarDays, keys: ['D'], action: () => go({ view: 'day', range: 0 }) },
        { id: 'week', label: t('keys.week'), icon: CalendarRange, keys: ['W'], action: () => go({ view: 'week', range: 0 }) },
        { id: 'month', label: t('keys.month'), icon: MonthIcon, keys: ['M'], action: () => go({ view: 'month', range: 0 }) },
        { id: 'agenda', label: t('keys.agenda'), icon: ListIcon, keys: ['A'], action: () => go({ view: 'agenda', range: 0 }) },
        { id: 'search', label: t('keys.search'), icon: SearchIcon, keys: ['/'], action: () => document.querySelector<HTMLInputElement>('[data-testid="calendar-search"]')?.focus() },
        { id: 'next', label: t('keys.next'), icon: ChevronRight, keys: ['→'], action: () => go({ date: stepDate(view, date, customRange, 1) }) },
        { id: 'previous', label: t('keys.previous'), icon: ChevronLeft, keys: ['←'], action: () => go({ date: stepDate(view, date, customRange, -1) }) },
      ]
    : []
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (isCommanderKey(e) && date) {
        e.preventDefault()
        setCommander(true)
        return
      }
      if (!isShortcutKey(e) || !date || pressActive()) return
      const key = e.key.length === 1 ? e.key.toLowerCase() : e.key
      if (key === 'ArrowLeft') go({ date: stepDate(view, date, customRange, -1) })
      else if (key === 'ArrowRight') go({ date: stepDate(view, date, customRange, 1) })
      else if (key === 't' && today) go({ date: today, range: 0 })
      else if (key === '1' || key === 'd') go({ view: 'day', range: 0 })
      else if (key === '2' || key === 'w') go({ view: 'week', range: 0 })
      else if (key === '3' || key === 'm') go({ view: 'month', range: 0 })
      else if (key === '4' || key === 'a') go({ view: 'agenda', range: 0 })
      else if (key === '?') openShortcuts()
      else if (key === 'n' && today) newEventNow()
      else return
      e.preventDefault()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })

  if (!date || calendars.isPending) return <CalendarSkeleton label={t('common.loading')} />
  if (calendars.isError) return <Alert variant="error">{apiErrorMessage(calendars.error, t('calendars.loadFailed'))}</Alert>

  const unreadable = (calendars.data.unreadable ?? 0) + (events.data?.unreadable ?? 0)
  return (
    <div className="flex h-full min-h-0 flex-col print:h-auto">
      {/* Printed above the grid (Proton's only-print): the zone, the shown calendars, the range. */}
      <div className="hidden space-y-1 px-4 pb-2 text-sm print:block" data-testid="calendar-print-head">
        <p className="font-display text-lg font-semibold">{formatTitle(view, date, i18n.language)}</p>
        <p className="text-muted-foreground">{prefs.zone.replaceAll('_', ' ')}</p>
        <ul className="flex flex-wrap gap-x-4 gap-y-1">
          {calendars.data.calendars
            .filter((calendar) => calendar.display)
            .map((calendar) => (
              <li key={calendar.id} className="flex items-center gap-1.5">
                <span className="size-2.5 rounded-full [print-color-adjust:exact]" style={{ background: calendar.color }} aria-hidden />
                {calendar.name}
              </li>
            ))}
        </ul>
      </div>
      <div className="flex flex-wrap items-center gap-2 border-b border-border px-4 py-2 print:hidden">
        <Button variant="outline" size="sm" onClick={() => today && go({ date: today, range: 0 })} data-testid="calendar-today">
          {t('view.today')}
        </Button>
        <Button variant="ghost" size="icon" aria-label={t('view.previous')} onClick={() => go({ date: stepDate(view, date, customRange, -1) })} data-testid="calendar-previous">
          <ChevronLeft />
        </Button>
        <Button variant="ghost" size="icon" aria-label={t('view.next')} onClick={() => go({ date: stepDate(view, date, customRange, 1) })} data-testid="calendar-next">
          <ChevronRight />
        </Button>
        <h1 className="min-w-0 flex-1 truncate font-display text-lg font-semibold" data-testid="calendar-title">
          {formatTitle(view, date, i18n.language)}
        </h1>
        {prefs.weekNumbers && view !== 'month' && date ? (
          <span className="rounded bg-muted px-1.5 py-0.5 text-xs text-muted-foreground" data-testid="calendar-title-week">
            {t('view.weekNumber', { week: isoWeek(date) })}
          </span>
        ) : null}
        <SearchBox search={search} />
        <div role="tablist" aria-label={t('view.label')} className="hidden rounded-md border border-border p-0.5 md:flex">
          {VIEWS.map((option) => (
            <button
              key={option}
              type="button"
              role="tab"
              aria-selected={view === option && customRange === 0}
              onClick={() => go({ view: option, range: 0 })}
              className={cn('rounded px-3 py-1 text-sm', view === option && customRange === 0 ? 'bg-accent font-medium' : 'text-muted-foreground hover:text-foreground')}
              data-testid={`calendar-view-${option}`}
            >
              {t(`view.${option}`)}
            </button>
          ))}
        </div>
      </div>
      <Commander open={commander} onOpenChange={setCommander} items={commanderItems} />
      {unreadable > 0 ? (
        <Alert variant="warn" className="m-3">
          {t('events.unreadable', { count: unreadable })}
        </Alert>
      ) : null}
      {events.isError ? <Alert variant="error" className="m-3">{apiErrorMessage(events.error, t('events.loadFailed'))}</Alert> : null}
      {calendars.data.calendars.length === 0 ? (
        <p className="p-6 text-sm text-muted-foreground">{t('calendars.none')}</p>
      ) : view === 'agenda' ? (
        <AgendaView days={days} today={today} placed={placed.data ?? []} onOpenDay={openDay} />
      ) : view === 'month' ? (
        <MonthView days={days} month={customRange > 0 ? null : date.slice(0, 7)} today={today} placed={placed.data ?? []} onOpenDay={openDay} />
      ) : (
        <TimeGrid days={days} today={today} placed={placed.data ?? []} scrollKey={`${view}-${date}-${customRange}`} onOpenDay={openDay} />
      )}
      <CalendarPopovers placed={placed.data ?? []} />
    </div>
  )
}

/**
 * The month (or a custom range of weeks): drag across days for an all-day
 * event; a day's number opens that day, "+N more" its events (Proton's
 * `MorePopoverEvent`).
 */
function MonthView({
  days,
  month,
  today,
  placed,
  onOpenDay,
}: {
  days: CivilDate[]
  /** The month shown (its other days dimmed); null for a custom range. */
  month: string | null
  today?: CivilDate
  placed: Placed[]
  onOpenDay: (day: CivilDate) => void
}) {
  const { t, i18n } = useTranslation()
  const prefs = useCalendarPrefs()
  const popover = usePopover()
  const [ghost, setGhost] = useState<DaySpanGhost | null>(null)
  const shown = 3
  // An armed touch (or a pen) over the month's cells drags, never scrolls.
  const grid = useRef<HTMLDivElement>(null)
  useEffect(() => (grid.current ? holdTouches(grid.current) : undefined), [])
  return (
    <div
      ref={grid}
      className="grid min-h-0 flex-1 select-none grid-cols-7"
      style={{ gridTemplateRows: `auto repeat(${days.length / 7}, minmax(0, 1fr))` }}
      data-testid="calendar-month"
    >
      {days.slice(0, 7).map((day) => (
        <div key={`head-${day}`} className="border-b border-border px-2 py-1 text-xs font-medium text-muted-foreground">
          {formatWeekday(day, i18n.language)}
        </div>
      ))}
      {days.map((day, index) => {
        const weekNumber = prefs.weekNumbers && index % 7 === 0 ? rowWeek(days.slice(index, index + 7)) : null
        const here = placed
          .filter((p) => covers(p, day))
          .sort((a, b) => Number(b.allDay) - Number(a.allDay) || a.start.localeCompare(b.start))
        return (
          <div
            key={day}
            role="button"
            tabIndex={0}
            data-day={day}
            // Proton's day grid: drag across days for a multi-day all-day event, click for one.
            aria-label={t('view.newOn', { day: formatLongDate(day, i18n.language) })}
            onPointerDown={(e) => {
              if (e.target instanceof Element && e.target.closest('[data-testid="calendar-event"], [data-day-link], [data-more]')) return
              pressDays(e, day, setGhost, null)
            }}
            onKeyDown={(e) => {
              if (e.target !== e.currentTarget || (e.key !== 'Enter' && e.key !== ' ')) return
              e.preventDefault()
              openPopover({ kind: 'create', target: { kind: 'new', date: day, allDay: true } }, e.currentTarget)
            }}
            className={cn(
              'min-h-24 touch-pan-y space-y-0.5 overflow-hidden border-b border-r border-border p-1',
              month !== null && !day.startsWith(month) && 'bg-muted/40 text-muted-foreground',
              (ghostCovers(ghost, day) || draftCovers(popover, day)) && 'bg-primary/15',
            )}
            data-testid={`calendar-day-${day}`}
          >
            {weekNumber !== null ? (
              <span className="float-left mt-1 text-[10px] font-medium text-muted-foreground" title={t('view.weekNumber', { week: weekNumber })} data-testid="calendar-week-number">
                {weekNumber}
              </span>
            ) : null}
            <button
              type="button"
              data-day-link
              onClick={() => onOpenDay(day)}
              aria-label={t('view.openDay', { day: formatLongDate(day, i18n.language) })}
              aria-current={day === today ? 'date' : undefined}
              className={cn(
                'ml-auto grid size-6 place-items-center rounded-full text-xs hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                day === today && 'bg-primary text-primary-foreground hover:bg-primary/90',
              )}
              data-testid={`calendar-day-link-${day}`}
            >
              {formatDayNumber(day, i18n.language)}
            </button>
            {here.slice(0, shown).map((p) => (
              <EventChip
                key={p.key}
                placed={p}
                showTime
                faded={ghost?.kind === 'shift' && ghost.placed === p}
                onPointerDown={(e) => pressShiftDays(e, p, day, setGhost, (q, d, m) => void openMoved(q, d, m, prefs.zone), null)}
              />
            ))}
            {here.length > shown ? (
              <button
                type="button"
                data-more
                onClick={(e) => openPopover({ kind: 'more', day }, e.currentTarget.closest('[data-day]') ?? e.currentTarget, e.currentTarget)}
                className="w-full rounded px-1.5 text-left text-xs text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                aria-haspopup="dialog"
                aria-label={t('view.moreLabel', { count: here.length - shown, day: formatLongDate(day, i18n.language) })}
                data-testid="calendar-more"
              >
                {t('view.more', { count: here.length - shown })}
              </button>
            ) : null}
          </div>
        )
      })}
    </div>
  )
}
