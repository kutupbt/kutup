import { useTranslation } from 'react-i18next'
import type { CivilDate } from '@kutup/calendar-core/time'
import { cn } from '@kutup/ui/lib/cn'
import { EventChip } from './EventChip'
import { formatLongDate } from './format'
import { covers, type Placed } from './placement'

/**
 * The agenda (calendar.md §13, Kutup's own view; Google's "Schedule"): the
 * shown days that have events, each with its events in order, all-day ones
 * first. An event opens as on the grid; a day's date opens that day.
 */
export function AgendaView({
  days,
  today,
  placed,
  onOpenDay,
}: {
  days: readonly CivilDate[]
  today?: CivilDate
  placed: readonly Placed[]
  onOpenDay: (day: CivilDate) => void
}) {
  const { t, i18n } = useTranslation()
  const shown = days
    .map((day) => ({
      day,
      events: placed.filter((p) => covers(p, day)).sort((a, b) => Number(b.allDay) - Number(a.allDay) || a.start.localeCompare(b.start)),
    }))
    .filter((d) => d.events.length > 0)
  if (!shown.length) {
    return (
      <p className="px-4 py-10 text-center text-sm text-muted-foreground" data-testid="calendar-agenda-empty">
        {t('agenda.none', { count: days.length })}
      </p>
    )
  }
  return (
    <ol className="min-h-0 flex-1 divide-y divide-border overflow-y-auto" data-testid="calendar-agenda">
      {shown.map(({ day, events }) => (
        <li key={day} className="flex gap-4 px-4 py-3" data-testid="calendar-agenda-day" data-day={day}>
          <button
            type="button"
            onClick={() => onOpenDay(day)}
            className={cn('w-40 shrink-0 text-left text-sm hover:underline', day === today ? 'font-semibold text-primary' : 'text-muted-foreground')}
          >
            {formatLongDate(day, i18n.language)}
          </button>
          <ul className="min-w-0 flex-1 space-y-1">
            {events.map((p) => (
              <li key={p.key}>
                <EventChip placed={p} showTime={!p.allDay} />
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ol>
  )
}
