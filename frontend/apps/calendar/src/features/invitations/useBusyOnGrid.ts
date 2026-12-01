import { useQueries, useQuery } from '@tanstack/react-query'
import { loadAvailability } from '@kutup/calendar-core/busy'
import { addDays, type CivilDate } from '@kutup/calendar-core/time'
import { localToUtc, utcToLocal } from '@kutup/crypto/calendar'
import { useShownBusy } from './busyShown'

/** A guest's busy time as the grid draws it: wall-clock times in the view's zone. */
export interface GridBusy {
  email: string
  color: string
  start: string
  end: string
  fullDay: boolean
}

/**
 * The shown guests' busy times over the days on screen (Proton's busy
 * slots on the grid while an event is planned), in the view's zone. Read
 * from the same busy-times route as the participants row.
 */
export function useBusyOnGrid(days: readonly CivilDate[], zone: string): GridBusy[] {
  const shown = useShownBusy()
  const first = days[0]
  const last = days.at(-1)
  const window = useQuery({
    queryKey: ['calendar', 'busy-window', zone, first, last],
    enabled: !!first && !!last && shown.length > 0,
    staleTime: Infinity,
    queryFn: async () => ({
      start: await localToUtc(`${first}T00:00:00`, zone),
      end: await localToUtc(`${addDays(last!, 1)}T00:00:00`, zone),
    }),
  })
  const answers = useQueries({
    queries: shown.map((guest) => ({
      queryKey: ['calendar', 'busy-grid', guest.email, window.data?.start, window.data?.end, zone],
      enabled: !!window.data,
      staleTime: 60_000,
      queryFn: async (): Promise<GridBusy[]> => {
        const { busy } = await loadAvailability(guest.email, window.data!.start, window.data!.end)
        return Promise.all(
          busy.map(async (block) => ({
            email: guest.email,
            color: guest.color,
            // An all-day block covers its dates whatever the zone.
            start: block.fullDay ? `${block.startUtc.slice(0, 10)}T00:00:00` : await utcToLocal(block.startUtc, zone),
            end: block.fullDay ? `${block.endUtc.slice(0, 10)}T00:00:00` : await utcToLocal(block.endUtc, zone),
            fullDay: block.fullDay,
          })),
        )
      },
    })),
  })
  return answers.flatMap((answer) => answer.data ?? [])
}
