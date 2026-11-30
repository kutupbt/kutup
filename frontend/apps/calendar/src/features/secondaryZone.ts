import { useQuery } from '@tanstack/react-query'
import type { CivilDate } from '@kutup/calendar-core/time'
import { localToUtc, utcToLocal } from '@kutup/crypto/calendar'

// The second zone beside the hours (Proton's SecondaryTimezone): one shift
// for the whole view, read at noon of its first day, as Proton's
// `getNoonDateForTimeZoneOffset` (a change of offset inside the view, at a
// DST change, is not drawn; Proton's isn't either).

export interface ZoneShift {
  /** The second zone's clock minus the view's, in minutes. */
  minutes: number
  /** The second zone's offset from UTC, as its column's head: `GMT+3`. */
  label: string
  /** The view's own zone's, over its hours. */
  ownLabel: string
}

/** `GMT`, `GMT+3`, `GMT-4`, `GMT+5:30`. */
export function gmtLabel(offsetMinutes: number): string {
  if (offsetMinutes === 0) return 'GMT'
  const sign = offsetMinutes > 0 ? '+' : '-'
  const abs = Math.abs(offsetMinutes)
  const hours = Math.floor(abs / 60)
  const minutes = abs % 60
  return `GMT${sign}${hours}${minutes ? `:${String(minutes).padStart(2, '0')}` : ''}`
}

/** The view's hour `hour` on the second zone's clock, as a wall-clock time `2000-01-01T07:30:00`. */
export function shiftedHour(hour: number, shiftMinutes: number): string {
  const total = (((hour * 60 + shiftMinutes) % 1440) + 1440) % 1440
  const hh = String(Math.floor(total / 60)).padStart(2, '0')
  const mm = String(total % 60).padStart(2, '0')
  return `2000-01-01T${hh}:${mm}:00`
}

/** How far the second zone's clock is from the view's on `day`. */
export async function zoneShift(day: CivilDate, zone: string, secondary: string): Promise<ZoneShift> {
  const noon = `${day}T12:00:00`
  const utc = await localToUtc(noon, zone)
  const there = await utcToLocal(utc, secondary)
  const at = (local: string) => Date.parse(`${local}Z`)
  return {
    minutes: Math.round((at(there) - at(noon)) / 60_000),
    label: gmtLabel(Math.round((at(there) - Date.parse(utc)) / 60_000)),
    ownLabel: gmtLabel(Math.round((at(noon) - Date.parse(utc)) / 60_000)),
  }
}

/** The shift for a view starting on `day`, or null with no second zone (or the same zone). */
export function useZoneShift(day: CivilDate | undefined, zone: string, secondary: string | null): ZoneShift | null {
  const shown = !!day && !!secondary && secondary !== zone
  const shift = useQuery({
    queryKey: ['calendar', 'zone-shift', day, zone, secondary],
    enabled: shown,
    staleTime: Infinity,
    queryFn: () => zoneShift(day!, zone, secondary!),
  })
  return shown ? (shift.data ?? null) : null
}
