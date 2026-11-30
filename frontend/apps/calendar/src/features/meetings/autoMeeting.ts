import type { CalendarUserSettings } from '@kutup/calendar-core/api'

/**
 * Whether an event's first guest brings a Kutup meeting (Proton's
 * `shouldAutoAddMeetingLink`): the account has auto-add on, the server hosts
 * meetings, and the event has no link yet (Proton leaves any link, Zoom or
 * its own, as it is).
 */
export function shouldAddMeeting({
  auto,
  available,
  link,
}: {
  auto: CalendarUserSettings['autoMeeting'] | undefined
  available: boolean | undefined
  link: string | null | undefined
}): boolean {
  return auto !== undefined && auto !== 'off' && available === true && !link
}
