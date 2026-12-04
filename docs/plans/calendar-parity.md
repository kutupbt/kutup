# Calendar: Proton Calendar parity

**Status:** the gap list, 2026-11-24. The goal for Calendar is Proton
Calendar's feature set (the standing rule: copy Proton where it does it
right, [`calendar.md`](calendar.md)). This lists every user-facing feature
of Proton Calendar's web client, where Kutup Calendar stands, and the order
to close the gaps. Each slice gets its own plan before it is built (the
phases E1–E5 are in [`calendar.md`](calendar.md), E3 in
[`calendar-e3.md`](calendar-e3.md), E4 in `calendar-e4.md` on
`docs/calendar-e4`, approved 2026-11-18); keep this list current as they
land.

Read from `WebClients` (`kutup-references/WebClients`, 2026-11-24). Paths
in the Proton column are shortened: `cal/` is
`applications/calendar/src/app/`, `pcc/` is
`packages/components/containers/calendar/`, `psl/` is
`packages/shared/lib/`. Kutup read from the code on master (592ced04, with
E1, E2's core, server and reminders, and E3 merged), not from the plans:
what the website really does end to end. Paths in the Kutup column are under
`frontend/apps/calendar/src/` unless they start with `crates/` or
`frontend/`.

**Key:** ✅ works end to end · 🟡 partial or in progress (what is missing
is said) · ❌ missing · ➖ not for Kutup (Proton lacks it, or decided
against; not counted). "Planned" names the phase or plan that covers a gap;
"not planned" means no Kutup plan covers it yet.

**Summary** (rows per area, 2026-11-30):

| Area | ✅ | 🟡 | ❌ |
|---|---|---|---|
| Views and navigation | 14 | 0 | 0 |
| Creating and moving on the grid | 10 | 0 | 0 |
| The event editor | 9 | 0 | 1 |
| Recurrence | 5 | 0 | 0 |
| Reminders and notifications | 6 | 0 | 0 |
| Time zones | 5 | 0 | 0 |
| Calendars | 8 | 1 | 0 |
| Settings | 5 | 0 | 1 |
| Sharing: members and links | 11 | 0 | 2 |
| Busy/free | 4 | 0 | 0 |
| Invitations | 10 | 0 | 0 |
| Import, export and other calendars | 4 | 0 | 0 |
| Video calls | 1 | 0 | 0 |
| Search and shortcuts | 3 | 0 | 0 |
| Booking pages | 0 | 0 | 1 |
| Other apps and platforms | 4 | 0 | 1 |
| **All** | **99** | **1** | **6** |

## Views and navigation

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Day, week and month views | `cal/components/ViewSelector.tsx` | ✅ | `features/CalendarPage.tsx`; the view and date in the address bar (`?view=&date=`) |
| Today, previous, next; the range as the title | `cal/components/DateCursorButtons.tsx`, `cal/containers/calendar/getTitleDateString.ts` | ✅ | `features/format.ts` |
| Current-time line; the grid scrolled to now | `cal/components/calendar/TimeGrid.tsx` | ✅ | `features/TimeGrid.tsx`, refreshed every 30 seconds |
| Overlapping events side by side | `cal/components/calendar/layout.ts` | ✅ | `features/placement.ts` (`columns`) |
| Mini month navigator in the sidebar | `packages/components/components/miniCalendar/LocalizedMiniCalendar.tsx` | ✅ | `features/MiniCalendar.tsx`; no week numbers until the setting (E2 §7) |
| Custom range (days or weeks dragged on the mini calendar) | `VIEWS.CUSTOM`, `ViewSelector.tsx` "Custom" | ✅ | `features/viewState.ts` (`?range=`): days as a week, a week or more as a month of weeks |
| A day header opens that day | `handleClickDateWeekView` in `InteractiveCalendarView.tsx` | ✅ | week and month day numbers (`features/TimeGrid.tsx`, `CalendarPage.tsx`) |
| "+N more" in the month opens the day's events | `cal/components/events/MorePopoverEvent.tsx` | ✅ | `features/CalendarPopovers.tsx` (`DayEvents`) |
| Week numbers | `pcc/settings/CalendarLayoutSection.tsx` "Show week numbers" | ✅ | account setting (`weekNumbers`): on each month row, beside the day and week title, and in the mini calendar ([calendar.md, E2 §7](calendar.md)) |
| Default view | `pcc/settings/ViewPreferenceSelector.tsx` | ✅ | account setting (`defaultView`): where Calendar opens |
| Agenda (list) view | `VIEWS.AGENDA` (commented out in `ViewSelector.tsx`; search results are the only list) | ✅ | Kutup's own aim (calendar.md §13), not Proton's: the next 30 days that have events, by day; A or 4 (`features/AgendaView.tsx`) |
| Print the shown range | `cal/containers/calendar/CalendarContainerView.tsx` (`only-print`: the zone and the shown calendars above the grid) | ✅ | the browser's print: no sidebar, header or toolbar; a head with the range, the zone and the shown calendars; the whole day (`features/CalendarPage.tsx`, spec 236). The now line's dot is kept inside the day: in a day's last minutes it reached below 24 hours and made the grid taller (master CI failed spec 236 at 23:56 UTC, 2026-12-02; `TimeGrid.tsx`) |
| Today's date in the tab's icon | `cal/hooks/useCalendarFavicon.ts` | ✅ | `features/favicon.ts`: drawn in the page (no 31 files), in the calendar's zone, changing at midnight |
| Collapse the sidebar | `cal/containers/calendar/CalendarSidebarCollapsedButton.tsx` | ✅ | `AppShell`'s `collapsible` (opt-in; Calendar uses it): a rail with the logo, "New event" as an icon and the expand button, remembered in this browser |
| Year view | `VIEWS.YEAR` (commented out) | ➖ | Proton doesn't offer it |

## Creating and moving on the grid

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Click for a 30-minute event, drag to create | `cal/components/calendar/interactions/timeGridMouseHandler.ts` | ✅ | `features/gridInteraction.ts`, `features/TimeGrid.tsx`; Proton's 30-minute snap and 20 px threshold |
| Drag on the day grid (all-day row, month) for all-day events | `interactions/dayGridMouseHandler.ts` | ✅ | `features/DaySpan.ts` |
| Drag an event to move it (across days) | as above | ✅ | `features/moves.ts`; the editor opens with the new times |
| Resize by the bottom edge | only booking ranges | ✅ | beyond Proton (calendar.md "Calendar UX parity") |
| Touch (long press) and keyboard paths on the grid | none | ✅ | beyond Proton: `features/press.ts`, slots as cells, Alt+arrows move |
| Escape cancels a drag | none | ✅ | beyond Proton |
| Quick-create popover (title, Save, More options) | `cal/components/eventModal/CreateEventPopover.tsx` | ✅ | `features/CalendarPopovers.tsx` (`QuickCreate`): title, the calendar, the span; dates and times in More options |
| Event peek popover (details, Edit, Delete) | `cal/components/events/EventPopover.tsx`, `PopoverEventContent.tsx` | ✅ | `features/CalendarPopovers.tsx` (`EventPeek`); Delete through `features/EventDelete.tsx` |
| Duplicate an event | `cal/components/events/eventPopoverButtons/EventPopoverButtons.tsx` "Duplicate event" | ✅ | the editor as a new event; a series' rule kept, a changed occurrence's dropped |
| A repeating event moved or resized asks "this / this and future / all" | `cal/containers/calendar/confirmationModals/SelectRecurringType.tsx`, `eventActions/getRecurringSaveType.ts` | ✅ | a move or resize opens the editor at the new time (`features/moves.ts`); saving asks (`recurrence/RecurringDialog.tsx`, `choicesFor`) |

## The event editor

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Title, all day, start and end, location, description, calendar | `cal/components/eventModal/EventForm.tsx`, `rows/` | ✅ | `features/EventDialog.tsx`; every field encrypted and signed |
| Notifications per event, the calendar's defaults until edited | `pcc/notifications/` | ✅ | `features/reminders/ReminderList.tsx` |
| Delete, with a confirmation | `confirmationModals/DeleteConfirmModal.tsx` | ✅ | |
| Edited on another device first: told, not overwritten | (sync errors) | ✅ | `events.changedElsewhere`, revision checks |
| Signature check | `getEventInformation.ts` (verification status) | ✅ | "Not verified" on an event whose signature fails |
| Start and end time zones apart | `rows/DateTimeRow.tsx` "Show time zones" | ✅ | "Different end time zone" in the editor (shown when they differ): the end written in its own zone, the order checked as instants (`features/eventDraft.ts`) |
| Repeat | `inputs/FrequencyInput.tsx`, `CustomFrequencyModal.tsx`, `rows/RepeatEveryRow.tsx`, `RepeatOnRow.tsx`, `EndsRow.tsx` | ✅ | `recurrence/RepeatField.tsx`: Proton's choices and custom (every N, weekdays, monthly by day or nth weekday, ends after or on) |
| Participants | `rows/RowParticipants.tsx`, `inputs/ParticipantsInput.tsx` | ✅ | E4c: `features/invitations/ParticipantsRow.tsx` |
| Colour per event | `inputs/EventColorSelect.tsx` "Custom event colors" | ❌ | events take their calendar's colour; not planned |
| Links in the description and location clickable | `cal/hooks/useUrlifyString.tsx` | ✅ | `features/linkText.ts`: http, https and mailto only, written as text (never HTML), `rel="noopener noreferrer"` |

## Recurrence

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Proton's rule subset (daily to yearly, interval, count or until, weekdays, monthly by day or nth weekday) | `psl/calendar/recurrence/rrule.ts` | ✅ | the Rust core parses, normalises and expands it (`crates/kutup-crypto/src/calendar_recurrence.rs`, vectors, fuzzing); the server takes it (range end); the editor writes it (`RepeatField`) |
| Occurrences shown in the views | `psl/calendar/recurrence/recurring.ts` | ✅ | `features/placement.ts` (`instancesOf`): every occurrence in the shown range, from the Rust core's expansion |
| Change or delete one occurrence | `cal/containers/calendar/recurrence/updateSingleRecurrence.ts`, `deleteSingleRecurrence.ts` | ✅ | `recurrence/actions.ts` (`'single'`): a changed occurrence (RECURRENCE-ID) or an EXDATE; the server checks it against the series |
| This and future occurrences | `recurrence/createFutureRecurrence.ts`, `deleteFutureRecurrence.ts` | ✅ | `recurrence/actions.ts` (`'future'`): the series ends, a new one starts (idempotent steps, calendar.md E2 §2) |
| All occurrences, with Proton's three choices when the start moved | `eventActions/getRecurringUpdateAllPossibilities.ts`, `confirmationModals/editRecurring/` | ✅ | `recurrence/actions.ts` (`planAll`): times kept, same day new time, or the series starts where the form says; changed occurrences follow (Proton's smart rules) |

## Reminders and notifications

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Notifications in an open tab | `cal/containers/alarms/AlarmWatcher.tsx` | ✅ | `features/reminders/AlarmWatcher.tsx`, `alarmChain.ts`; Proton's texts and one-minute cutoff |
| Email reminders | server (`Alarm.ts`) | ✅ | `crates/kutup-server/src/calendar_alarms.rs`: the time only, never the title |
| Reminders with Calendar closed (web push) | none | ✅ | beyond Proton: `features/reminders/push.ts`, the shared service worker |
| Picker: minutes to weeks before, at the start; all-day on the day or before at a time | `pcc/notifications/` | ✅ | `features/reminders/triggers.ts` |
| Defaults per calendar, timed and all-day | `pcc/settings/CalendarEventDefaultsSection.tsx` | ✅ | `features/CalendarDialog.tsx` |
| Asking for permission (banner) | `NotificationManagerInjector.tsx` | ✅ | `NotificationBanner` in `app/CalendarShell.tsx`, and `NotificationSettings.tsx` |

## Time zones

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Correct across DST; all-day and floating times | `psl/date/timezone.ts` | ✅ | jiff with the bundled tzdb (`features/dst.test.ts`) |
| Primary zone | `pcc/settings/PrimaryTimezoneSection.tsx` | ✅ | the account's (`PUT /api/v1/calendar/settings`): every device shows it, reminders fire in it |
| Auto-detect the zone, offer to update on a change | `pcc/settings/AutoDetectPrimaryTimezoneSection.tsx`, `cal/containers/settings/AskUpdateTimezoneModal.tsx` | ✅ | `features/reminders/ZonePrompt.tsx`: "Time zone changed — Update", once per new zone; `askZone` turns it off |
| Secondary zone column | `pcc/settings/SecondaryTimezoneSection.tsx`, `ShowSecondaryTimezoneToggle.tsx` | ✅ | account settings (`secondaryZone`, `showSecondaryZone`), its hours left of the view's in the day and week views (`features/secondaryZone.ts`) |
| Per-event zones (start and end apart) | `rows/DateTimeRow.tsx` | ✅ | "Different end time zone" in the editor (shown when they differ): the end written in its own zone, the order checked as instants (`features/eventDraft.ts`) |

## Calendars

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Create, rename, recolour, describe, delete | `pcc/calendarModal/personalCalendarModal/PersonalCalendarModal.tsx`, `pcc/settings/CalendarDeleteSection.tsx` | ✅ | `features/CalendarDialog.tsx`; names and descriptions encrypted (D-1, beyond Proton) |
| A first calendar made on the first open | `cal/containers/setup/CalendarSetupContainer.tsx` | ✅ | `useFirstCalendar` in `app/CalendarShell.tsx` |
| Show or hide a calendar, kept on every device | `cal/containers/calendar/CalendarSidebarListItem.tsx` | ✅ | `display` in the account's `calendarSettings` |
| Leave a calendar shared with you | `CalendarDeleteSection.tsx` "Leave calendar?" | ✅ | `sharing.leave` |
| Calendars per account limit | `CalendarLimitReachedModal.tsx` | ✅ | an administrators' setting |
| Old key generations tidied up | none | ✅ | beyond Proton (E3's rotation): `calendars.keys.compact` |
| Key reset and reactivation after a password reset | `cal/containers/setup/CalendarResetSection.tsx`, `CalendarReactivateSection.tsx` | ➖ | not needed: the passphrase is on the account key (W4), which a recovery keeps |
| Default calendar | `pcc/settings/MyCalendarsSection.tsx` "Default calendar updated" | ✅ | account setting (`defaultCalendarId`): new events go there |
| Default event duration per calendar (30, 60, 90, 120) | `PersonalCalendarModal.tsx` "Event duration" | ✅ | per member and calendar (`calendar_members.default_duration`), set in the calendar's dialog |
| The address a calendar sends invitations from | `PersonalCalendarModal.tsx` "Email address" | 🟡 | E4: the account's own address; a shared mailbox's is on the roadmap |

## Settings

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Week start, clock (12/24 h) | `pcc/settings/WeekStartSelector.tsx`, account time format | ✅ | account settings (`weekStart`, `hour12`), the same on every device |
| Invitation language ("Send in") | `pcc/settings/InviteLocaleSelector.tsx`, `CalendarInvitationsSection.tsx` | ✅ | E4: `features/invitations/InvitationSettings.tsx`, on the account (`calendar_invite_settings`) |
| "Add to calendar and mark as pending" for received invitations | `CalendarInvitationsSection.tsx` | ✅ | E4: on the account, on by default; Kutup invitations adopted at once (`useAutoAdd`), outside ones added when Mail shows them |
| Auto-add video links to invitations | `CalendarInvitationsSection.tsx` "Auto-add Meet links" | ✅ | `features/meetings/MeetingRow.tsx`: the first guest brings a Kutup meeting; said once, with "Turn off auto-add"; `autoMeeting` account setting ([calendar.md](calendar.md)) |
| "Show others when I'm busy" default for new calendars | `CalendarEventDefaultsSection.tsx` | ❌ | left out of E3 on purpose (roadmap); not planned |
| Keyboard shortcuts on or off | `pcc/settings/CalendarOtherPreferencesSection.tsx` | ✅ | one account switch for every app (`account_ui_preferences.shortcuts`, #459): `?` and Settings show it |
| Quick settings drawer | `cal/components/drawer/CalendarQuickSettings.tsx` | ➖ | the Settings dialog holds the same |

## Sharing: members and links

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Share with people: Edit, See all event details | `pcc/shareProton/`, `psl/calendar/sharing/shareProton/shareProton.ts` | ✅ | `features/sharing/ShareCalendarDialog.tsx` (E3c) |
| Pending invitations; join or decline | `cal/containers/calendar/ShareCalendarInvitationModal.tsx` | ✅ | `features/sharing/SharedWithYou.tsx` |
| The sender's identity checked before joining | signature against pinned keys | ✅ | identity pins: changed, unsigned, someone else (`sharing.invitations.doubt`) |
| Revoke a pending invitation, delete a declined one | `pcc/settings/CalendarMemberAndInvitationList.tsx` | ✅ | |
| Change what a member can do | `CalendarMemberRow.tsx` | ✅ | `sharing.presetChanged` |
| Remove a member; a new key for the rest | removal only, no rotation | ✅ | beyond Proton: rotation in one request, links replaced if asked (calendar-e3.md §2) |
| 49 members per calendar | `MAX_CALENDAR_MEMBERS` | ✅ | an administrators' setting |
| Full-detail links | `pcc/shareURL/`, `sharing/shareUrl/shareUrl.ts` | ✅ | the key in the fragment by default (D-2); Proton's query kind for other calendar apps, off by default and warned (E3d) |
| Busy-only links | `shareURL/` (limited) | ✅ | `features/sharing/LinksPanel.tsx` |
| A label per link, copy, delete; 5 per calendar | `shareURL/` | ✅ | |
| A web page for a link | ICS only | ✅ | beyond Proton: `features/public/PublicCalendarPage.tsx` |
| Members with busy times only (`AVAILABILITY` alone) | `psl/calendar/permissions.ts` | ❌ | left out of E3 on purpose (roadmap): no preset gives it |
| Members on other servers | one service | ❌ | planned: after E5 (calendar-e3.md Q-2) |

## Busy/free

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| "Show others when I'm busy" per calendar | `pcc/calendarModal/BusySlotsCheckbox.tsx` | ✅ | `busy.share` (E3e) |
| Only the organization may ask; times only | `busy-schedule` API | ✅ | `crates/kutup-server/src/calendar_busy.rs` |
| Others' busy times beside an event's participants | `cal/components/eventModal/rows/BusyParticipantRow.tsx`, `cal/hooks/useBusySlots.ts` | ✅ | E4c: "Show busy times" per participant, "Availability unknown" (`accessible`), at most `calendar.busy_shown_max` |
| Their busy blocks drawn on the grid while planning | `cal/store/busySlots` | ✅ | "Show busy times" on a participant draws their busy blocks on the day and week grid behind the editor, a colour per guest, all-day ones in the all-day row (`features/invitations/busyShown.ts`, `useBusyOnGrid.ts`) |

## Invitations

All planned in E4 (`calendar-e4.md`, slices E4a–E4e) unless said.

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Participants from Contacts, optional or required | `rows/RowParticipants.tsx`, `ParticipantRow.tsx` | ✅ | E4c |
| Invitations, updates and cancellations by mail (iMIP REQUEST, CANCEL) | `psl/calendar/mailIntegration/invite.ts`, `useSendIcs.ts` | ✅ | E4c, through Mail's `sendDraft` (`calendar-core/invitationMail.ts`) |
| Send failures listed with "Send again" | `confirmationModals/SendWithErrorsConfirmationModal.tsx` | ✅ | E4c: in the event editor |
| The organizer sees each answer | `cal/components/events/AttendeeStatusIcon.tsx`, `ParticipantDropdown.tsx` | ✅ | E4c: the event view (`InvitationPanel`), answers sealed (beyond Proton) |
| The Mail widget: Yes / Maybe / No, a note, change the answer, its states | `applications/mail/.../extrasHeader/components/ExtraEvents.tsx`, `pcc/RsvpSection/` | ✅ | E4d: `apps/mail/src/features/InvitationWidget.tsx` |
| Outside replies applied; "not in the participants list" with Add | `ExtraEvents.tsx` | ✅ | E4d: applied when the reply is shown, its ATTENDEE the sender |
| "Add to Calendar" for a published event (PUBLISH) in Mail | `ExtraEvents.tsx` | ✅ | E4d |
| Kutup attendees get the event at once, and its updates | `AddedProtonAttendees` | ✅ | E4e |
| Answer from Calendar's event view | `cal/components/events/RsvpSection.tsx` | ✅ | E4e |
| An attendee deleting the event declines it | `eventActions/getAttendeeDeleteSingleEditActions.ts`, `getDeleteEventActions.ts` | ✅ | E4: `EventDelete.tsx` |
| Counter-proposals | shown, "not supported for the moment" | ➖ | E4 Q-1: as Proton |

## Import, export and other calendars

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| `.ics` import (a file, a calendar, a report) | `pcc/importModal/` | ✅ | E2c: `features/ics/ImportDialog.tsx`, the Rust reader |
| `.ics` export | `pcc/exportModal/`, `pcc/settings/CalendarExportSection.tsx` | ✅ | E2c: the calendar's dialog, the Rust writer |
| Import from Google (and Outlook) | `packages/activation` (Easy Switch, OAuth through Proton's server) | ➖ | parked (calendar.md E5b): Google's verification per server; "Add calendar from URL" with Google's secret address, or an `.ics` export, instead |
| Add calendar from URL (subscribed feeds, statuses) | `pcc/calendarModal/subscribedCalendarModal/`, `pcc/settings/OtherCalendarsSection.tsx` | ✅ | E5a: server fetch every 6 h (admin setting), Proton's statuses and 12-hour "not synced" |
| Holiday calendars | `pcc/calendarModal/holidaysCalendarModal/` | ✅ | "Add holiday calendar": the administrator's directory (country, language, .ics; seeded with Google's public holiday feeds), added as a calendar from a URL (E5a) (`features/HolidaysDialog.tsx`, `handlers/calendar_holidays.rs`) |
| CalDAV | none | ➖ | as Proton ([`../research/06-webdav-support.md`](../research/06-webdav-support.md)) |

## Video calls

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| A meeting link in the event (Proton Meet, title encrypted) | `rows/RowVideoConference.tsx` | ✅ | E5c (#456): "Add Kutup meeting", RFC 7986 `CONFERENCE` in the encrypted part only; Join in the details and Mail's card |
| Zoom links made from the event | `RowVideoConference.tsx` "Add Zoom meeting" | ➖ | not now (calendar.md §11): a pasted link works |

## Search and shortcuts

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| N, T, 1 2 3, ← → | `cal/hooks/useCalendarHotkeys.ts` | ✅ | `features/CalendarPage.tsx` |
| Search events (`/`): an encrypted index in the browser, results by date | `cal/containers/calendar/search/`, `cal/containers/EncryptedSearchLibraryProvider.tsx` | ✅ | `features/search/` on Mail's engine (`packages/calendar-core/src/search.ts`), sealed in IndexedDB, followed through `events/revisions`; off until turned on, as Proton; [calendar.md, Search](calendar.md) |
| Shortcuts list (`?`) and the quick actions menu (Meta+K) | `pcc/shortcutsModal/CalendarShortcutsModal.tsx`, `CalendarShortcutsAndCommander.tsx` | ✅ | `?` lists them with the switch (#459); Proton's set plus D W M; Meta+K (Ctrl+K) opens the shared `Commander` with Proton's actions (`packages/ui/src/components/commander.tsx`) |

## Booking pages

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| Booking pages: weekly and one-off ranges, a public page where others pick a slot, the booking added to the calendar | `cal/containers/bookings/` (`BookingSidebar.tsx`, `BookingsPageManagement.tsx`, `DisplayRecurringRanges.tsx`), `cal/containers/calendar/sidebar/Bookings.tsx` | ❌ | not planned |

## Other apps and platforms

| Feature | Proton | Kutup | Notes / where |
|---|---|---|---|
| English and Turkish | many languages | ✅ | `locales/en.json`, `tr.json` |
| Reminder and link pages only open Calendar's own pages | — | ✅ | the service worker's checks (calendar.md E2b-3) |
| Narrow screens | "Week and month views only apply to desktop" (`CalendarLayoutSection.tsx`) | ✅ | as Proton: below `md` one day at a time (`features/narrow.ts`), the view tabs hidden; the sidebar becomes a sheet (`AppShell`) |
| Calendar beside Mail and Drive (side panel) | `cal/helpers/drawer.ts`, `VIEWS.MAIL`, `VIEWS.DRIVE` | ❌ | not planned |
| Open an event from Mail | `cal/hooks/useOpenEventsFromMail.tsx` | ✅ | E4d: "Open in Calendar" opens its day |
| Offline | none | ➖ | as Proton; [`../research/16-browser-storage-architecture.md`](../research/16-browser-storage-architecture.md) if ever |
| Native apps | iOS, Android | ➖ | deferred ([`../mobile-build.md`](../mobile-build.md)) |

## Gaps in priority order

What people hit first, then what blocks moving from Proton or Google:

1. **Recurrence in the app** (E2 §9): the repeat control, occurrences in the
   views, and "this / this and future / all" for edits, moves and deletes.
   The core and server are done; without the app a weekly meeting can't be
   entered.
2. **`.ics` import and export** (in progress, E2 §5–6).
3. ~~The event peek and quick-create popovers, with Duplicate and
   clickable links~~ (built, 2026-11-24).
4. **Settings on the account** (E2 §7): default calendar, default duration,
   default view, week numbers, secondary zone, the zone's auto-detect and
   "Time zone changed — Update".
5. **Invitations** (E4a–E4e), with an attendee's delete declining, the
   invitation language and the "add as pending" setting.
6. **Search** (`/`) on an index in the browser, as Proton's encrypted
   search, and the agenda list it gives.
7. ~~Mini calendar with the custom range, day headers opening the day,
   "+N more" opening the day~~ (built, 2026-11-24; week numbers wait for
   the setting, item 4).
8. **Feeds from a URL and Google import** (E5), then **meeting links**
   (E5, with auto-add).
9. **Shortcuts list (`?`) and Meta+K**, printing, today's date in the
   tab's icon, a collapsible sidebar, narrow-screen views.
10. **Colour per event**, separate start and end zones.
11. **Busy-only members**, a busy default for new calendars, members on
    other servers (after E5).
12. **Holiday calendars** (after E5, D-4).
13. **Booking pages** (Proton's newest; its own plan when taken up).
14. **Calendar beside Mail and Drive** (a side panel in the other apps).

## Out of scope / decided not to do

| Item | Why | Decision |
|---|---|---|
| CalDAV | Proton has none; Kutup serves no DAV | [`calendar.md`](calendar.md); the no-DAV rule |
| Zoom links made from the event | an outside service holding the meeting; a pasted link works | calendar.md §11 |
| Google import through the server | the token and events would reach Kutup's server | D-3: in the browser |
| Year view, offline | Proton has neither | — |
| Counter-proposals acted on | Proton shows them only | E4 Q-1 |
