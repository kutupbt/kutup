import { FeedbackButton } from '@kutup/ui/components/feedback'
import { ZonePrompt } from '../features/reminders/ZonePrompt'
import { feedbackServices } from '@kutup/session/feedback'
import { BookUser, CalendarDays, FileType, FileUp, HardDrive, Images, KeyRound, Link2, Mail as MailIcon, Map as MapIcon, MessagesSquare, PartyPopper, Pencil, Plus, Settings2, UserRound, Users } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Outlet } from 'react-router-dom'
import { toast } from 'sonner'
import { cn } from '@kutup/ui/lib/cn'
import { CALENDAR_COLORS, createCalendar, feedState, updateCalendar, useCalendarMutation, useCalendars, type Calendar } from '@kutup/calendar-core/api'
import { StorageMeter } from '@kutup/drive-ui/StorageMeter'
import { useMailAccount } from '@kutup/mail-core/api'
import { appUrl } from '@kutup/session/apps'
import { signOut } from '@kutup/session/signOut'
import { useRequiredSession } from '@kutup/session/store'
import { useAccountUiPreferences } from '@kutup/session/uiPreferences'
import { useAccountHeadState } from '@kutup/session/useAccountHeadState'
import { Alert } from '@kutup/ui/components/alert'
import { AppShell } from '@kutup/ui/components/app-shell'
import { AppSwitcher } from '@kutup/ui/components/app-switcher'
import { Button } from '@kutup/ui/components/button'
import { Checkbox } from '@kutup/ui/components/checkbox'
import { HeadStateBanner } from '@kutup/ui/components/head-state-banner'
import { NotificationBanner } from '@kutup/ui/components/notification-banner'
import { UserMenu } from '@kutup/ui/components/user-menu'
import { apiErrorMessage } from '@kutup/ui/lib/apiError'
import { CalendarDialog } from '../features/CalendarDialog'
import { HolidaysDialog } from '../features/HolidaysDialog'
import { EventDeleteFlow } from '../features/EventDelete'
import { EventDialog } from '../features/EventDialog'
import { ExportDialog } from '../features/ics/ExportDialog'
import { ImportDialog } from '../features/ics/ImportDialog'
import { MiniCalendar } from '../features/MiniCalendar'
import { AlarmWatcher } from '../features/reminders/AlarmWatcher'
import { refreshPush } from '../features/reminders/push'
import { useAccountSettings } from '../features/reminders/useAccountSettings'
import { useEventLink } from '../features/reminders/useEventLink'
import { useDateFavicon } from '../features/favicon'
import { usePush } from '../features/reminders/usePush'
import { openEditor } from '../features/editorState'
import { useCalendarPrefs } from '../features/prefs'
import { SettingsDialog } from '../features/SettingsDialog'
import { CalendarShortcuts } from '../features/shortcuts'
import { useMeetingLink } from '../features/meetings/meetingLink'
import { ShareCalendarDialog } from '../features/sharing/ShareCalendarDialog'
import { SharedWithYou } from '../features/sharing/SharedWithYou'
import { DueRotationDialog } from '../features/sharing/DueRotationDialog'
import { useKeyUpkeep } from '../features/sharing/useDueRotations'
import { useToday } from '../features/today'

/**
 * The first open makes the account a calendar of its own, as Proton's does:
 * once, when the list holds none (and none that couldn't be opened).
 */
function useFirstCalendar() {
  const { t } = useTranslation()
  const session = useRequiredSession()
  const account = useMailAccount()
  const calendars = useCalendars()
  const tried = useRef(false)
  const make = useCalendarMutation(() => createCalendar(session, account.data!, t('calendars.defaultName'), CALENDAR_COLORS[0]))
  useEffect(() => {
    if (tried.current || !account.data || !calendars.data) return
    if (calendars.data.calendars.length > 0 || calendars.data.unreadable > 0) return
    tried.current = true
    make.mutate(undefined)
  }, [account.data, calendars.data, make])
  return make
}

function CalendarRow({ calendar, onEdit, onShare, onReview }: { calendar: Calendar; onEdit: () => void; onShare: () => void; onReview?: () => void }) {
  const { t } = useTranslation()
  const session = useRequiredSession()
  const account = useMailAccount()
  const toggle = useCalendarMutation((display: boolean) => updateCalendar(session, account.data!, calendar, { display }))
  return (
    <li className="group flex flex-wrap items-center gap-2 rounded-md px-3 py-1.5 text-sm hover:bg-chrome-accent/60">
      <Checkbox
        id={`calendar-${calendar.id}`}
        checked={calendar.display}
        disabled={toggle.isPending}
        onCheckedChange={(v) => toggle.mutate(v === true, { onError: () => toast.error(t('calendars.saveFailed')) })}
        style={{ borderColor: calendar.color, background: calendar.display ? calendar.color : undefined }}
        aria-label={t('calendars.show', { name: calendar.name })}
      />
      <label htmlFor={`calendar-${calendar.id}`} className="min-w-0 flex-1 truncate" data-testid="calendar-list-item">
        {calendar.name}
      </label>
      {calendar.feed ? <Link2 className="size-3.5 shrink-0 text-chrome-muted" aria-label={t('feeds.badge')} /> : null}
      {calendar.owned && !calendar.feed ? (
        <button
          type="button"
          onClick={onShare}
          aria-label={t('sharing.open', { name: calendar.name })}
          className="text-chrome-muted opacity-0 hover:text-chrome-foreground focus-visible:opacity-100 group-hover:opacity-100"
          data-testid="calendar-share-open"
        >
          <Users className="size-3.5" aria-hidden />
        </button>
      ) : null}
      <button
        type="button"
        onClick={onEdit}
        aria-label={t('calendars.edit', { name: calendar.name })}
        className="text-chrome-muted opacity-0 hover:text-chrome-foreground focus-visible:opacity-100 group-hover:opacity-100"
      >
        <Pencil className="size-3.5" aria-hidden />
      </button>
      {calendar.feed && feedState(calendar.feed) !== 'ok' ? (
        <span
          className={cn('basis-full pl-6 text-xs', feedState(calendar.feed) === 'syncing' ? 'text-chrome-muted' : 'text-status-warn')}
          data-testid="calendar-feed-status"
        >
          {t(`feeds.state.${feedState(calendar.feed)}`)}
        </span>
      ) : null}
      {onReview ? (
        <button
          type="button"
          onClick={onReview}
          className="basis-full rounded-sm bg-status-warn/10 px-2 py-0.5 text-left text-xs text-status-warn hover:bg-status-warn/20"
          data-testid="rotation-pending"
        >
          {t('sharing.due.banner')}
        </button>
      ) : null}
    </li>
  )
}

/** Calendar's frame: new event, the calendars, settings and the shared storage. */
export function CalendarShell() {
  const { t } = useTranslation()
  useAccountSettings()
  usePush()
  useEventLink()
  useDateFavicon()
  const upkeep = useKeyUpkeep()
  const [reviewing, setReviewing] = useState<Calendar | null>(null)
  const session = useRequiredSession()
  const accountHeadState = useAccountHeadState()
  useAccountUiPreferences()
  const prefs = useCalendarPrefs()
  const today = useToday(prefs.zone)
  const account = useMailAccount()
  const calendars = useCalendars()
  // Chat's "Add to Kutup Calendar": the editor opens with the meeting (E5c).
  useMeetingLink(prefs.zone, today, !!calendars.data?.calendars.length)
  const first = useFirstCalendar()
  const [editing, setEditing] = useState<Calendar | 'new' | 'url' | null>(null)
  const [settings, setSettings] = useState(false)
  const [sharing, setSharing] = useState<Calendar | null>(null)
  const [importing, setImporting] = useState(false)
  const [holidays, setHolidays] = useState(false)
  const [exporting, setExporting] = useState<Calendar | null>(null)

  return (
    <AppShell
      banner={<HeadStateBanner {...accountHeadState} />}
      appName={t('apps.calendar')}
      switcher={
        <AppSwitcher
          currentId="calendar"
          apps={[
            { id: 'drive', name: t('apps.drive'), href: appUrl('drive'), icon: <HardDrive /> },
            { id: 'office', name: t('apps.office'), href: appUrl('office'), icon: <FileType /> },
            { id: 'chat', name: t('apps.chat'), href: appUrl('chat'), icon: <MessagesSquare /> },
            { id: 'mail', name: t('apps.mail'), href: appUrl('mail'), icon: <MailIcon /> },
            { id: 'calendar', name: t('apps.calendar'), href: appUrl('calendar'), icon: <CalendarDays /> },
            { id: 'pass', name: t('apps.pass'), href: appUrl('pass'), icon: <KeyRound /> },
            { id: 'contacts', name: t('apps.contacts'), href: appUrl('contacts'), icon: <BookUser /> },
            { id: 'photos', name: t('apps.photos'), href: appUrl('photos'), icon: <Images /> },
            { id: 'maps', name: t('apps.maps'), href: appUrl('maps'), icon: <MapIcon /> },
            { id: 'account', name: t('apps.account'), href: appUrl('account'), icon: <UserRound /> },
          ]}
        />
      }
      flush
      // Proton's collapsed sidebar: a rail with "New event" as an icon.
      collapsible={{
        storageKey: 'kutup.calendar.sidebarCollapsed',
        railAction: (
          <Button
            size="icon"
            aria-label={t('events.new')}
            disabled={!today || !calendars.data?.calendars.length}
            onClick={() => today && openEditor({ kind: 'new', date: today })}
            data-testid="event-new-rail"
          >
            <Plus />
          </Button>
        ),
      }}
      primaryAction={
        <Button
          className="w-full"
          disabled={!today || !calendars.data?.calendars.length}
          onClick={() => today && openEditor({ kind: 'new', date: today })}
          data-testid="event-new"
        >
          <Plus />
          {t('events.new')}
        </Button>
      }
      nav={
        <>
          <li>
            <MiniCalendar />
          </li>
          <li className="px-3 pb-1 pt-2 text-[11px] font-medium uppercase tracking-wider text-chrome-muted">{t('nav.calendars')}</li>
          {account.isError ? (
            <li className="px-3 text-xs">
              <Alert variant="error">{t('calendars.noMailKeys')}</Alert>
            </li>
          ) : null}
          {first.isError ? (
            <li className="px-3 text-xs">
              <Alert variant="error">{apiErrorMessage(first.error, t('calendars.saveFailed'))}</Alert>
            </li>
          ) : null}
          {(calendars.data?.calendars ?? []).map((calendar) => (
            <CalendarRow
              key={calendar.id}
              calendar={calendar}
              onEdit={() => setEditing(calendar)}
              onShare={() => setSharing(calendar)}
              onReview={upkeep.pending.has(calendar.id) ? () => setReviewing(calendar) : undefined}
            />
          ))}
          <li>
            <button
              type="button"
              onClick={() => setEditing('new')}
              className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm text-chrome-muted hover:bg-chrome-accent/60 hover:text-chrome-foreground"
              data-testid="calendar-new"
            >
              <Plus className="size-4" aria-hidden />
              {t('calendars.new')}
            </button>
          </li>
          <li>
            <button
              type="button"
              onClick={() => setEditing('url')}
              className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm text-chrome-muted hover:bg-chrome-accent/60 hover:text-chrome-foreground"
              data-testid="calendar-new-from-url"
            >
              <Link2 className="size-4" aria-hidden />
              {t('feeds.new')}
            </button>
          </li>
          <li>
            <button
              type="button"
              onClick={() => setHolidays(true)}
              className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm text-chrome-muted hover:bg-chrome-accent/60 hover:text-chrome-foreground"
              data-testid="calendar-add-holidays"
            >
              <PartyPopper className="size-4" aria-hidden />
              {t('holidays.open')}
            </button>
          </li>
          <li>
            <button
              type="button"
              onClick={() => setImporting(true)}
              disabled={!calendars.data?.calendars.length}
              className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm text-chrome-muted hover:bg-chrome-accent/60 hover:text-chrome-foreground disabled:opacity-50"
              data-testid="calendar-import"
            >
              <FileUp className="size-4" aria-hidden />
              {t('ics.import.open')}
            </button>
          </li>
          <SharedWithYou ownerChanged={calendars.data?.ownerChanged ?? []} />
          <li>
            <button
              type="button"
              onClick={() => setSettings(true)}
              className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm text-chrome-muted hover:bg-chrome-accent/60 hover:text-chrome-foreground"
              data-testid="calendar-settings-open"
            >
              <Settings2 className="size-4" aria-hidden />
              {t('settings.title')}
            </button>
          </li>
        </>
      }
      sidebarFooter={
        <div className="space-y-2">
          <FeedbackButton app="calendar" services={feedbackServices} />
          <StorageMeter />
        </div>
      }
      headerEnd={
        <UserMenu
          name={session.username ?? session.address}
          address={session.address}
          settingsHref={appUrl('account', '/settings/profile')}
          onSignOut={() => {
            void signOut().then(() => window.location.assign(appUrl('account', '/login')))
          }}
        />
      }
    >
      <Outlet />
      <EventDialog />
      <EventDeleteFlow />
      <AlarmWatcher />
      <NotificationBanner
        storageKey="kutup.calendar.notificationBannerDismissed"
        message={t('reminders.banner')}
        label={t('reminders.bannerLabel')}
        enable={t('reminders.enable')}
        dismiss={t('reminders.dismiss')}
        onAnswer={refreshPush}
      />
      <CalendarDialog
        open={editing !== null}
        onOpenChange={(open) => !open && setEditing(null)}
        calendar={editing === 'new' || editing === 'url' || editing === null ? undefined : editing}
        fromUrl={editing === 'url'}
        onExport={(calendar) => {
          setEditing(null)
          setExporting(calendar)
        }}
      />
      <ImportDialog open={importing} onOpenChange={setImporting} />
      <HolidaysDialog open={holidays} onOpenChange={setHolidays} />
      {exporting ? <ExportDialog calendar={exporting} onClose={() => setExporting(null)} /> : null}
      <SettingsDialog open={settings} onOpenChange={setSettings} />
      <CalendarShortcuts />
      <ZonePrompt />
      {sharing ? <ShareCalendarDialog calendar={sharing} open onOpenChange={(open) => !open && setSharing(null)} /> : null}
      {reviewing ? (
        <DueRotationDialog
          calendar={reviewing}
          onClose={() => setReviewing(null)}
          onDone={() => {
            upkeep.settle(reviewing.id)
            setReviewing(null)
          }}
        />
      ) : null}
    </AppShell>
  )
}
