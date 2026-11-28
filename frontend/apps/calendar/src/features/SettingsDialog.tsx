import { useQuery, useQueryClient } from '@tanstack/react-query'
import { PERMISSION, loadCalendarSettings, saveCalendarZone, useCalendars } from '@kutup/calendar-core/api'
import { Checkbox } from '@kutup/ui/components/checkbox'
import { useSaveSettings } from './reminders/useAccountSettings'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { timeZones } from '@kutup/crypto/calendar'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@kutup/ui/components/dialog'
import { Keyboard } from 'lucide-react'
import { Button } from '@kutup/ui/components/button'
import { Label } from '@kutup/ui/components/label'
import { openShortcuts } from './shortcutsState'
import { Choice } from './Choice'
import { formatWeekday, zoneOptions } from './format'
import { setPrefs, useCalendarPrefs } from './prefs'
import { InvitationSettings } from './invitations/InvitationSettings'
import { NotificationSettings } from './reminders/NotificationSettings'
import { SearchSettings } from './search/SearchSettings'

/** A Sunday, a Monday … a Saturday, to name the weekdays by. */
const WEEK = ['2026-10-25', '2026-10-26', '2026-10-27', '2026-10-28', '2026-10-29', '2026-10-30', '2026-10-31'] as const

/** How this browser shows calendars: the zone, the week's first day, the clock. */
export function SettingsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t, i18n } = useTranslation()
  const queryClient = useQueryClient()
  // A zone chosen here is this device's, and the account's (all-day reminders fire in it).
  const chooseZone = async (zone: string) => {
    setPrefs({ zone })
    await saveCalendarZone(zone).catch(() => undefined)
    await queryClient.invalidateQueries({ queryKey: ['calendar', 'settings'] })
  }
  const prefs = useCalendarPrefs()
  const save = useSaveSettings()
  const calendars = useCalendars()
  const writable = (calendars.data?.calendars ?? []).filter((calendar) => (calendar.permissions & PERMISSION.write) !== 0)
  const change = (next: Parameters<typeof save>[0]) => void save(next).catch(() => toast.error(t('settings.saveFailed')))
  const zones = useQuery({ queryKey: ['calendar', 'zones'], queryFn: timeZones, staleTime: Infinity, enabled: open })
  // The second zone is kept while hidden (Proton's), so the account's own is read.
  const account = useQuery({ queryKey: ['calendar', 'settings'], queryFn: loadCalendarSettings, staleTime: 5 * 60_000 })
  const secondary = account.data?.secondaryZone ?? 'UTC'
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('settings.title')}</DialogTitle>
          <DialogDescription>{t('settings.description')}</DialogDescription>
        </DialogHeader>
        <div className="mt-4 space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="settings-zone">{t('settings.zone')}</Label>
            <Choice id="settings-zone" value={prefs.zone} options={zoneOptions(zones.data, prefs.zone)} onChange={(zone) => void chooseZone(zone)} testId="settings-zone" />
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <Checkbox
                id="settings-secondary-show"
                checked={account.data?.showSecondaryZone ?? false}
                disabled={!account.data}
                onCheckedChange={(v) => change({ showSecondaryZone: v === true, secondaryZone: secondary })}
                data-testid="settings-secondary-show"
              />
              <Label htmlFor="settings-secondary-show">{t('settings.secondaryZone')}</Label>
            </div>
            <Choice
              id="settings-secondary-zone"
              label={t('settings.secondaryZone')}
              value={secondary}
              options={zoneOptions(zones.data, secondary)}
              onChange={(zone) => change({ secondaryZone: zone })}
              disabled={!account.data?.showSecondaryZone}
              testId="settings-secondary-zone"
            />
            <p className="text-xs text-muted-foreground">{t('settings.secondaryZoneHint')}</p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="settings-week">{t('settings.weekStart')}</Label>
            <Choice
              id="settings-week"
              value={String(prefs.weekStart)}
              options={[1, 6, 0].map((day) => ({ value: String(day), label: formatWeekday(WEEK[day], i18n.language, 'long') }))}
              onChange={(day) => change({ weekStart: Number(day) })}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="settings-clock">{t('settings.clock')}</Label>
            <Choice
              id="settings-clock"
              value={prefs.hour12 === null ? 'auto' : prefs.hour12 ? '12' : '24'}
              options={[
                { value: 'auto', label: t('settings.clockAuto') },
                { value: '24', label: t('settings.clock24') },
                { value: '12', label: t('settings.clock12') },
              ]}
              onChange={(clock) => change({ hour12: clock === 'auto' ? null : clock === '12' })}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="settings-view">{t('settings.defaultView')}</Label>
            <Choice
              id="settings-view"
              value={prefs.defaultView}
              options={(['day', 'week', 'month'] as const).map((view) => ({ value: view, label: t(`view.${view}`) }))}
              onChange={(view) => change({ defaultView: view as 'day' | 'week' | 'month' })}
              testId="settings-default-view"
            />
          </div>
          {writable.length > 1 ? (
            <div className="space-y-1.5">
              <Label htmlFor="settings-calendar">{t('settings.defaultCalendar')}</Label>
              <Choice
                id="settings-calendar"
                value={writable.some((calendar) => calendar.id === prefs.defaultCalendarId) ? prefs.defaultCalendarId! : writable[0].id}
                options={writable.map((calendar) => ({ value: calendar.id, label: calendar.name }))}
                onChange={(id) => change({ defaultCalendarId: id })}
                testId="settings-default-calendar"
              />
            </div>
          ) : null}
          <div className="flex items-start gap-2">
            <Checkbox id="settings-week-numbers" checked={prefs.weekNumbers} onCheckedChange={(v) => change({ weekNumbers: v === true })} className="mt-0.5" data-testid="settings-week-numbers" />
            <Label htmlFor="settings-week-numbers">{t('settings.weekNumbers')}</Label>
          </div>
          <div className="flex items-start gap-2">
            <Checkbox id="settings-ask-zone" checked={prefs.askZone} onCheckedChange={(v) => change({ askZone: v === true })} className="mt-0.5" data-testid="settings-ask-zone" />
            <div className="space-y-0.5">
              <Label htmlFor="settings-ask-zone">{t('settings.askZone')}</Label>
              <p className="text-xs text-muted-foreground">{t('settings.askZoneHint')}</p>
            </div>
          </div>
          <p className="text-xs text-muted-foreground">{t('settings.account')}</p>
          <InvitationSettings />
          <NotificationSettings />
          <SearchSettings />
          <div className="space-y-1.5">
            <Label>{t('shortcutsSetting.title')}</Label>
            <div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => {
                  onOpenChange(false)
                  openShortcuts()
                }}
                data-testid="settings-shortcuts"
              >
                <Keyboard className="size-4" aria-hidden />
                {t('shortcutsSetting.open')}
              </Button>
            </div>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
}
