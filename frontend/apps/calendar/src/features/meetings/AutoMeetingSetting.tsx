import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { loadCalendarSettings } from '@kutup/calendar-core/api'
import { meetingsAvailable } from '@kutup/calendar-core/meetings'
import { Checkbox } from '@kutup/ui/components/checkbox'
import { Label } from '@kutup/ui/components/label'
import { apiErrorMessage } from '@kutup/ui/lib/apiError'
import { useSaveSettings } from '../reminders/useAccountSettings'

/**
 * Proton's "Auto-add Meet links" (`CalendarInvitationsSection`): a Kutup
 * meeting comes with an event's first guest. On the account, so every
 * device adds alike; shown only where the server hosts meetings.
 */
export function AutoMeetingSetting() {
  const { t } = useTranslation()
  const available = useQuery({ queryKey: ['calendar', 'meetingsAvailable'], queryFn: meetingsAvailable, staleTime: 5 * 60_000 })
  const settings = useQuery({ queryKey: ['calendar', 'settings'], queryFn: loadCalendarSettings, staleTime: 5 * 60_000 })
  const save = useSaveSettings()
  if (available.data !== true || !settings.data) return null
  return (
    <div className="flex items-start gap-2">
      <Checkbox
        id="settings-auto-meeting"
        checked={settings.data.autoMeeting !== 'off'}
        onCheckedChange={(checked) =>
          void save({ autoMeeting: checked === true ? 'on' : 'off' }).then(
            () => toast.success(t('invitations.settings.saved')),
            (error: unknown) => toast.error(apiErrorMessage(error, t('invitations.settings.failed'))),
          )
        }
        data-testid="settings-auto-meeting"
      />
      <div className="space-y-0.5">
        <Label htmlFor="settings-auto-meeting">{t('meetings.autoSetting')}</Label>
        <p className="text-xs text-muted-foreground">{t('meetings.autoSettingHint')}</p>
      </div>
    </div>
  )
}
