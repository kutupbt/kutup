import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useRequiredSession } from '@kutup/session/store'
import { Button } from '@kutup/ui/components/button'
import { Checkbox } from '@kutup/ui/components/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@kutup/ui/components/dialog'
import { Label } from '@kutup/ui/components/label'
import { accountZone, useCalendarPrefs, zoneChosen } from '../prefs'
import { useSaveSettings } from './useAccountSettings'

const DAY_MS = 24 * 60 * 60 * 1000

function askedKey(accountId: string): string {
  return `kutup.calendar.zoneAsked.${accountId}`
}

/** Whether this browser asked this account within the day (Proton's `canAskTimezoneSuggestion`). */
function askedLately(accountId: string, now = Date.now()): boolean {
  try {
    return now - Number(localStorage.getItem(askedKey(accountId)) ?? 0) < DAY_MS
  } catch {
    return false
  }
}

function markAsked(accountId: string): void {
  try {
    localStorage.setItem(askedKey(accountId), String(Date.now()))
  } catch {
    // Asked again next time.
  }
}

/** The zone this device's system is in. */
function systemZone(): string {
  return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
}

/**
 * Proton's "Time zone changed" (`AskUpdateTimezoneModal`): when this device's
 * zone is not the account's and the account asks to be told, at most once a
 * day; never when this device chose its own zone.
 */
export function ZonePrompt() {
  const { t } = useTranslation()
  const session = useRequiredSession()
  const prefs = useCalendarPrefs()
  const save = useSaveSettings()
  const [zone, setZone] = useState<string | null>(null)
  const [dontAsk, setDontAsk] = useState(false)
  const [busy, setBusy] = useState(false)
  const saved = accountZone()
  useEffect(() => {
    if (!saved || !prefs.askZone || zoneChosen() || zone) return
    const here = systemZone()
    if (here === saved || askedLately(session.accountId)) return
    markAsked(session.accountId)
    setZone(here)
  }, [saved, prefs.askZone, session.accountId, zone])
  const close = async (update: boolean) => {
    setBusy(true)
    try {
      if (update || dontAsk) await save({ ...(update && zone ? { zone } : {}), ...(dontAsk ? { askZone: false } : {}) })
      setZone(null)
    } catch {
      toast.error(t('settings.saveFailed'))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog open={zone !== null} onOpenChange={(open) => !open && void close(false)}>
      <DialogContent data-testid="zone-prompt">
        <DialogHeader>
          <DialogTitle>{t('zonePrompt.title')}</DialogTitle>
          <DialogDescription>{t('zonePrompt.text', { zone })}</DialogDescription>
        </DialogHeader>
        <div className="flex items-center gap-2">
          <Checkbox id="zone-prompt-dont-ask" checked={dontAsk} onCheckedChange={(v) => setDontAsk(v === true)} data-testid="zone-prompt-dont-ask" />
          <Label htmlFor="zone-prompt-dont-ask">{t('zonePrompt.dontAsk')}</Label>
        </div>
        <DialogFooter>
          <Button type="button" variant="ghost" disabled={busy} onClick={() => void close(false)} data-testid="zone-prompt-keep">
            {t('zonePrompt.keep')}
          </Button>
          <Button type="button" loading={busy} onClick={() => void close(true)} data-testid="zone-prompt-update">
            {t('zonePrompt.update')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
