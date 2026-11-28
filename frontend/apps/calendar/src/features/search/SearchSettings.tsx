import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@kutup/ui/components/button'
import { Checkbox } from '@kutup/ui/components/checkbox'
import { Label } from '@kutup/ui/components/label'
import { useOpenSearch, useSearchState } from './useCalendarSearch'

/**
 * Settings → Search: this browser's encrypted index of the account's
 * events, turned on or off, its progress, and removing it (Proton's
 * "Clear browser data").
 */
export function SearchSettings() {
  const { t } = useTranslation()
  const search = useOpenSearch()
  const state = useSearchState(search)
  const [busy, setBusy] = useState(false)
  const run = (work: () => Promise<void>, done: string) => {
    setBusy(true)
    work()
      .then(() => toast.success(done))
      .catch(() => toast.error(t('search.failed')))
      .finally(() => setBusy(false))
  }
  return (
    <div className="space-y-2" data-testid="settings-search">
      <Label>{t('search.settings.title')}</Label>
      <div className="flex items-start gap-2">
        <Checkbox
          id="settings-search"
          checked={state.status !== 'off'}
          disabled={!search || busy}
          onCheckedChange={(value) => search && run(() => search.setEnabled(value === true), value === true ? t('search.turnedOn') : t('search.turnedOff'))}
          data-testid="settings-search-enable"
        />
        <div className="space-y-0.5">
          <Label htmlFor="settings-search">{t('search.settings.enable')}</Label>
          <p className="text-xs text-muted-foreground">{t('search.settings.hint')}</p>
          {state.status === 'building' ? (
            <p className="text-xs text-muted-foreground" data-testid="settings-search-progress">
              {t('search.building', { count: state.indexed })}
            </p>
          ) : state.status === 'ready' ? (
            <p className="text-xs text-muted-foreground" data-testid="settings-search-progress">
              {t('search.settings.ready', { count: state.indexed })}
            </p>
          ) : null}
        </div>
      </div>
      <Button
        type="button"
        size="sm"
        variant="outline"
        disabled={!search || busy}
        onClick={() => search && run(() => search.deleteData(), t('search.settings.deleted'))}
        data-testid="settings-search-delete"
      >
        {t('search.settings.delete')}
      </Button>
    </div>
  )
}
