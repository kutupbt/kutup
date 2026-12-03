import { useQuery } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { CALENDAR_COLORS, createCalendar, useCalendarMutation, useCalendars } from '@kutup/calendar-core/api'
import { holidayCountries, loadHolidaySources, preferredHoliday } from '@kutup/calendar-core/holidays'
import { useMailAccount } from '@kutup/mail-core/api'
import { useRequiredSession } from '@kutup/session/store'
import { Alert } from '@kutup/ui/components/alert'
import { Button } from '@kutup/ui/components/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@kutup/ui/components/dialog'
import { Label } from '@kutup/ui/components/label'
import { apiErrorMessage } from '@kutup/ui/lib/apiError'
import { Choice } from './Choice'

/**
 * Proton's "Add holiday calendar" (docs/plans/calendar.md, D-4): a country
 * and a language from the administrator's directory; the calendar is one
 * from a URL (E5a), its holidays fetched and kept current by the server.
 */
export function HolidaysDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t, i18n } = useTranslation()
  const session = useRequiredSession()
  const account = useMailAccount()
  const calendars = useCalendars()
  const sources = useQuery({ queryKey: ['calendar', 'holidays'], queryFn: loadHolidaySources, enabled: open, staleTime: 5 * 60_000 })
  const [country, setCountry] = useState('')
  const [language, setLanguage] = useState('')
  useEffect(() => {
    if (!open || !sources.data) return
    const first = preferredHoliday(sources.data, i18n.language.includes('-') ? i18n.language : navigator.language)
    setCountry(first?.country ?? '')
    setLanguage(first?.language ?? '')
  }, [open, sources.data, i18n.language])
  const countryName = useMemo(() => new Intl.DisplayNames([i18n.language], { type: 'region' }), [i18n.language])
  const languageName = useMemo(() => new Intl.DisplayNames([i18n.language], { type: 'language' }), [i18n.language])
  const list = sources.data ?? []
  const languages = list.filter((s) => s.country === country)
  const chosen = languages.find((s) => s.language === language) ?? languages[0]
  // Added already: a calendar of this account's whose feed is this address.
  const added = !!chosen && (calendars.data?.calendars ?? []).some((calendar) => calendar.feed?.url === chosen.url)
  const add = useCalendarMutation(async () => {
    if (!account.data || !chosen) throw new Error('nothing chosen')
    return createCalendar(session, account.data, chosen.name, CALENDAR_COLORS[Math.floor(Math.random() * CALENDAR_COLORS.length)], chosen.url)
  })
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-testid="holidays-dialog">
        <DialogHeader>
          <DialogTitle>{t('holidays.title')}</DialogTitle>
          <DialogDescription>{t('holidays.description')}</DialogDescription>
        </DialogHeader>
        {sources.isError ? <Alert variant="error">{apiErrorMessage(sources.error, t('holidays.loadFailed'))}</Alert> : null}
        {sources.data && list.length === 0 ? <p className="text-sm text-muted-foreground">{t('holidays.none')}</p> : null}
        {list.length > 0 ? (
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault()
              add.mutate(undefined, {
                onSuccess: () => {
                  toast.success(t('holidays.added', { name: chosen?.name }))
                  onOpenChange(false)
                },
              })
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="holidays-country">{t('holidays.country')}</Label>
              <Choice
                id="holidays-country"
                value={country}
                options={holidayCountries(list).map((code) => ({ value: code, label: countryName.of(code) ?? code }))}
                onChange={(code) => {
                  setCountry(code)
                  const here = list.filter((s) => s.country === code)
                  setLanguage((here.find((s) => s.language === i18n.language.slice(0, 2)) ?? here[0])?.language ?? '')
                }}
                testId="holidays-country"
              />
            </div>
            {languages.length > 1 ? (
              <div className="space-y-1.5">
                <Label htmlFor="holidays-language">{t('holidays.language')}</Label>
                <Choice
                  id="holidays-language"
                  value={chosen?.language ?? ''}
                  options={languages.map((s) => ({ value: s.language, label: languageName.of(s.language) ?? s.language }))}
                  onChange={setLanguage}
                  testId="holidays-language"
                />
              </div>
            ) : null}
            {added ? <p className="text-sm text-muted-foreground" data-testid="holidays-added">{t('holidays.already')}</p> : null}
            {add.error ? <Alert variant="error">{apiErrorMessage(add.error, t('holidays.addFailed'))}</Alert> : null}
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" loading={add.isPending} disabled={!chosen || added || !account.data} data-testid="holidays-add">
                {t('holidays.add')}
              </Button>
            </DialogFooter>
          </form>
        ) : null}
      </DialogContent>
    </Dialog>
  )
}
