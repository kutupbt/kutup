import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import api from '@kutup/session/client'
import { Alert } from '@kutup/ui/components/alert'
import { Button } from '@kutup/ui/components/button'
import { Card, CardContent } from '@kutup/ui/components/card'
import { Input } from '@kutup/ui/components/input'
import { Section } from '@kutup/ui/components/page'
import { FormSkeleton } from '@kutup/ui/components/skeleton'
import { apiErrorMessage } from '@kutup/ui/lib/apiError'
import { adminKey } from './api'

interface Source {
  country: string
  language: string
  name: string
  url: string
}

const holidaysKey = [...adminKey, 'calendar-holidays'] as const

/**
 * The holiday calendars people may add (docs/plans/calendar.md, D-4): each a
 * country, the language of its names, the calendar's name and a public .ics
 * address, which Calendar adds as a calendar from a URL. Saved as a whole.
 */
export function HolidaySourcesSection() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const stored = useQuery({
    queryKey: holidaysKey,
    queryFn: async () => (await api.get<{ holidays: Source[] }>('/admin/calendar/holidays')).data.holidays,
  })
  const [rows, setRows] = useState<Source[]>([])
  useEffect(() => {
    if (stored.data) setRows(stored.data.map(({ country, language, name, url }) => ({ country, language, name, url })))
  }, [stored.data])
  const save = useMutation({
    mutationFn: async () => (await api.put<{ holidays: Source[] }>('/admin/calendar/holidays', { holidays: rows })).data.holidays,
    onSuccess: (data) => {
      queryClient.setQueryData(holidaysKey, data)
      toast.success(t('admin.holidays.saved'))
    },
  })
  const change = (index: number, field: keyof Source, value: string) => setRows((list) => list.map((row, i) => (i === index ? { ...row, [field]: value } : row)))
  const dirty = JSON.stringify(rows) !== JSON.stringify((stored.data ?? []).map(({ country, language, name, url }) => ({ country, language, name, url })))
  return (
    <Section title={t('admin.holidays.title')} description={t('admin.holidays.hint')}>
      <Card>
        <CardContent className="flex flex-col gap-3 p-5" data-testid="admin-holidays">
          {stored.isError ? (
            <Alert variant="error">{apiErrorMessage(stored.error, t('common.tryAgain'))}</Alert>
          ) : !stored.data ? (
            <FormSkeleton label={t('common.loading')} />
          ) : (
            <form
              className="flex flex-col gap-3"
              onSubmit={(event) => {
                event.preventDefault()
                save.mutate()
              }}
            >
              {rows.map((row, index) => (
                <div key={index} className="grid gap-2 sm:grid-cols-[4rem_4rem_1fr_2fr_auto]" data-testid="admin-holiday-row">
                  <Input aria-label={t('admin.holidays.country')} value={row.country} maxLength={2} onChange={(e) => change(index, 'country', e.target.value)} placeholder="TR" />
                  <Input aria-label={t('admin.holidays.language')} value={row.language} maxLength={3} onChange={(e) => change(index, 'language', e.target.value)} placeholder="tr" />
                  <Input aria-label={t('admin.holidays.name')} value={row.name} maxLength={100} onChange={(e) => change(index, 'name', e.target.value)} />
                  <Input aria-label={t('admin.holidays.url')} value={row.url} onChange={(e) => change(index, 'url', e.target.value)} placeholder="https://…/holidays.ics" />
                  <Button type="button" size="icon" variant="ghost" aria-label={t('admin.holidays.remove')} onClick={() => setRows((list) => list.filter((_, i) => i !== index))}>
                    <Trash2 className="size-4" />
                  </Button>
                </div>
              ))}
              {save.isError ? <Alert variant="error">{apiErrorMessage(save.error, t('admin.holidays.saveFailed'))}</Alert> : null}
              <div className="flex justify-between gap-2">
                <Button type="button" variant="outline" onClick={() => setRows((list) => [...list, { country: '', language: '', name: '', url: '' }])} data-testid="admin-holiday-add">
                  <Plus className="size-4" />
                  {t('admin.holidays.add')}
                </Button>
                <Button type="submit" loading={save.isPending} disabled={!dirty} data-testid="admin-holidays-save">
                  {t('common.save')}
                </Button>
              </div>
            </form>
          )}
        </CardContent>
      </Card>
    </Section>
  )
}
