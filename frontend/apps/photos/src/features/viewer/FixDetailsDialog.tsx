import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Button } from '@kutup/ui/components/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@kutup/ui/components/dialog'
import { Input } from '@kutup/ui/components/input'
import { Label } from '@kutup/ui/components/label'
import { writeMedia } from '../library/catchUp'
import type { Photo } from '../library/library'
import { batchMedia, type DateChange, type PlaceChange } from './batchMedia'

type DateMode = 'keep' | 'set' | 'shift'
type PlaceMode = 'keep' | 'set' | 'remove'

/**
 * Fix when and where many photos were taken (Ente's "Fix time" and "Edit
 * location"): one time for all, or each shifted (a camera's clock that was
 * off), and one place for all, or none. Each photo's record is sealed anew
 * on this device, one after another; photos this account may not change are
 * left out (`photos` holds only the writable ones).
 */
export function FixDetailsDialog({ photos, open, onClose, onDone }: { photos: Photo[]; open: boolean; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [dateMode, setDateMode] = useState<DateMode>('keep')
  const [when, setWhen] = useState('')
  const [offset, setOffset] = useState(0)
  const [shiftHours, setShiftHours] = useState('0')
  const [shiftDays, setShiftDays] = useState('0')
  const [placeMode, setPlaceMode] = useState<PlaceMode>('keep')
  const [lat, setLat] = useState('')
  const [lon, setLon] = useState('')
  const [done, setDone] = useState<number | null>(null)
  useEffect(() => {
    if (!open) return
    setDateMode('keep')
    setWhen('')
    setOffset(-new Date().getTimezoneOffset())
    setShiftHours('0')
    setShiftDays('0')
    setPlaceMode('keep')
    setLat('')
    setLon('')
    setDone(null)
  }, [open])

  const date = ((): DateChange | null => {
    if (dateMode === 'set') return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(when) ? { kind: 'set', when, offset } : null
    if (dateMode === 'shift') {
      const minutes = Math.round((Number(shiftDays) * 24 + Number(shiftHours)) * 60)
      return Number.isFinite(minutes) ? { kind: 'shift', minutes } : null
    }
    return { kind: 'keep' }
  })()
  const place = ((): PlaceChange | null => {
    if (placeMode === 'set') {
      const a = Number(lat)
      const b = Number(lon)
      return lat.trim() && lon.trim() && Number.isFinite(a) && Number.isFinite(b) && Math.abs(a) <= 90 && Math.abs(b) <= 180 ? { kind: 'set', lat: a, lon: b } : null
    }
    return { kind: placeMode }
  })()
  const valid = date !== null && place !== null && (date.kind !== 'keep' || place.kind !== 'keep')

  async function apply() {
    if (!date || !place) return
    let changed = 0
    let failed = 0
    setDone(0)
    for (const photo of photos) {
      try {
        const next = batchMedia(photo, date, place)
        if (next) {
          await writeMedia(photo.file, next)
          changed += 1
        }
      } catch {
        failed += 1
      }
      setDone((n) => (n ?? 0) + 1)
    }
    await queryClient.invalidateQueries({ queryKey: ['files'] })
    if (failed) toast.error(t('fix.someFailed', { count: failed }))
    else toast.success(t('fix.saved', { count: changed }))
    onDone()
  }

  const working = done !== null
  return (
    <Dialog open={open} onOpenChange={(v) => !v && !working && onClose()}>
      <DialogContent className="sm:max-w-lg" data-testid="fix-details">
        <DialogHeader>
          <DialogTitle>{t('fix.title', { count: photos.length })}</DialogTitle>
          <DialogDescription>{t('fix.description')}</DialogDescription>
        </DialogHeader>
        <form
          className="space-y-5"
          onSubmit={(e) => {
            e.preventDefault()
            void apply()
          }}
        >
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium">{t('fix.date')}</legend>
            <div className="space-y-1.5" role="radiogroup">
              {(['keep', 'set', 'shift'] as const).map((mode) => (
                <label key={mode} className="flex items-center gap-2 text-sm">
                  <input type="radio" name="fix-date" value={mode} checked={dateMode === mode} onChange={() => setDateMode(mode)} className="accent-primary" data-testid={`fix-date-${mode}`} />
                  {t(`fix.dateModes.${mode}`)}
                </label>
              ))}
            </div>
            {dateMode === 'set' ? (
              <div className="grid grid-cols-[1fr_7rem] gap-2">
                <Input type="datetime-local" aria-label={t('fix.when')} value={when} onChange={(e) => setWhen(e.target.value)} data-testid="fix-when" />
                <Input type="number" aria-label={t('fix.offset')} step={15} value={offset} onChange={(e) => setOffset(Number(e.target.value))} title={t('fix.offset')} />
              </div>
            ) : null}
            {dateMode === 'shift' ? (
              <div className="grid grid-cols-2 gap-2">
                <div className="space-y-1">
                  <Label htmlFor="fix-days" className="text-xs">{t('fix.days')}</Label>
                  <Input id="fix-days" type="number" value={shiftDays} onChange={(e) => setShiftDays(e.target.value)} data-testid="fix-days" />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="fix-hours" className="text-xs">{t('fix.hours')}</Label>
                  <Input id="fix-hours" type="number" step={0.25} value={shiftHours} onChange={(e) => setShiftHours(e.target.value)} data-testid="fix-hours" />
                </div>
              </div>
            ) : null}
          </fieldset>
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium">{t('fix.place')}</legend>
            <div className="space-y-1.5" role="radiogroup">
              {(['keep', 'set', 'remove'] as const).map((mode) => (
                <label key={mode} className="flex items-center gap-2 text-sm">
                  <input type="radio" name="fix-place" value={mode} checked={placeMode === mode} onChange={() => setPlaceMode(mode)} className="accent-primary" data-testid={`fix-place-${mode}`} />
                  {t(`fix.placeModes.${mode}`)}
                </label>
              ))}
            </div>
            {placeMode === 'set' ? (
              <div className="grid grid-cols-2 gap-2">
                <Input inputMode="decimal" aria-label={t('edit.latitude')} placeholder={t('edit.latitude')} value={lat} onChange={(e) => setLat(e.target.value)} />
                <Input inputMode="decimal" aria-label={t('edit.longitude')} placeholder={t('edit.longitude')} value={lon} onChange={(e) => setLon(e.target.value)} />
              </div>
            ) : null}
          </fieldset>
          {working ? (
            <p className="text-sm text-muted-foreground" role="status">
              {t('fix.progress', { done, count: photos.length })}
            </p>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={onClose} disabled={working}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" disabled={!valid || working} loading={working} data-testid="fix-apply">
              {t('fix.apply', { count: photos.length })}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
