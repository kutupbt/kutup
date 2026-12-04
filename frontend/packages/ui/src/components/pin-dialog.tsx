import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { isPin, PIN_LENGTH } from '../lib/pin'
import { toast } from 'sonner'
import { Alert } from './alert'
import { Button } from './button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from './dialog'
import { Field } from './field'
import { PasswordInput } from './password-input'

export type PinAction = 'set' | 'change' | 'remove'

/** How a change ended: `paused` is the account's sign-in lockout, `slowDown` too many tries from here. */
export type PinChangeResult = 'ok' | 'wrongPassword' | 'paused' | 'slowDown'



function PinField({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  return (
    <Field label={label}>
      {(field) => (
        <PasswordInput
          {...field}
          value={value}
          inputMode="numeric"
          autoComplete="off"
          maxLength={PIN_LENGTH}
          className="font-mono tracking-[0.3em]"
          onChange={(e) => onChange(e.target.value.replace(/\D/g, '').slice(0, PIN_LENGTH))}
        />
      )}
    </Field>
  )
}

/**
 * Sets, changes or removes the account's PIN (docs/plans/account-pin.md),
 * with the account password: Pass's lock and Photos' Hidden use it. The
 * caller refreshes what it shows of the PIN in `onDone`.
 */
export function PinDialog({
  action,
  onOpenChange,
  onDone,
  change,
}: {
  /** null: closed. */
  action: PinAction | null
  onOpenChange: (open: boolean) => void
  onDone: (action: PinAction) => void
  /** Sends the change with the password (`@kutup/session/pin`'s `changePin`): this package knows no server. */
  change: (action: PinAction, password: string, pin: string) => Promise<PinChangeResult>
}) {
  const { t } = useTranslation()
  const [password, setPassword] = useState('')
  const [pin, setPinValue] = useState('')
  const [again, setAgain] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!action) return
    setPassword('')
    setPinValue('')
    setAgain('')
    setError(null)
  }, [action])

  const removing = action === 'remove'
  const mismatch = !removing && isPin(pin) && isPin(again) && pin !== again
  const ready = Boolean(password) && (removing || (isPin(pin) && pin === again))

  const submit = async () => {
    if (!action || !ready) return
    setPending(true)
    setError(null)
    try {
      const result = await change(action, password, pin)
      if (result === 'wrongPassword') {
        setError(t('accountPin.wrongPassword'))
        return
      }
      if (result === 'paused' || result === 'slowDown') {
        setError(t(result === 'slowDown' ? 'accountPin.slowDown' : 'accountPin.paused'))
        return
      }
      toast.success(t(`accountPin.done.${action}`))
      onOpenChange(false)
      onDone(action)
    } catch {
      setError(t('accountPin.unreachable'))
    } finally {
      setPassword('')
      setPending(false)
    }
  }

  return (
    <Dialog open={action !== null} onOpenChange={(next) => !pending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-md">
        <form
          onSubmit={(e) => {
            e.preventDefault()
            void submit()
          }}
        >
          <DialogHeader>
            <DialogTitle>{action ? t(`accountPin.title.${action}`) : null}</DialogTitle>
            <DialogDescription>{removing ? t('accountPin.removeDescription') : t('accountPin.description')}</DialogDescription>
          </DialogHeader>
          <div className="mt-4 space-y-4">
            <Field label={t('accountPin.password')} description={t('accountPin.passwordDescription')}>
              {(field) => <PasswordInput {...field} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" autoFocus />}
            </Field>
            {removing ? null : (
              <>
                <PinField label={t('accountPin.new')} value={pin} onChange={setPinValue} />
                <PinField label={t('accountPin.again')} value={again} onChange={setAgain} />
              </>
            )}
            {mismatch ? <Alert variant="error">{t('accountPin.mismatch')}</Alert> : null}
            {error ? <Alert variant="error">{error}</Alert> : null}
          </div>
          <DialogFooter className="mt-6">
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={pending}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" variant={removing ? 'destructive' : 'default'} loading={pending} disabled={!ready}>
              {action ? t(`accountPin.submit.${action}`) : null}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
