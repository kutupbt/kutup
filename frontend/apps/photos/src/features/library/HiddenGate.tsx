import { useQuery, useQueryClient } from '@tanstack/react-query'
import { EyeOff } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { appUrl, loadServerSettings } from '@kutup/session/apps'
import { loadPinStatus, PIN_KEY, verifyPin } from '@kutup/session/pin'
import { ReauthLockedError, verifyAccountPassword } from '@kutup/session/reauth'
import { signOut } from '@kutup/session/signOut'
import { Alert } from '@kutup/ui/components/alert'
import { Button } from '@kutup/ui/components/button'
import { Input } from '@kutup/ui/components/input'
import { Label } from '@kutup/ui/components/label'
import { PasswordInput } from '@kutup/ui/components/password-input'
import { PIN_LENGTH } from '@kutup/ui/lib/pin'

/** Until when Hidden is open in this tab (this tab's memory: a reload asks again). */
let openUntil = 0

/**
 * Hidden behind the account's PIN, or its password without one (Ente's
 * gate; docs/plans/account-pin.md): a right answer keeps it open in this
 * tab for the server's `photos.hiddenUnlockSeconds` (0 asks every time).
 * Three wrong PINs in a row end the sign-in, as in Pass. A lock on the
 * screen, not on the photos: they are this tab's already.
 */
export function HiddenGate({ children }: { children: ReactNode }) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(() => Date.now() < openUntil)
  const pin = useQuery({ queryKey: PIN_KEY, queryFn: loadPinStatus, staleTime: 60_000, enabled: !open })
  const seconds = useQuery({
    queryKey: ['photos', 'hiddenUnlockSeconds'],
    enabled: !open,
    queryFn: async () => (await loadServerSettings<{ photos?: { hiddenUnlockSeconds?: number } }>()).photos?.hiddenUnlockSeconds ?? 300,
  })
  const [value, setValue] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [checking, setChecking] = useState(false)
  if (open) return <>{children}</>

  const unlock = () => {
    openUntil = Date.now() + (seconds.data ?? 300) * 1000
    setOpen(true)
  }
  const usesPin = pin.data === true
  async function check() {
    setChecking(true)
    setError(null)
    try {
      if (usesPin) {
        const answer = await verifyPin(value, 'photos')
        if (answer.result === 'ok') return unlock()
        if (answer.result === 'signedOut') {
          await signOut()
          window.location.assign(appUrl('account', '/login'))
          return
        }
        if (answer.result === 'noPin') {
          await queryClient.invalidateQueries({ queryKey: PIN_KEY })
          return
        }
        setError(t('hiddenLock.wrongPin', { count: answer.attemptsLeft }))
      } else {
        if (await verifyAccountPassword(value)) return unlock()
        setError(t('hiddenLock.wrongPassword'))
      }
    } catch (failure) {
      setError(failure instanceof ReauthLockedError ? t(failure.reason === 'rateLimited' ? 'hiddenLock.slowDown' : 'hiddenLock.paused') : t('hiddenLock.unreachable'))
    } finally {
      setValue('')
      setChecking(false)
    }
  }

  return (
    <div className="mx-auto flex max-w-sm flex-col items-center gap-4 px-4 py-16 text-center" data-testid="hidden-gate">
      <EyeOff className="size-8 text-muted-foreground" aria-hidden />
      <div className="space-y-1">
        <h1 className="font-display text-xl font-semibold">{t('hiddenLock.title')}</h1>
        <p className="text-sm text-muted-foreground">{usesPin ? t('hiddenLock.withPin') : t('hiddenLock.withPassword')}</p>
      </div>
      {pin.isPending ? null : (
        <form
          className="w-full space-y-3 text-left"
          onSubmit={(e) => {
            e.preventDefault()
            void check()
          }}
        >
          <Label htmlFor="hidden-gate-secret">{usesPin ? t('hiddenLock.pin') : t('hiddenLock.password')}</Label>
          {usesPin ? (
            <Input
              id="hidden-gate-secret"
              type="password"
              inputMode="numeric"
              autoComplete="off"
              autoFocus
              maxLength={PIN_LENGTH}
              value={value}
              onChange={(e) => setValue(e.target.value.replace(/\D/g, '').slice(0, PIN_LENGTH))}
              className="font-mono tracking-[0.3em]"
              data-testid="hidden-gate-pin"
            />
          ) : (
            <PasswordInput id="hidden-gate-secret" autoFocus autoComplete="current-password" value={value} onChange={(e) => setValue(e.target.value)} data-testid="hidden-gate-password" />
          )}
          {error ? <Alert variant="error">{error}</Alert> : null}
          <Button type="submit" className="w-full" loading={checking} disabled={usesPin ? value.length !== PIN_LENGTH : !value} data-testid="hidden-gate-open">
            {t('hiddenLock.open')}
          </Button>
        </form>
      )}
    </div>
  )
}
