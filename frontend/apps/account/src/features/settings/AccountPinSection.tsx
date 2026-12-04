import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { changePin, loadPinStatus, PIN_KEY } from '@kutup/session/pin'
import { Button } from '@kutup/ui/components/button'
import { Card, CardContent } from '@kutup/ui/components/card'
import { Section } from '@kutup/ui/components/page'
import { PinDialog, type PinAction } from '@kutup/ui/components/pin-dialog'

/**
 * Settings → Security → PIN (docs/plans/account-pin.md): the account's one
 * PIN, which opens Kasa after it locks and Photos' Hidden. Set, changed or
 * removed with the account password.
 */
export function AccountPinSection() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const status = useQuery({ queryKey: PIN_KEY, queryFn: loadPinStatus, staleTime: 60_000 })
  const [action, setAction] = useState<PinAction | null>(null)
  const set = status.data === true
  return (
    <Section title={t('accountPin.section')} description={t('accountPin.sectionHint')}>
      <Card>
        <CardContent className="flex flex-wrap items-center gap-3 p-5" data-testid="account-pin">
          <span className="text-sm text-muted-foreground" data-testid="account-pin-status">
            {status.data === undefined ? null : set ? t('accountPin.isSet') : t('accountPin.none')}
          </span>
          {status.data === undefined ? null : set ? (
            <>
              <Button size="sm" variant="outline" onClick={() => setAction('change')} data-testid="account-pin-change">
                {t('accountPin.change')}
              </Button>
              <Button size="sm" variant="outline" onClick={() => setAction('remove')} data-testid="account-pin-remove">
                {t('accountPin.remove')}
              </Button>
            </>
          ) : (
            <Button size="sm" onClick={() => setAction('set')} data-testid="account-pin-set">
              {t('accountPin.set')}
            </Button>
          )}
        </CardContent>
      </Card>
      <PinDialog
        action={action}
        change={changePin}
        onOpenChange={(open) => !open && setAction(null)}
        onDone={() => void queryClient.invalidateQueries({ queryKey: PIN_KEY })}
      />
    </Section>
  )
}
