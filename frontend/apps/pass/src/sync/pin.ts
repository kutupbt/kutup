// The account's PIN lives in the session package (docs/plans/account-pin.md);
// Pass checks it as `pass`.
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { loadPinStatus, PIN_KEY, verifyPin as verifyAccountPin, type PinCheck } from '@kutup/session/pin'

export { isPin, PIN_LENGTH, removePin, setPin, type PinChangeResult, type PinCheck } from '@kutup/session/pin'

/** Whether the account has a PIN. */
export function usePinStatus() {
  return useQuery({ queryKey: PIN_KEY, queryFn: loadPinStatus, staleTime: 60_000 })
}

export function useRefreshPinStatus(): () => Promise<void> {
  const client = useQueryClient()
  return () => client.invalidateQueries({ queryKey: PIN_KEY })
}

/** Checks the PIN for Pass's lock. */
export function verifyPin(pin: string): Promise<PinCheck> {
  return verifyAccountPin(pin, 'pass')
}
