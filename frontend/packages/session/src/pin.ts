// The PIN lock (docs/plans/pass.md, "The PIN"), as Proton Pass's: six digits
// per account, used on every device whose lock mode is the PIN. Like the
// password lock it releases no key (this tab still holds the vault's kept
// key); the server keeps and checks it so it cannot be worked through: three
// wrong PINs in a row end the sign-in. Setting or removing it takes the
// account password.

import { isAxiosError } from 'axios'
import api from './client'
import { accountGrant, lockedErrorFrom, ReauthLockedError, WrongPasswordError } from './reauth'

export const PIN_LENGTH = 6

export function isPin(value: string): boolean {
  return value.length === PIN_LENGTH && /^\d+$/.test(value)
}

/** The query key apps keep the account's PIN status under. */
export const PIN_KEY = ['account', 'pin'] as const

/** Whether the account has a PIN. */
export async function loadPinStatus(): Promise<boolean> {
  return (await api.get<{ set: boolean }>('/account/pin')).data.set
}

/** Why setting or removing the PIN was refused. */
/** `paused`: the account's sign-in lockout; `slowDown`: too many attempts from this address. */
export type PinChangeResult = 'ok' | 'wrongPassword' | 'paused' | 'slowDown'

/** Proves the account password (a one-time `pin` grant), then sends the change with it. */
async function withPassword(password: string, send: (grant: string) => Promise<unknown>): Promise<PinChangeResult> {
  try {
    await send(await accountGrant(password, 'pin'))
    return 'ok'
  } catch (error) {
    if (error instanceof WrongPasswordError) return 'wrongPassword'
    if (error instanceof ReauthLockedError) return error.reason === 'rateLimited' ? 'slowDown' : 'paused'
    if (isAxiosError(error) && error.response?.status === 429) return 'paused'
    throw error
  }
}

/** Sets or changes the account's PIN. */
export function setPin(password: string, pin: string): Promise<PinChangeResult> {
  return withPassword(password, (grant) => api.put('/account/pin', { grant, pin }))
}

/** Removes the account's PIN. */
export function removePin(password: string): Promise<PinChangeResult> {
  return withPassword(password, (grant) => api.delete('/account/pin', { data: { grant } }))
}

export type PinCheck =
  | { result: 'ok' }
  | { result: 'wrong'; attemptsLeft: number }
  /** The last try: the server ended the sign-in. */
  | { result: 'signedOut' }
  /** No PIN (removed, perhaps on another device). */
  | { result: 'noPin' }

/**
 * Checks the PIN with the server, for `app` (the log names it; misses count
 * per sign-in whichever app tried). Throws when Kutup cannot be reached.
 */
export async function verifyPin(pin: string, app: 'pass' | 'photos'): Promise<PinCheck> {
  try {
    await api.post('/account/pin/verify', { pin, app })
    return { result: 'ok' }
  } catch (error) {
    if (!isAxiosError(error)) throw error
    const body = error.response?.data as { code?: string; attemptsLeft?: number } | undefined
    if (error.response?.status === 404 && body?.code === 'noPin') return { result: 'noPin' }
    if (error.response?.status === 403 && body?.code === 'signedOut') return { result: 'signedOut' }
    if (error.response?.status === 403 && body?.code === 'wrongPin') return { result: 'wrong', attemptsLeft: body.attemptsLeft ?? 0 }
    throw lockedErrorFrom(error) ?? error
  }
}

/** Sets, changes or removes the PIN, as the shared PIN dialog asks (`@kutup/ui/components/pin-dialog`). */
export function changePin(action: 'set' | 'change' | 'remove', password: string, pin: string): Promise<PinChangeResult> {
  return action === 'remove' ? removePin(password) : setPin(password, pin)
}
