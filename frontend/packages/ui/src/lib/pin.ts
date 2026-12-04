/** The account's PIN: six digits (docs/plans/account-pin.md). */
export const PIN_LENGTH = 6

export function isPin(value: string): boolean {
  return value.length === PIN_LENGTH && /^\d+$/.test(value)
}
