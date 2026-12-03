import { useSyncExternalStore } from 'react'

// Whose busy times are shown while an event is planned (Proton's busy slots,
// `busySlotsSlice`): the editor's participants row picks them, the grid draws
// them, each in its own colour. Cleared when the editor closes.

export interface ShownBusy {
  email: string
  color: string
}

/** Colours for guests, apart from the calendars' own palette's blues. */
export const BUSY_COLORS = ['#db2777', '#7c3aed', '#0d9488', '#ca8a04', '#ea580c', '#4d7c0f', '#9333ea', '#dc2626', '#0369a1', '#65a30d']

let shown: ShownBusy[] = []
const listeners = new Set<() => void>()

function changed(next: ShownBusy[]) {
  shown = next
  for (const listener of listeners) listener()
}

/** The first colour no shown guest has (cycling when all are taken). */
export function nextColor(taken: readonly ShownBusy[]): string {
  return BUSY_COLORS.find((color) => !taken.some((s) => s.color === color)) ?? BUSY_COLORS[taken.length % BUSY_COLORS.length]
}

export function toggleBusy(email: string): void {
  changed(shown.some((s) => s.email === email) ? shown.filter((s) => s.email !== email) : [...shown, { email, color: nextColor(shown) }])
}

/** Keeps only these guests (one removed from the event goes from the grid). */
export function keepBusy(emails: readonly string[]): void {
  if (shown.every((s) => emails.includes(s.email))) return
  changed(shown.filter((s) => emails.includes(s.email)))
}

export function clearBusy(): void {
  if (shown.length) changed([])
}

/** Who is shown now. */
export function shownBusy(): ShownBusy[] {
  return shown
}

export function useShownBusy(): ShownBusy[] {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    () => shown,
  )
}
