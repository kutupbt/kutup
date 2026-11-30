import type { ComponentType } from 'react'

/** One quick action: its label, icon, keys (shown, not bound here) and what it does. */
export interface CommanderItem {
  id: string
  label: string
  icon: ComponentType<{ className?: string }>
  keys?: string[]
  action: () => void
}

/** Lowercased and without accents, so "gun" finds "Gün". */
export function normalize(text: string): string {
  return text.normalize('NFD').replace(/\p{Diacritic}/gu, '').toLocaleLowerCase()
}

/** The items whose label (or id) holds what was typed. */
export function filterItems(items: readonly CommanderItem[], query: string): CommanderItem[] {
  const wanted = normalize(query.trim())
  if (!wanted) return [...items]
  return items.filter((item) => normalize(item.label).includes(wanted) || normalize(item.id).includes(wanted))
}
