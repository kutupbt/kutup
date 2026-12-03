import { describe, expect, it } from 'vitest'
import { filterItems, normalize, type CommanderItem } from '../lib/commanderItems'

const icon = () => null
const items: CommanderItem[] = [
  { id: 'new-event', label: 'New event', icon, action: () => undefined },
  { id: 'day', label: 'Gün görünümü', icon, action: () => undefined },
  { id: 'week', label: 'Week view', icon, action: () => undefined },
]

describe('quick actions', () => {
  it('lists every action before anything is typed', () => {
    expect(filterItems(items, '  ').map((item) => item.id)).toEqual(['new-event', 'day', 'week'])
  })

  it('filters by label or id, ignoring case and accents', () => {
    expect(filterItems(items, 'VIEW').map((item) => item.id)).toEqual(['week'])
    expect(filterItems(items, 'gun').map((item) => item.id)).toEqual(['day'])
    expect(filterItems(items, 'new-ev').map((item) => item.id)).toEqual(['new-event'])
    expect(filterItems(items, 'nothing')).toEqual([])
  })

  it('normalizes Turkish letters by their base', () => {
    expect(normalize('Görünüm')).toBe('gorunum')
  })
})
