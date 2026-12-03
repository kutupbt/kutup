import { describe, expect, it, vi } from 'vitest'

// The index and its store are the Mail search engine's (tested there); here
// only what Calendar decides: what an event is found by, and what to read
// again after a calendar changed.
vi.mock('@kutup/mail-core/contentSearch', () => ({ SealedStore: class {} }))
vi.mock('@kutup/mail-core/searchWasm', () => ({ createMailSearch: vi.fn(), mailSearchStoreName: vi.fn() }))
vi.mock('@kutup/session/client', () => ({ default: { get: vi.fn() } }))
vi.mock('./api', () => ({ PERMISSION: { read: 1 }, loadEvent: vi.fn(), openEvent: vi.fn() }))

import type { CalendarEvent } from './api'
import { docOf, revisionChanges, words } from './search'

function event(over: Partial<CalendarEvent> = {}): CalendarEvent {
  return {
    id: 'e1',
    calendarId: 'c1',
    fields: { summary: 'Budget review', location: 'Room 4', description: 'Q4 numbers' },
    startUtc: '2026-12-01T09:00:00Z',
    endUtc: '2026-12-01T10:00:00Z',
    fullDay: false,
    organizer: 'ayse@kutup.test',
    attendees: [{ name: 'Mehmet', email: 'mehmet@kutup.test' }],
    ...over,
  } as CalendarEvent
}

describe('calendar search documents', () => {
  it('finds an event by title, place, description, organizer and guests', () => {
    const text = words(event())
    for (const word of ['Budget review', 'Room 4', 'Q4 numbers', 'ayse@kutup.test', 'Mehmet', 'mehmet@kutup.test']) {
      expect(text).toContain(word)
    }
  })

  it('leaves out what an event does not have', () => {
    expect(words(event({ fields: { summary: 'Lunch' } as CalendarEvent['fields'], organizer: null, attendees: null }))).toBe('Lunch')
  })

  it('files an event under its start and keeps what a result shows', () => {
    const doc = docOf(event())
    expect(doc.id).toBe('e1')
    expect(doc.timeMs).toBe(Date.parse('2026-12-01T09:00:00Z'))
    expect(JSON.parse(doc.meta)).toEqual({
      eventId: 'e1',
      calendarId: 'c1',
      title: 'Budget review',
      startUtc: '2026-12-01T09:00:00Z',
      endUtc: '2026-12-01T10:00:00Z',
      fullDay: false,
    })
  })
})

describe('following a calendar', () => {
  const held = { same: [3, 0, 1] as const, edited: [3, 0, 1] as const, guestSide: [2, 5, 1] as const, deleted: [1, 0, 1] as const }

  it('reads again what is new or changed and drops what changed or went', () => {
    const listed = new Map<string, readonly [number, number]>([
      ['same', [3, 0]],
      ['edited', [4, 0]],
      ['guestSide', [2, 6]],
      ['new', [1, 0]],
    ])
    const { gone, wanted } = revisionChanges(held, listed)
    expect(gone.sort()).toEqual(['deleted', 'edited', 'guestSide'])
    expect(wanted.sort()).toEqual(['edited', 'guestSide', 'new'])
  })

  it('does nothing when nothing changed', () => {
    const listed = new Map<string, readonly [number, number]>([['same', [3, 0]]])
    expect(revisionChanges({ same: [3, 0, 1] }, listed)).toEqual({ gone: [], wanted: [] })
  })
})
