// @vitest-environment node
import { describe, expect, it, vi } from 'vitest'

// The real conversions: the Rust crate's, through its browser build.
vi.mock('@kutup/crypto/rustWasm', async () => {
  const [{ readFile }, module] = await Promise.all([import('node:fs/promises'), import('../../../../wasm/crypto-calendar-wasm/kutup_crypto_wasm.js')])
  const wasm = await readFile(new URL('../../../../wasm/crypto-calendar-wasm/kutup_crypto_wasm_bg.wasm', import.meta.url))
  await module.default({ module_or_path: wasm })
  return { getCryptoWasm: () => Promise.resolve(module), getCalendarCryptoWasm: () => Promise.resolve(module) }
})

const { draftOf, endsAfterStart, formOf } = await import('./eventDraft')
type Draft = import('./eventDraft').Draft

/** A flight from Istanbul (10:00) to New York, landing at `landing` there. */
function flight(landing: string, endTzid = 'America/New_York'): Draft {
  return {
    calendarId: 'c1',
    title: 'Flight',
    allDay: false,
    startDate: '2026-12-10',
    startTime: '10:00',
    endDate: '2026-12-10',
    endTime: landing,
    tzid: 'Europe/Istanbul',
    endTzid,
    location: '',
    conference: null,
    description: '',
    reminders: { custom: false, timed: [], allDay: [] },
    frequency: null,
  }
}

describe('start and end in their own zones', () => {
  it('compares the ends as instants when the zones differ', async () => {
    // 10:00 Istanbul is 02:00 New York: landing at 05:00 there is after it,
    // though "05:00" reads earlier than "10:00".
    expect(await endsAfterStart(flight('05:00'))).toBe(true)
    expect(await endsAfterStart(flight('01:30'))).toBe(false)
    // One zone: the local times compare.
    expect(await endsAfterStart(flight('09:00', 'Europe/Istanbul'))).toBe(false)
  })

  it('writes the end in its own zone, and reads it back', async () => {
    const form = await formOf(flight('14:00'), 1, null)
    expect(form.start).toEqual({ zoned: { local: '2026-12-10T10:00:00', tzid: 'Europe/Istanbul' } })
    expect(form.end).toEqual({ zoned: { local: '2026-12-10T14:00:00', tzid: 'America/New_York' } })
    const event = {
      id: 'e1',
      calendarId: 'c1',
      fields: { uid: 'u', start: form.start, end: form.end, summary: 'Flight' },
    } as unknown as import('@kutup/calendar-core/api').CalendarEvent
    const back = draftOf({ kind: 'edit', event } as never, 'UTC', 'c1')
    expect([back.tzid, back.endTzid, back.endTime]).toEqual(['Europe/Istanbul', 'America/New_York', '14:00'])
  })
})
