import { afterEach, describe, expect, it } from 'vitest'
import { BUSY_COLORS, clearBusy, keepBusy, nextColor, shownBusy, toggleBusy } from './busyShown'

afterEach(() => clearBusy())

describe('guests whose busy times are shown', () => {
  it('each gets a colour no other shown guest has', () => {
    expect(nextColor([])).toBe(BUSY_COLORS[0])
    expect(nextColor([{ email: 'a', color: BUSY_COLORS[0] }])).toBe(BUSY_COLORS[1])
    // The first one's colour, free again after it was hidden.
    expect(nextColor([{ email: 'b', color: BUSY_COLORS[1] }])).toBe(BUSY_COLORS[0])
  })

  it('come and go with the toggle and with the guest list', () => {
    toggleBusy('a@x.test')
    toggleBusy('b@x.test')
    expect(shownBusy()).toEqual([
      { email: 'a@x.test', color: BUSY_COLORS[0] },
      { email: 'b@x.test', color: BUSY_COLORS[1] },
    ])
    // a left the event: gone from the grid, its colour free for c.
    keepBusy(['b@x.test'])
    toggleBusy('c@x.test')
    expect(shownBusy()).toEqual([
      { email: 'b@x.test', color: BUSY_COLORS[1] },
      { email: 'c@x.test', color: BUSY_COLORS[0] },
    ])
    toggleBusy('b@x.test')
    expect(shownBusy().map((s) => s.email)).toEqual(['c@x.test'])
  })
})
