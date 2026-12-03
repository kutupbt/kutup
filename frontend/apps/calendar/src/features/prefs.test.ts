import { beforeEach, describe, expect, it } from 'vitest'
import { accountZone, calendarPrefs, deviceChoices, setAccountSettings, setPrefs, type AccountSettings } from './prefs'

const account = (change: Partial<AccountSettings> = {}): AccountSettings => ({
  zone: 'Europe/Istanbul',
  weekStart: null,
  hour12: null,
  weekNumbers: false,
  defaultView: null,
  defaultCalendarId: null,
  askZone: true,
  secondaryZone: null,
  showSecondaryZone: false,
  ...change,
})

beforeEach(() => {
  localStorage.clear()
  setAccountSettings(account())
  localStorage.clear()
})

describe('calendar settings (E2 §7)', () => {
  it("show the account's values over this device's", () => {
    setPrefs({ weekStart: 1, hour12: false })
    setAccountSettings(account({ weekStart: 0, hour12: true, weekNumbers: true, defaultView: 'month', defaultCalendarId: 'c1', askZone: false }))
    expect(calendarPrefs()).toMatchObject({ weekStart: 0, hour12: true, weekNumbers: true, defaultView: 'month', defaultCalendarId: 'c1', askZone: false })
    expect(accountZone()).toBe('Europe/Istanbul')
  })

  it("keep this device's week start and clock until the account has its own", () => {
    setPrefs({ weekStart: 1, hour12: false })
    setAccountSettings(account())
    expect(deviceChoices()).toEqual({ weekStart: 1, hour12: false })
    expect(calendarPrefs()).toMatchObject({ weekStart: 1, hour12: false, defaultView: 'week' })
  })

  it("clear this device's clock when the account goes back to the language's", () => {
    setPrefs({ hour12: false })
    setAccountSettings(account(), ['hour12'])
    expect(deviceChoices().hour12).toBeNull()
    expect(calendarPrefs().hour12).toBeNull()
  })

  it('keep a zone chosen on this device, and show the account zone otherwise', () => {
    setAccountSettings(account({ zone: 'Asia/Tokyo' }))
    expect(calendarPrefs().zone).toBe('Asia/Tokyo')
    setPrefs({ zone: 'Europe/Berlin' })
    setAccountSettings(account({ zone: 'Asia/Tokyo' }))
    expect(calendarPrefs().zone).toBe('Europe/Berlin')
  })
})

describe('the second zone', () => {
  it('shows only while turned on, and the zone is kept while hidden', () => {
    setAccountSettings(account({ secondaryZone: 'Asia/Tokyo', showSecondaryZone: true }))
    expect(calendarPrefs().secondaryZone).toBe('Asia/Tokyo')
    setAccountSettings(account({ secondaryZone: 'Asia/Tokyo', showSecondaryZone: false }))
    expect(calendarPrefs().secondaryZone).toBeNull()
  })
})
