import { describe, expect, it } from 'vitest'
import { shouldAddMeeting } from './autoMeeting'

describe('a meeting with the first guest', () => {
  it('is added when the account has it on and the event has no link', () => {
    expect(shouldAddMeeting({ auto: 'notify', available: true, link: null })).toBe(true)
    expect(shouldAddMeeting({ auto: 'on', available: true, link: '' })).toBe(true)
  })

  it('is not added when turned off, before the settings are read, or without a call server', () => {
    expect(shouldAddMeeting({ auto: 'off', available: true, link: null })).toBe(false)
    expect(shouldAddMeeting({ auto: undefined, available: true, link: null })).toBe(false)
    expect(shouldAddMeeting({ auto: 'on', available: false, link: null })).toBe(false)
    expect(shouldAddMeeting({ auto: 'on', available: undefined, link: null })).toBe(false)
  })

  it('never replaces a link the event has', () => {
    expect(shouldAddMeeting({ auto: 'on', available: true, link: 'https://meet.example/abc' })).toBe(false)
  })
})
