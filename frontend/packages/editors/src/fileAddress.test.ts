import { describe, expect, it, vi } from 'vitest'

// Opened from Kutup's Drive app; each app at its own origin.
vi.mock('@kutup/session/client', () => ({ getClientType: () => 'web-drive' }))
vi.mock('@kutup/session/apps', () => ({ appUrl: (app: string, path = '/') => `https://${app}.test${path}` }))

const { kutupFileAddress } = await import('./paths')

const mine = { id: 'c1', source: 'owned' as const }

describe("Kutup's file address (DriveSource.fileAddress)", () => {
  it('opens what Drive opens on its own file page', () => {
    expect(kutupFileAddress(mine, { id: 'f1', name: 'photo.jpg' })).toEqual({ kind: 'page', path: '/file/c1/f1' })
    expect(kutupFileAddress({ id: 'c1', source: 'file' }, { id: 'f1', name: 'clip.mp4' })).toEqual({ kind: 'page', path: '/shared/file/f1' })
  })

  it('sends what is edited to Office, marked as opened from Drive', () => {
    expect(kutupFileAddress(mine, { id: 'f2', name: 'Report.docx' })).toEqual({ kind: 'url', url: 'https://office.test/file/c1/f2?from=drive' })
  })

  it('sends a place list to Maps and a vault to Pass', () => {
    expect(kutupFileAddress(mine, { id: 'f3', name: 'Trip.kutupmap' })).toEqual({ kind: 'url', url: 'https://maps.test/lists/c1/f3?from=drive' })
    expect(kutupFileAddress(mine, { id: 'f4', name: 'Passwords.kdbx' })).toEqual({ kind: 'url', url: 'https://pass.test/v/f4' })
  })
})
