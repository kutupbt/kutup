import { describe, expect, it, vi } from 'vitest'
import * as shortcuts from '@kutup/session/shortcuts'
import { kutupSessionSource } from './kutupSession'

// appUrl needs Kutup's app directory, which a unit test does not load: what matters is the call.
const appUrl = vi.hoisted(() => vi.fn((app: string, path: string) => `https://${app}.example${path}`))
vi.mock('@kutup/session/apps', () => ({ appUrl }))

// Kutup's SessionSource is today's session code, unchanged (docs/plans/drive-source.md, PR 2).
describe('kutupSessionSource', () => {
  it('is the session as it was: the account, the shortcuts preference, Pass for a vault', () => {
    const s = kutupSessionSource('acc-1')
    expect(s.accountId).toBe('acc-1')
    expect(s.useShortcutsEnabled).toBe(shortcuts.useShortcutsEnabled)
    expect(s.setShortcutsEnabled).toBe(shortcuts.setShortcutsEnabled)
    expect(s.newPasswordUrl?.('a/b c')).toBe('https://pass.example/new?folder=a%2Fb%20c')
    expect(appUrl).toHaveBeenCalledWith('pass', '/new?folder=a%2Fb%20c')
  })
})
