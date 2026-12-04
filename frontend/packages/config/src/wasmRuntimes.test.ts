// @vitest-environment node
import { readdirSync, readFileSync, existsSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

// Which crypto runtimes each app lists (docs/plans/crypto-wasm-split.md).
// Every app can reach a contact's OpenPGP key (contacts-core, through the
// share dialogs): one whose own runtime lacks OpenPGP must list
// `crypto-mail`, or a contact read there loses its keys.
const apps = new URL('../../../apps/', import.meta.url)

function runtimes(app: string): string[] | null {
  const config = new URL(`${app}/vite.config.ts`, apps)
  if (!existsSync(config)) return null
  const match = /wasm: \[([^\]]*)\]/.exec(readFileSync(config, 'utf8'))
  return match ? [...match[1].matchAll(/'([^']+)'/g)].map((m) => m[1]) : null
}

describe('crypto runtimes per app', () => {
  const listed = readdirSync(apps)
    .map((app) => [app, runtimes(app)] as const)
    .filter((entry): entry is readonly [string, string[]] => entry[1] !== null && entry[1].some((r) => r.startsWith('crypto')))

  it('finds the apps', () => {
    expect(listed.map(([app]) => app)).toEqual(expect.arrayContaining(['drive', 'mail', 'calendar', 'account']))
  })

  it.each(listed)('%s can reach OpenPGP', (_app, modules) => {
    const own = modules.includes('crypto') ? 'crypto' : modules.includes('crypto-mail') ? 'crypto-mail' : 'crypto-calendar'
    if (own === 'crypto') expect(modules).toContain('crypto-mail')
  })

  it('Mail carries OpenPGP itself and Calendar its calendars', () => {
    expect(runtimes('mail')?.[0]).toBe('crypto-mail')
    expect(runtimes('calendar')).toContain('crypto-calendar')
    expect(runtimes('calendar')).not.toContain('crypto')
  })
})
