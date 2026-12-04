import { AxiosError, AxiosHeaders } from 'axios'
import { afterEach, describe, expect, it, vi } from 'vitest'

const server = vi.hoisted(() => ({ calls: [] as [string, string, unknown][], reply: null as null | { status: number; data: unknown } }))
vi.mock('./client', () => {
  const answer = (method: string) => (url: string, body?: unknown) => {
    server.calls.push([method, url, body])
    const reply = server.reply
    if (!reply) return Promise.resolve({ data: method === 'get' ? { set: true } : {} })
    const config = { headers: new AxiosHeaders() }
    return Promise.reject(new AxiosError('refused', String(reply.status), config, null, { status: reply.status, data: reply.data, statusText: '', headers: {}, config }))
  }
  return { default: { get: answer('get'), post: answer('post'), put: answer('put'), delete: answer('delete') } }
})
const grants = vi.hoisted(() => ({ purposes: [] as string[] }))
vi.mock('./reauth', async (actual) => ({
  ...(await actual<typeof import('./reauth')>()),
  accountGrant: (_password: string, purpose: string) => {
    grants.purposes.push(purpose)
    return Promise.resolve('kg1_grant')
  },
}))

import { loadPinStatus, setPin, verifyPin } from './pin'

afterEach(() => {
  server.calls = []
  server.reply = null
  grants.purposes = []
})

describe("the account's PIN", () => {
  it('lives on the account and is set with a pin grant', async () => {
    expect(await loadPinStatus()).toBe(true)
    expect(await setPin('pw', '246802')).toBe('ok')
    expect(grants.purposes).toEqual(['pin'])
    expect(server.calls).toEqual([
      ['get', '/account/pin', undefined],
      ['put', '/account/pin', { grant: 'kg1_grant', pin: '246802' }],
    ])
  })

  it('is checked for an app, and its refusals are read', async () => {
    expect(await verifyPin('246802', 'photos')).toEqual({ result: 'ok' })
    expect(server.calls.at(-1)).toEqual(['post', '/account/pin/verify', { pin: '246802', app: 'photos' }])
    server.reply = { status: 403, data: { code: 'wrongPin', attemptsLeft: 2 } }
    expect(await verifyPin('111111', 'pass')).toEqual({ result: 'wrong', attemptsLeft: 2 })
    server.reply = { status: 403, data: { code: 'signedOut', attemptsLeft: 0 } }
    expect(await verifyPin('111111', 'pass')).toEqual({ result: 'signedOut' })
    server.reply = { status: 404, data: { code: 'noPin' } }
    expect(await verifyPin('111111', 'photos')).toEqual({ result: 'noPin' })
  })
})
