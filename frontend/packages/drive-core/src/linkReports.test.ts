import { beforeEach, describe, expect, it, vi } from 'vitest'
import { REPORT_REASONS } from '@kutup/drive-source/public'

// what the client was asked to send, and how the server answers
const sent: unknown[][] = []
let answer: () => Promise<unknown> = () => Promise.resolve({})
vi.mock('@kutup/session/client', () => ({
  default: {
    post: (...args: unknown[]) => {
      sent.push(args)
      return answer()
    },
  },
}))

const { reportPublicLink } = await import('./linkReports')

// Kutup's report of a public link, as before PR 3b moved it out of the
// dialog: the same reasons, and the same request to link_reports.rs.
describe('reportPublicLink', () => {
  beforeEach(() => {
    sent.length = 0
    answer = () => Promise.resolve({})
  })

  it('offers the reasons the server takes, in the same order', () => {
    expect(REPORT_REASONS).toEqual(['phishing', 'malware', 'illegal', 'abuse', 'other'])
  })

  it('posts the report as the dialog wrote it, key order kept', async () => {
    const report = { reason: 'phishing', details: 'a fake bank page', link: 'https://drive.example/s/t#k', linkPassword: null } as const
    await reportPublicLink('a/b', report)
    expect(sent).toHaveLength(1)
    const [url, body] = sent[0]
    expect(url).toBe('/drive/public-links/a%2Fb/report')
    expect(JSON.stringify(body)).toBe('{"reason":"phishing","details":"a fake bank page","link":"https://drive.example/s/t#k","linkPassword":null}')
  })

  it('fails when the server refuses', async () => {
    answer = () => Promise.reject(new Error('429'))
    await expect(reportPublicLink('t', { reason: 'other', details: '', link: null, linkPassword: null })).rejects.toThrow('429')
  })
})
