import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { PublicFile } from '@kutup/editors/public/share'

const share = vi.hoisted(() => ({
  loadShare: vi.fn(),
  downloadPublicFile: vi.fn(),
  openPublicFilePlayback: vi.fn(),
  publicFailure: vi.fn(),
  publicRetryAfter: vi.fn(),
}))
const order = vi.hoisted(() => [] as string[])
vi.mock('@kutup/editors/public/share', () => share)
vi.mock('@kutup/session/apps', () => ({ loadAppDirectory: vi.fn(() => Promise.resolve(void order.push('directory'))) }))
vi.mock('@kutup/editors/paths', () => ({ publicDocumentUrl: (token: string, id: string, hash: string) => `office/${token}/${id}${hash}` }))

const { kutupPublicSource: source } = await import('./kutupPublic')

const file = (fileKey: Uint8Array | null, content: object | null) =>
  ({ row: { id: 'f1', createdAt: '2026-11-30' }, name: 'a.mp4', mimeType: 'video/mp4', size: 3, fileKey, currentKey: fileKey, content, stateRevisionId: null }) as unknown as PublicFile

// Kutup's PublicSource is today's public link code (docs/plans/drive-source.md, PR 2).
describe('kutupPublicSource', () => {
  beforeEach(() => {
    order.length = 0
    vi.clearAllMocks()
  })

  it('loads the app origins before the share (an Office address needs them)', async () => {
    share.loadShare.mockImplementation(() => Promise.resolve((order.push('share'), { shareType: 'file', ownerAccount: 'a@x', files: [] })))
    await source.loadShare('tok', 'pw')
    expect(order).toEqual(['directory', 'share'])
    expect(share.loadShare).toHaveBeenCalledWith('tok', 'pw')
  })

  it('reads a file only when its key opened, and plays it only when its content is known too', () => {
    const key = new Uint8Array([1])
    expect(source.readable(file(key, null))).toBe(true)
    expect(source.readable(file(null, null))).toBe(false)
    expect(source.playable(file(key, {}))).toBe(true)
    expect(source.playable(file(key, null))).toBe(false)
    expect(source.playable(file(null, {}))).toBe(false)
  })

  it("hands Kutup's own objects to today's functions, and the link's key to Office", async () => {
    const f = file(new Uint8Array([1]), {})
    await source.download('tok', f)
    expect(share.downloadPublicFile).toHaveBeenCalledWith('tok', f)
    const signal = new AbortController().signal
    await source.openPlayback('tok', f, signal)
    expect(share.openPublicFilePlayback).toHaveBeenCalledWith('tok', f, signal, undefined, undefined)
    window.location.hash = '#key'
    expect(source.documentUrl?.('tok', f)).toBe('office/tok/f1#key')
  })
})
