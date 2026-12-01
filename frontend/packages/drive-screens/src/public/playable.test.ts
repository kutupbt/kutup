import { describe, expect, it } from 'vitest'
import type { PublicFileView, PublicSource } from '@kutup/drive-source/public'
import { playsInPublicPlayer } from './playable'

const source = (playable: boolean) => ({ playable: () => playable }) as unknown as PublicSource
const f = (name: string | null): PublicFileView => ({ row: { id: '1', createdAt: '' }, name, mimeType: '', size: 1 })

describe('playsInPublicPlayer', () => {
  it('plays video and audio the source can stream', () => {
    expect(playsInPublicPlayer(source(true), f('a.mp4'))).toBe(true)
    expect(playsInPublicPlayer(source(true), f('a.mp3'))).toBe(true)
  })
  it('not documents, not files the source cannot stream, not unnamed ones', () => {
    expect(playsInPublicPlayer(source(true), f('a.pdf'))).toBe(false)
    expect(playsInPublicPlayer(source(false), f('a.mp4'))).toBe(false)
    expect(playsInPublicPlayer(source(true), f(null))).toBe(false)
  })
})
