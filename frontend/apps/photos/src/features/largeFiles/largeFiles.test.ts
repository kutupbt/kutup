import { describe, expect, it } from 'vitest'
import type { Photo } from '../library/library'
import { largeItems } from './largeFiles'

const photo = (id: string, size: number, kind: 'image' | 'video' = 'image', source = 'owned', live?: Photo) =>
  ({ id, kind, live, folder: { source }, file: { size } }) as unknown as Photo

describe('large files', () => {
  const big = photo('big', 900)
  const clip = photo('clip', 500, 'video')
  const small = photo('small', 10)
  const shared = photo('shared', 5000, 'image', 'shared')
  const live = photo('live', 300, 'image', 'owned', photo('live-video', 400, 'video'))

  it('lists your own, biggest first, a live photo with its video', () => {
    const items = largeItems([small, shared, clip, big, live], 'all')
    expect(items.map((i) => i.photo.id)).toEqual(['big', 'live', 'clip', 'small'])
    expect(items.find((i) => i.photo.id === 'live')?.size).toBe(700)
  })

  it('filters photos and videos', () => {
    expect(largeItems([small, clip, big, live], 'photos').map((i) => i.photo.id)).toEqual(['big', 'live', 'small'])
    expect(largeItems([small, clip, big, live], 'videos').map((i) => i.photo.id)).toEqual(['clip'])
  })
})
