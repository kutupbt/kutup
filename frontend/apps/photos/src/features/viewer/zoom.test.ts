import { describe, expect, it } from 'vitest'
import { bounded, MAX_SCALE, NO_ZOOM, panBy, toggled, zoomAt } from './zoom'

describe('the viewer zoom', () => {
  it('keeps the spot under the cursor where it is', () => {
    // Zoom ×2 at 100 px right of centre: that spot was 100 px from centre
    // and is drawn at 200 px, so the photo moves 100 px left.
    expect(zoomAt(NO_ZOOM, 2, { x: 100, y: 0 }, 800, 600)).toEqual({ scale: 2, x: -100, y: 0 })
  })

  it('stays between 1 and the most', () => {
    expect(zoomAt(NO_ZOOM, 0.5, { x: 0, y: 0 }, 800, 600)).toEqual(NO_ZOOM)
    expect(zoomAt(NO_ZOOM, 50, { x: 0, y: 0 }, 800, 600).scale).toBe(MAX_SCALE)
  })

  it('pans only as far as the photo reaches', () => {
    const zoomed = { scale: 2, x: 0, y: 0 }
    expect(panBy(zoomed, 1000, -1000, 800, 600)).toEqual({ scale: 2, x: 400, y: -300 })
    expect(bounded({ scale: 1, x: 50, y: 50 }, 800, 600)).toEqual(NO_ZOOM)
  })

  it('double-click zooms in, then back out', () => {
    const inside = toggled(NO_ZOOM, { x: 0, y: 0 }, 800, 600)
    expect(inside.scale).toBe(2.5)
    expect(toggled(inside, { x: 0, y: 0 }, 800, 600)).toEqual(NO_ZOOM)
  })
})
