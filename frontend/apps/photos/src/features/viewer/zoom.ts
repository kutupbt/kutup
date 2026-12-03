// The viewer's zoom (Ente's photoswipe): a scale and an offset from the
// centre, in screen pixels. Zooming keeps the point under the cursor (or
// between the fingers) where it is; panning stops at the photo's edges.

export interface Zoom {
  scale: number
  x: number
  y: number
}

export const NO_ZOOM: Zoom = { scale: 1, x: 0, y: 0 }
export const MAX_SCALE = 5
/** Double-click or double-tap: in to this, or back out. */
export const STEP_SCALE = 2.5

/** Keeps the offset where the scaled photo still covers its box (`width` × `height`). */
export function bounded(zoom: Zoom, width: number, height: number): Zoom {
  if (zoom.scale <= 1) return NO_ZOOM
  const maxX = ((zoom.scale - 1) * width) / 2
  const maxY = ((zoom.scale - 1) * height) / 2
  return { scale: zoom.scale, x: Math.max(-maxX, Math.min(maxX, zoom.x)), y: Math.max(-maxY, Math.min(maxY, zoom.y)) }
}

/**
 * Zoom to `scale` around a point given from the box's centre: the photo's
 * spot under it stays under it.
 */
export function zoomAt(zoom: Zoom, scale: number, point: { x: number; y: number }, width: number, height: number): Zoom {
  const next = Math.max(1, Math.min(MAX_SCALE, scale))
  const k = next / zoom.scale
  return bounded({ scale: next, x: point.x - (point.x - zoom.x) * k, y: point.y - (point.y - zoom.y) * k }, width, height)
}

/** Moved by a drag. */
export function panBy(zoom: Zoom, dx: number, dy: number, width: number, height: number): Zoom {
  return bounded({ ...zoom, x: zoom.x + dx, y: zoom.y + dy }, width, height)
}

/** Double-click: in at the point, or out when zoomed. */
export function toggled(zoom: Zoom, point: { x: number; y: number }, width: number, height: number): Zoom {
  return zoom.scale > 1 ? NO_ZOOM : zoomAt(zoom, STEP_SCALE, point, width, height)
}
