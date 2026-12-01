import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent, type ReactNode } from 'react'
import { shortcutsEnabled } from '@kutup/session/shortcuts'
import { NO_ZOOM, panBy, toggled, zoomAt, type Zoom } from './zoom'

/**
 * A photo that zooms (Ente's photoswipe): the wheel and a pinch zoom around
 * the cursor or between the fingers, a double click or tap toggles 2.5×,
 * a drag pans while zoomed, and + − 0 do it from the keyboard. Zoomed in,
 * the pointer is the photo's: a swipe pans instead of changing photo.
 * Back to whole with each new photo.
 */
export function ZoomStage({ children, resetKey }: { children: ReactNode; resetKey: string }) {
  const box = useRef<HTMLDivElement>(null)
  const [zoom, setZoom] = useState<Zoom>(NO_ZOOM)
  const zoomRef = useRef(zoom)
  zoomRef.current = zoom
  const pointers = useRef(new Map<number, { x: number; y: number }>())
  const pinch = useRef<{ distance: number; scale: number } | null>(null)
  const [moving, setMoving] = useState(false)

  useEffect(() => setZoom(NO_ZOOM), [resetKey])

  const size = () => {
    const rect = box.current?.getBoundingClientRect()
    return { width: rect?.width ?? 0, height: rect?.height ?? 0, left: rect?.left ?? 0, top: rect?.top ?? 0 }
  }
  /** A screen point as an offset from the box's centre. */
  const fromCentre = (clientX: number, clientY: number) => {
    const { width, height, left, top } = size()
    return { x: clientX - left - width / 2, y: clientY - top - height / 2 }
  }

  // The wheel, natively: React's wheel handler can't stop the page scrolling.
  useEffect(() => {
    const element = box.current
    if (!element) return
    const onWheel = (event: WheelEvent) => {
      event.preventDefault()
      const { width, height } = size()
      const factor = Math.exp(-event.deltaY * 0.002)
      setZoom((now) => zoomAt(now, now.scale * factor, fromCentre(event.clientX, event.clientY), width, height))
    }
    element.addEventListener('wheel', onWheel, { passive: false })
    return () => element.removeEventListener('wheel', onWheel)
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the box is fixed
  }, [])

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey || !shortcutsEnabled()) return
      const { width, height } = size()
      const centre = { x: 0, y: 0 }
      if (event.key === '+' || event.key === '=') setZoom((now) => zoomAt(now, now.scale * 1.5, centre, width, height))
      else if (event.key === '-') setZoom((now) => zoomAt(now, now.scale / 1.5, centre, width, height))
      else if (event.key === '0') setZoom(NO_ZOOM)
      else return
      event.preventDefault()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const distance = () => {
    const [a, b] = [...pointers.current.values()]
    return a && b ? Math.hypot(a.x - b.x, a.y - b.y) : 0
  }
  const onPointerDown = (event: ReactPointerEvent) => {
    pointers.current.set(event.pointerId, { x: event.clientX, y: event.clientY })
    if (pointers.current.size === 2) pinch.current = { distance: distance(), scale: zoomRef.current.scale }
    // Zoomed or pinching, the gesture is the photo's, not the viewer's swipe.
    if (zoomRef.current.scale > 1 || pointers.current.size > 1) {
      event.stopPropagation()
      event.currentTarget.setPointerCapture(event.pointerId)
      setMoving(true)
    }
  }
  const onPointerMove = (event: ReactPointerEvent) => {
    const before = pointers.current.get(event.pointerId)
    if (!before) return
    pointers.current.set(event.pointerId, { x: event.clientX, y: event.clientY })
    const { width, height } = size()
    if (pointers.current.size === 2 && pinch.current) {
      const [a, b] = [...pointers.current.values()]
      const middle = fromCentre((a.x + b.x) / 2, (a.y + b.y) / 2)
      const start = pinch.current
      setZoom((now) => zoomAt(now, (start.scale * distance()) / (start.distance || 1), middle, width, height))
    } else if (zoomRef.current.scale > 1) {
      setZoom((now) => panBy(now, event.clientX - before.x, event.clientY - before.y, width, height))
    }
  }
  const onPointerEnd = (event: ReactPointerEvent) => {
    pointers.current.delete(event.pointerId)
    if (pointers.current.size < 2) pinch.current = null
    if (pointers.current.size === 0) setMoving(false)
    if (zoomRef.current.scale > 1) event.stopPropagation()
  }

  return (
    <div
      ref={box}
      className="relative flex size-full touch-none items-center justify-center overflow-hidden"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerEnd}
      onPointerCancel={onPointerEnd}
      onDoubleClick={(event) => {
        const { width, height } = size()
        setZoom((now) => toggled(now, fromCentre(event.clientX, event.clientY), width, height))
      }}
      style={{ cursor: zoom.scale > 1 ? (moving ? 'grabbing' : 'grab') : 'zoom-in' }}
      data-testid="viewer-zoom"
      data-scale={zoom.scale.toFixed(2)}
    >
      <div
        className="flex size-full items-center justify-center"
        style={{
          transform: `translate(${zoom.x}px, ${zoom.y}px) scale(${zoom.scale})`,
          transition: moving ? 'none' : 'transform 120ms ease-out',
        }}
      >
        {children}
      </div>
    </div>
  )
}
