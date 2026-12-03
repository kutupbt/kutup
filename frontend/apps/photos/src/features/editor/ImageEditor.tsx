import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Download, FlipHorizontal2, FlipVertical2, RotateCcw, RotateCw, Save, X } from 'lucide-react'
import { Button } from '@kutup/ui/components/button'
import { Checkbox } from '@kutup/ui/components/checkbox'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@kutup/ui/components/tabs'
import { cn } from '@kutup/ui/lib/cn'
import { writeMedia } from '../library/catchUp'
import type { Photo } from '../library/library'
import { useLibraryContext } from '../library/libraryContext'
import { clampCrop, cropToRatio, draw, editedName, flip, isEdited, NO_EDIT, outputSize, rotate, turnedSize, WHOLE, type Crop, type Edit } from './edit'

/** Ente's presets, and free. */
const RATIOS = [
  { id: 'free', ratio: null },
  { id: '1:1', ratio: 1 },
  { id: '4:3', ratio: 4 / 3 },
  { id: '3:2', ratio: 3 / 2 },
  { id: '16:9', ratio: 16 / 9 },
] as const

/** The preview's largest side, in CSS pixels. */
const PREVIEW_MAX = 720

type Drag = { kind: 'move' | 'nw' | 'ne' | 'sw' | 'se'; startX: number; startY: number; start: Crop; box: DOMRect }


/**
 * The image editor (Ente's ImageEditorOverlay): crop (free or a ratio),
 * turn and mirror, colours; then download it or save a copy in the library,
 * which keeps the original's date, place, camera and caption (the drawn
 * copy has no EXIF to read them from). The original is never changed.
 */
export function ImageEditor({ photo, source, onClose }: { photo: Photo; source: string; onClose: () => void }) {
  const { t } = useTranslation()
  const { upload, photos } = useLibraryContext()
  const canvas = useRef<HTMLCanvasElement>(null)
  const [image, setImage] = useState<HTMLImageElement | null>(null)
  const [edit, setEdit] = useState<Edit>(NO_EDIT)
  const [tab, setTab] = useState('crop')
  const [drag, setDrag] = useState<Drag | null>(null)
  const [saving, setSaving] = useState(false)
  // The copy's library id, once uploaded: its details are written when the library lists it.
  const [copyId, setCopyId] = useState<string | null>(null)

  useEffect(() => {
    const img = new Image()
    img.onload = () => setImage(img)
    img.onerror = () => toast.error(t('editor.loadFailed'))
    img.src = source
  }, [source, t])

  // Escape leaves the editor (the viewer under it takes no keys while it is open).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const size = image ? { width: image.naturalWidth, height: image.naturalHeight } : null
  // The crop tab shows the whole turned photo with the crop over it; the others the result.
  const shown: Edit = tab === 'crop' ? { ...edit, crop: WHOLE } : edit
  useEffect(() => {
    if (!image || !size || !canvas.current) return
    const out = outputSize(size.width, size.height, shown)
    draw(canvas.current, image, size, shown, Math.min(1, PREVIEW_MAX / Math.max(out.width, out.height)))
    // eslint-disable-next-line react-hooks/exhaustive-deps -- drawn again when the edit or the tab changes
  }, [image, edit, tab])

  // The copy's details from the original, once the library lists the copy.
  useEffect(() => {
    if (!copyId) return
    const copy = photos.find((p) => p.id === copyId)
    if (!copy || !size) return
    setCopyId(null)
    const media = { ...(photo.media ?? {}), ...outputSize(size.width, size.height, edit) }
    delete media.liveOf
    void writeMedia(copy.file, media).then(
      () => {
        toast.success(t('editor.saved'))
        onClose()
      },
      () => toast.error(t('editor.detailsFailed')),
    )
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs as the library fills
  }, [copyId, photos])

  async function rendered(): Promise<File> {
    if (!image || !size) throw new Error('not loaded')
    const full = document.createElement('canvas')
    draw(full, image, size, edit, 1)
    const type = photo.file.mimeType === 'image/jpeg' ? 'image/jpeg' : 'image/png'
    const blob = await new Promise<Blob>((resolve, reject) => full.toBlob((b) => (b ? resolve(b) : reject(new Error('no image'))), type, 0.92))
    return new File([blob], editedName(photo.file.name ?? 'photo', type), { type })
  }

  async function download() {
    try {
      const file = await rendered()
      const url = URL.createObjectURL(file)
      const a = document.createElement('a')
      a.href = url
      a.download = file.name
      a.click()
      setTimeout(() => URL.revokeObjectURL(url), 10_000)
    } catch {
      toast.error(t('editor.saveFailed'))
    }
  }

  async function saveCopy() {
    setSaving(true)
    try {
      const file = await rendered()
      await upload([file], (ids) => (ids[0] ? setCopyId(ids[0]) : toast.error(t('editor.saveFailed'))))
    } catch {
      toast.error(t('editor.saveFailed'))
    } finally {
      setSaving(false)
    }
  }

  // Dragging the crop: its body moves it, a corner resizes it (the ratio kept when one is chosen).
  const [ratioId, setRatioId] = useState<(typeof RATIOS)[number]['id']>('free')
  const onDown = (kind: Drag['kind']) => (e: ReactPointerEvent) => {
    if (!canvas.current) return
    e.preventDefault()
    e.stopPropagation()
    ;(e.target as Element).setPointerCapture(e.pointerId)
    setDrag({ kind, startX: e.clientX, startY: e.clientY, start: edit.crop, box: canvas.current.getBoundingClientRect() })
  }
  const onMove = (e: ReactPointerEvent) => {
    if (!drag || !size) return
    const dx = (e.clientX - drag.startX) / drag.box.width
    const dy = (e.clientY - drag.startY) / drag.box.height
    const c = drag.start
    let next: Crop
    if (drag.kind === 'move') next = { ...c, x: c.x + dx, y: c.y + dy }
    else {
      const left = drag.kind === 'nw' || drag.kind === 'sw'
      const top = drag.kind === 'nw' || drag.kind === 'ne'
      let x = left ? c.x + dx : c.x
      let y = top ? c.y + dy : c.y
      const w = left ? c.w - dx : c.w + dx
      let h = top ? c.h - dy : c.h + dy
      const ratio = RATIOS.find((r) => r.id === ratioId)?.ratio
      if (ratio) {
        // In fractions, the ratio of the turned photo's sides scales it.
        const turned = turnedSize(size.width, size.height, edit.rotation)
        h = (w * turned.width) / ratio / turned.height
        if (top) y = c.y + c.h - h
      }
      if (left) x = Math.min(x, c.x + c.w - 0.05)
      next = { x, y, w, h }
    }
    setEdit((now) => ({ ...now, crop: clampCrop(next) }))
  }
  const crop = edit.crop

  return (
    <div className="fixed inset-0 z-[60] flex flex-col bg-black text-white" role="dialog" aria-modal="true" data-state="open" aria-label={t('editor.title')} data-testid="image-editor">
      <div className="flex items-center gap-2 px-3 py-2">
        <Button variant="ghost" size="icon" className="text-white hover:bg-white/15 hover:text-white" aria-label={t('common.close')} onClick={onClose}>
          <X />
        </Button>
        <p className="min-w-0 flex-1 truncate text-sm font-medium">{t('editor.title')}</p>
        <Button variant="ghost" size="sm" className="text-white hover:bg-white/15 hover:text-white" disabled={!isEdited(edit)} onClick={() => setEdit(NO_EDIT)} data-testid="editor-reset">
          {t('editor.reset')}
        </Button>
        <Button variant="secondary" size="sm" disabled={!image || saving} onClick={() => void download()} data-testid="editor-download">
          <Download className="size-4" /> {t('editor.download')}
        </Button>
        <Button size="sm" disabled={!image || !isEdited(edit) || saving || copyId !== null} loading={saving || copyId !== null} onClick={() => void saveCopy()} data-testid="editor-save">
          <Save className="size-4" /> {t('editor.saveCopy')}
        </Button>
      </div>
      <div className="relative flex min-h-0 flex-1 items-center justify-center p-4" onPointerMove={onMove} onPointerUp={() => setDrag(null)} onPointerCancel={() => setDrag(null)}>
        <div className="relative">
          <canvas ref={canvas} className="block max-h-[70svh] max-w-full" data-testid="editor-canvas" />
          {tab === 'crop' && image ? (
            <div
              className="absolute cursor-move border-2 border-white shadow-[0_0_0_9999px_rgba(0,0,0,0.55)]"
              style={{ left: `${crop.x * 100}%`, top: `${crop.y * 100}%`, width: `${crop.w * 100}%`, height: `${crop.h * 100}%` }}
              onPointerDown={onDown('move')}
              data-testid="editor-crop"
            >
              {(['nw', 'ne', 'sw', 'se'] as const).map((corner) => (
                <span
                  key={corner}
                  onPointerDown={onDown(corner)}
                  className={cn(
                    'absolute size-4 rounded-sm border-2 border-white bg-black/40',
                    corner === 'nw' && '-left-2 -top-2 cursor-nwse-resize',
                    corner === 'ne' && '-right-2 -top-2 cursor-nesw-resize',
                    corner === 'sw' && '-bottom-2 -left-2 cursor-nesw-resize',
                    corner === 'se' && '-bottom-2 -right-2 cursor-nwse-resize',
                  )}
                  data-testid={`editor-crop-${corner}`}
                />
              ))}
            </div>
          ) : null}
        </div>
      </div>
      <Tabs value={tab} onValueChange={setTab} className="border-t border-white/15 px-4 pb-4 pt-2">
        <TabsList className="mx-auto">
          <TabsTrigger value="crop">{t('editor.crop')}</TabsTrigger>
          <TabsTrigger value="transform">{t('editor.transform')}</TabsTrigger>
          <TabsTrigger value="colours">{t('editor.colours')}</TabsTrigger>
        </TabsList>
        <TabsContent value="crop" className="flex flex-wrap justify-center gap-2 pt-3">
          {RATIOS.map((r) => (
            <Button
              key={r.id}
              size="sm"
              variant={ratioId === r.id ? 'secondary' : 'ghost'}
              className={ratioId === r.id ? undefined : 'text-white hover:bg-white/15 hover:text-white'}
              onClick={() => {
                setRatioId(r.id)
                if (!size) return
                const turned = turnedSize(size.width, size.height, edit.rotation)
                setEdit((now) => ({ ...now, crop: r.ratio ? cropToRatio(turned.width, turned.height, r.ratio) : WHOLE }))
              }}
              data-testid={`editor-ratio-${r.id}`}
            >
              {r.id === 'free' ? t('editor.free') : r.id}
            </Button>
          ))}
        </TabsContent>
        <TabsContent value="transform" className="flex flex-wrap justify-center gap-2 pt-3">
          {(
            [
              ['rotateLeft', RotateCcw, () => setEdit((e) => rotate(e, 270))],
              ['rotateRight', RotateCw, () => setEdit((e) => rotate(e, 90))],
              ['flipH', FlipHorizontal2, () => setEdit((e) => flip(e, 'h'))],
              ['flipV', FlipVertical2, () => setEdit((e) => flip(e, 'v'))],
            ] as const
          ).map(([id, Icon, act]) => (
            <Button key={id} size="sm" variant="ghost" className="text-white hover:bg-white/15 hover:text-white" onClick={act} data-testid={`editor-${id}`}>
              <Icon className="size-4" /> {t(`editor.${id}`)}
            </Button>
          ))}
        </TabsContent>
        <TabsContent value="colours" className="mx-auto grid max-w-md gap-3 pt-3">
          {(
            [
              ['brightness', 0, 200],
              ['contrast', 0, 200],
              ['saturation', 0, 200],
              ['blur', 0, 10],
            ] as const
          ).map(([key, min, max]) => (
            <label key={key} className="grid grid-cols-[7rem_1fr_3rem] items-center gap-3 text-sm">
              <span>{t(`editor.${key}`)}</span>
              <input
                type="range"
                min={min}
                max={max}
                value={edit.colours[key]}
                onChange={(e) => {
                  const value = Number(e.target.value)
                  setEdit((now) => ({ ...now, colours: { ...now.colours, [key]: value } }))
                }}
                data-testid={`editor-${key}`}
              />
              <span className="text-right tabular-nums text-white/70">{edit.colours[key]}</span>
            </label>
          ))}
          <div className="flex items-center gap-2 text-sm">
            <Checkbox id="editor-invert" checked={edit.colours.invert} onCheckedChange={(v) => setEdit((now) => ({ ...now, colours: { ...now.colours, invert: v === true } }))} data-testid="editor-invert" />
            <label htmlFor="editor-invert">{t('editor.invert')}</label>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  )
}
