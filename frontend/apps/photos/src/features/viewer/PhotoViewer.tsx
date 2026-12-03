import { Aperture, Archive, ArchiveRestore, BookImage, ChevronLeft, ChevronRight, Copy, Download, Eye, EyeOff, Heart, ImageDown, Info, Keyboard, Maximize, Minimize, MoreVertical, Pause, Play, SlidersHorizontal, Trash2, X } from 'lucide-react'
import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useTrashFile } from '@kutup/drive-core/mutations'
import { readOriginal } from '@kutup/drive-core/original'
import { usePlayback } from '@kutup/drive-core/playback'
import { isRawName } from '@kutup/files/media/raw'
import { displayableImage } from '@kutup/files/thumbnails'
import { setShortcutsEnabled, shortcutsEnabled, useShortcutsEnabled } from '@kutup/session/shortcuts'
import { useRequiredSession } from '@kutup/session/store'
import { ShortcutsDialog } from '@kutup/ui/components/shortcuts-dialog'
import { ConfirmDestructive } from '@kutup/ui/components/confirm-destructive'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@kutup/ui/components/dropdown-menu'
import { Button } from '@kutup/ui/components/button'
import { Spinner } from '@kutup/ui/components/states'
import { cn } from '@kutup/ui/lib/cn'
import { formatTaken } from '../library/format'
import { ZoomStage } from './ZoomStage'
import { ImageEditor } from '../editor/ImageEditor'
import { AddToAlbumDialog } from '../albums/AddToAlbumDialog'
import { useSaveToLibrary } from '../library/saveToLibrary'
import { canCopyImages, copyAsPng } from './copyPng'
import { mayWrite } from '../library/catchUp'
import { filesOf, type Photo } from '../library/library'
import { useLibraryContext } from '../library/libraryContext'
import type { MarkKind } from '../library/marks'
import { mayTrash } from '../timeline/mayTrash'
import { useThumbnail } from '../timeline/useThumbnail'
import { downloadPhoto } from '../timeline/downloads'
import { EditDetailsDialog } from './EditDetailsDialog'
import { InfoPanel } from './InfoPanel'

/** Originals up to this size open in the viewer; larger ones show their large thumbnail. */
const MAX_IMAGE_BYTES = 50 * 1024 * 1024
/** Kinds every browser draws; others (HEIC, RAW, TIFF) are tried and may fall back. */
const INFO_KEY = 'kutup.photos.info'

// The last few originals, decrypted, for going back and forth. A download
// is shared by whoever wants it and stopped only once nobody has wanted it
// for a moment (a remount, as in development, keeps it going).
interface Loading {
  url: Promise<string>
  controller: AbortController
  users: number
  settled: boolean
  progress: Set<(read: number) => void>
}
const originals = new Map<string, Loading>()

function acquireOriginal(photo: Photo, onProgress: (read: number) => void): { url: Promise<string>; release: () => void } {
  const key = `${photo.id}:${photo.file.contentKeyGeneration}`
  let entry = originals.get(key)
  if (!entry) {
    const controller = new AbortController()
    const progress = new Set<(read: number) => void>()
    const created: Loading = {
      controller,
      users: 0,
      settled: false,
      progress,
      url: readOriginal(photo.folder, photo.file, controller.signal, (read) => progress.forEach((p) => p(read))).then((blob) =>
        URL.createObjectURL(blob),
      ),
    }
    created.url.then(
      () => {
        created.settled = true
      },
      () => {
        created.settled = true
        if (originals.get(key) === created) originals.delete(key)
      },
    )
    originals.set(key, created)
    entry = created
    while (originals.size > 4) {
      const [oldest, old] = originals.entries().next().value as [string, Loading]
      if (old.users > 0) break
      originals.delete(oldest)
      old.controller.abort()
      void old.url.then((u) => URL.revokeObjectURL(u)).catch(() => {})
    }
  }
  const held = entry
  held.users++
  held.progress.add(onProgress)
  return {
    url: held.url,
    release: () => {
      held.users--
      held.progress.delete(onProgress)
      setTimeout(() => {
        if (held.users === 0 && !held.settled) {
          held.controller.abort()
          if (originals.get(key) === held) originals.delete(key)
        }
      }, 0)
    },
  }
}

function readStoredInfo(): boolean {
  try {
    return localStorage.getItem(INFO_KEY) === '1'
  } catch {
    return false
  }
}

type Original = { state: 'loading'; read: number } | { state: 'ready'; url: string } | { state: 'unavailable' } | { state: 'failed' }

/** Open a picture's original (or not, when it is too large or cannot be drawn). Videos stream instead (`usePlayback`). */
function useOriginal(photo: Photo): Original {
  const tooLarge = photo.kind === 'video' || photo.file.size > MAX_IMAGE_BYTES
  const [original, setOriginal] = useState<Original>(tooLarge ? { state: 'unavailable' } : { state: 'loading', read: 0 })
  useEffect(() => {
    if (tooLarge) {
      setOriginal({ state: 'unavailable' })
      return
    }
    let alive = true
    setOriginal({ state: 'loading', read: 0 })
    const { url, release } = acquireOriginal(photo, (read) => alive && setOriginal({ state: 'loading', read }))
    url.then(
      (u) => alive && setOriginal({ state: 'ready', url: u }),
      () => alive && setOriginal({ state: 'failed' }),
    )
    return () => {
      alive = false
      release()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [photo.id, tooLarge])
  return original
}

/**
 * A live photo's motion: played once over the still when its button is
 * pressed (again to stop). Downloaded on first use.
 */
function LivePlayer({ video }: { video: Photo }) {
  const { t } = useTranslation()
  const [playing, setPlaying] = useState(false)
  const [url, setUrl] = useState<string | null>(null)
  const held = useRef<(() => void) | null>(null)
  useEffect(() => {
    if (!playing || url) return
    let alive = true
    const { url: loading, release } = acquireOriginal(video, () => {})
    held.current = release
    loading.then(
      (u) => alive && setUrl(u),
      () => alive && setPlaying(false),
    )
    return () => {
      alive = false
    }
  }, [playing, url, video])
  useEffect(() => () => held.current?.(), [])
  return (
    <>
      {playing && url ? (
        <video
          src={url}
          autoPlay
          muted
          playsInline
          onEnded={() => setPlaying(false)}
          // Over the still, the same size as it.
          className="absolute inset-0 z-[1] size-full bg-black object-contain"
          aria-label={t('viewer.livePlaying')}
        />
      ) : null}
      <button
        type="button"
        aria-pressed={playing}
        onClick={() => setPlaying((v) => !v)}
        className="absolute left-3 top-3 z-10 flex items-center gap-1.5 rounded-full bg-black/55 px-2.5 py-1 text-xs font-semibold uppercase tracking-wide text-white hover:bg-black/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white"
      >
        <Aperture className="size-3.5" aria-hidden />
        {playing && !url ? t('viewer.liveLoading') : t('viewer.live')}
      </button>
    </>
  )
}

function Picture({ photo }: { photo: Photo }) {
  const { t } = useTranslation()
  const small = useThumbnail(photo.file, 'sm', photo.folder)
  const large = useThumbnail(photo.file, 'lg', photo.folder)
  const original = useOriginal(photo)
  // Videos stream (docs/plans/drive-block-format.md §4): a seek fetches one block.
  const playback = usePlayback(photo.folder, photo.file, photo.kind === 'video')
  const raw = isRawName(photo.file.name ?? '')
  // RAW never draws; HEIC draws in Safari only. Either is converted here.
  const [undrawable, setUndrawable] = useState(raw)
  const [converted, setConverted] = useState<string | null>(null)
  const [unplayable, setUnplayable] = useState(false)
  useEffect(() => {
    setUndrawable(raw)
    setConverted(null)
    setUnplayable(false)
  }, [photo.id, raw])
  // A stream that failed before it played is replaced by a whole download: try that.
  const playing = playback.kind === 'ready' ? playback.src : null
  useEffect(() => setUnplayable(false), [playing])
  useEffect(() => {
    if (photo.kind !== 'image' || !undrawable || original.state !== 'ready') return
    let alive = true
    let made: string | null = null
    void fetch(original.url)
      .then((r) => r.blob())
      .then((blob) => displayableImage(new File([blob], photo.file.name ?? 'photo', { type: photo.file.mimeType })))
      .then((jpeg) => {
        if (!jpeg || !alive) return
        made = URL.createObjectURL(jpeg)
        setConverted(made)
      })
      .catch(() => {})
    return () => {
      alive = false
      if (made) URL.revokeObjectURL(made)
    }
  }, [photo.id, photo.kind, photo.file.name, photo.file.mimeType, undrawable, original])
  const preview = large ?? small

  if (photo.kind === 'video') {
    if (playback.kind === 'ready' && !unplayable) {
      return (
        <video
          key={photo.id}
          src={playback.src}
          controls
          autoPlay
          playsInline
          onError={() => setUnplayable(true)}
          className="max-h-full max-w-full"
          aria-label={photo.file.name ?? ''}
        />
      )
    }
    return (
      <div className="relative flex max-h-full max-w-full items-center justify-center">
        {preview ? <img src={preview} alt="" className="max-h-[85svh] max-w-full object-contain opacity-60" /> : null}
        <div className="absolute flex flex-col items-center gap-2 rounded-lg bg-black/60 px-4 py-3 text-sm">
          {playback.kind === 'loading' ? (
            <>
              <Spinner label={t('viewer.loadingVideo')} className="text-white" />
              {playback.read > 0 ? <span className="tabular-nums">{Math.round((playback.read / Math.max(1, photo.file.size)) * 100)}%</span> : null}
            </>
          ) : playback.kind === 'tooLarge' ? (
            <span>{t('viewer.videoTooLarge')}</span>
          ) : playback.kind === 'busy' ? (
            <span>{t('viewer.tooManyStreams')}</span>
          ) : unplayable ? (
            <span>{t('viewer.cannotPlay')}</span>
          ) : (
            <span>{t('viewer.failed')}</span>
          )}
        </div>
      </div>
    )
  }

  const showOriginal = original.state === 'ready' && !undrawable
  const shown = converted ?? (showOriginal ? original.url : null)
  const converting = undrawable && original.state === 'ready' && !converted
  return (
    <div className="relative flex size-full items-center justify-center">
      {photo.live ? <LivePlayer video={photo.live} /> : null}
      <ZoomStage resetKey={photo.id}>
        {!shown && preview ? <img src={preview} alt="" className="max-h-full max-w-full object-contain" draggable={false} /> : null}
        {shown ? (
          <img
            key={`${photo.id}:${converted ? 'converted' : 'original'}`}
            src={shown}
            alt={photo.file.name ?? ''}
            draggable={false}
            onError={() => (converted ? setConverted(null) : setUndrawable(true))}
            className="max-h-full max-w-full object-contain"
            data-viewer-image
          />
        ) : null}
      </ZoomStage>
      {(original.state === 'loading' && !preview) || converting ? (
        <span className="absolute bottom-4 flex items-center gap-2 rounded-md bg-black/60 px-3 py-1.5 text-xs text-white/85">
          <Spinner label={converting ? t('viewer.converting') : t('viewer.loading')} className="text-white" />
          {converting ? t('viewer.converting') : null}
        </span>
      ) : null}
      {!converted && !converting && (undrawable || original.state === 'unavailable' || original.state === 'failed') ? (
        <p className="absolute bottom-4 rounded-md bg-black/60 px-3 py-1.5 text-xs text-white/85">
          {undrawable ? t('viewer.cannotDraw') : original.state === 'failed' ? t('viewer.failed') : t('viewer.showingPreview')}
        </p>
      ) : null}
    </div>
  )
}

interface Props {
  photos: readonly Photo[]
  index: number
  onNavigate: (photo: Photo) => void
  onClose: () => void
}

/** How long a slideshow shows each photo. */
const SLIDE_MS = 5000

/** A photo or video full screen: arrows, swipes and keys go between them; `i` shows its details. */
export function PhotoViewer({ photos, index, onNavigate, onClose }: Props) {
  const { t, i18n } = useTranslation()
  const photo = photos[index]
  const [info, setInfo] = useState(readStoredInfo)
  const root = useRef<HTMLDivElement>(null)
  const swipe = useRef<{ x: number; y: number } | null>(null)
  const prev = index > 0 ? photos[index - 1] : undefined
  const next = index < photos.length - 1 ? photos[index + 1] : undefined

  const session = useRequiredSession()
  const { marks } = useLibraryContext()
  const trash = useTrashFile()
  const [editing, setEditing] = useState(false)
  const [trashing, setTrashing] = useState(false)
  const favourite = marks.favourites.has(photo.id)
  const archived = marks.archived.has(photo.id)
  const hidden = marks.hidden.has(photo.id)
  /** The photo leaves this list: show the next one, or the one before, or close. */
  const leave = useCallback(() => {
    if (next) onNavigate(next)
    else if (prev) onNavigate(prev)
    else onClose()
  }, [next, prev, onNavigate, onClose])
  const markAndLeave = (kind: MarkKind, on: boolean) => {
    marks.set(kind, [photo.id], on).then(
      () => toast.success(t(kind === 'archived' ? (on ? 'selection.archived' : 'selection.unarchived') : on ? 'selection.hiddenDone' : 'selection.unhidden', { count: 1 })),
      () => toast.error(t('selection.markFailed')),
    )
    // Archiving or hiding takes it out of what is shown here.
    leave()
  }

  const toggleInfo = useCallback(() => {
    setInfo((v) => {
      try {
        localStorage.setItem(INFO_KEY, v ? '0' : '1')
      } catch {
        // Remembering is a convenience.
      }
      return !v
    })
  }, [])

  // Copy as PNG (Ente's): the full photo as drawn, once it is.
  const copyShown = async () => {
    const image = root.current?.querySelector<HTMLImageElement>('img[data-viewer-image]')
    try {
      if (!image) throw new Error('not shown yet')
      await copyAsPng(image)
      toast.success(t('viewer.copied'))
    } catch {
      toast.error(t('viewer.copyFailed'))
    }
  }
  // The viewer's keys, listed (`?`).
  const [shortcuts, setShortcuts] = useState(false)
  // A slideshow (Ente's mobile): the next photo every few seconds, until
  // the last, a key, or the button stops it.
  const [playing, setPlaying] = useState(false)
  useEffect(() => {
    if (!playing) return
    if (!next) {
      setPlaying(false)
      return
    }
    const timer = window.setTimeout(() => onNavigate(next), SLIDE_MS)
    return () => window.clearTimeout(timer)
  }, [playing, next, onNavigate])
  // Add to album from the viewer (Ente's), as the selection bar does: own photos only.
  const [adding, setAdding] = useState(false)
  const saveToLibrary = useSaveToLibrary()
  // The image editor (Ente's), over the photo as shown; it saves a copy.
  const [editingImage, setEditingImage] = useState<string | null>(null)
  const lettersOn = useShortcutsEnabled()

  // Full screen (Ente's): the viewer itself, `f` or the button; Escape leaves it first.
  const [full, setFull] = useState(false)
  useEffect(() => {
    const onChange = () => setFull(document.fullscreenElement === root.current)
    document.addEventListener('fullscreenchange', onChange)
    return () => document.removeEventListener('fullscreenchange', onChange)
  }, [])
  const toggleFull = useCallback(() => {
    if (document.fullscreenElement) void document.exitFullscreen().catch(() => undefined)
    else void root.current?.requestFullscreen().catch(() => undefined)
  }, [])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return
      // A dialog over the viewer (the shortcuts, a confirmation) takes its own keys.
      if (document.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]')) return
      // In full screen the browser takes Escape to leave it; the viewer stays.
      if (e.key === 'Escape' && document.fullscreenElement) return
      // Letters are shortcuts, off with the account's switch; arrows and Escape always work.
      const letters = shortcutsEnabled()
      // Any key but the full-screen one ends a slideshow; Space starts or stops it.
      if (e.key === ' ' && letters) {
        e.preventDefault()
        setPlaying((on) => !on)
        return
      }
      if (e.key !== 'f') setPlaying(false)
      if (e.key === 'f' && letters) toggleFull()
      else if (e.key === '?' && letters) setShortcuts(true)
      else if (e.key === 'Escape') onClose()
      else if (e.key === 'ArrowLeft' && prev) onNavigate(prev)
      else if (e.key === 'ArrowRight' && next) onNavigate(next)
      else if (e.key === 'i' && letters) toggleInfo()
      else return
      e.preventDefault()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [prev, next, onNavigate, onClose, toggleInfo, toggleFull])

  // The page behind stays where it was.
  useEffect(() => {
    const previous = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    root.current?.focus()
    return () => {
      document.body.style.overflow = previous
    }
  }, [])

  const taken = formatTaken(photo, i18n.language)
  return (
    <div
      ref={root}
      role="dialog"
      aria-modal="true"
      aria-label={photo.file.name ?? ''}
      tabIndex={-1}
      className="fixed inset-0 z-50 flex bg-black text-white focus:outline-none"
    >
      <div
        className="relative flex min-w-0 flex-1 items-center justify-center"
        onPointerDown={(e) => {
          if (e.pointerType !== 'mouse') swipe.current = { x: e.clientX, y: e.clientY }
        }}
        onPointerUp={(e) => {
          const start = swipe.current
          swipe.current = null
          if (!start) return
          const dx = e.clientX - start.x
          if (Math.abs(dx) > 60 && Math.abs(dx) > Math.abs(e.clientY - start.y) * 1.5) {
            if (dx < 0 && next) onNavigate(next)
            if (dx > 0 && prev) onNavigate(prev)
          }
        }}
      >
        <div className="absolute inset-x-0 top-0 z-10 flex items-center gap-2 bg-gradient-to-b from-black/70 to-transparent px-2 py-2 sm:px-4">
          <Button variant="ghost" size="icon" className="text-white hover:bg-white/15 hover:text-white" aria-label={t('common.close')} onClick={onClose}>
            <X />
          </Button>
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm font-medium">{photo.dated ? taken.date : (photo.file.name ?? '')}</p>
            <p className="truncate text-xs text-white/70">{photo.dated ? `${taken.time}${taken.zone ? ` · ${taken.zone}` : ''}` : t('viewer.dateUnknown')}</p>
          </div>
          <Button
            variant="ghost"
            size="icon"
            className="text-white hover:bg-white/15 hover:text-white"
            aria-label={favourite ? t('viewer.unfavourite') : t('viewer.favourite')}
            aria-pressed={favourite}
            onClick={() => void marks.set('favourites', [photo.id], !favourite).catch(() => toast.error(t('selection.markFailed')))}
          >
            <Heart className={favourite ? 'fill-current' : undefined} />
          </Button>
          {photos.length > 1 ? (
            <Button
              variant="ghost"
              size="icon"
              className="text-white hover:bg-white/15 hover:text-white"
              aria-label={playing ? t('viewer.stopSlideshow') : t('viewer.slideshow')}
              aria-pressed={playing}
              onClick={() => setPlaying((on) => !on)}
              data-testid="viewer-slideshow"
            >
              {playing ? <Pause /> : <Play />}
            </Button>
          ) : null}
          {document.fullscreenEnabled ? (
            <Button
              variant="ghost"
              size="icon"
              className="text-white hover:bg-white/15 hover:text-white"
              aria-label={full ? t('viewer.exitFullScreen') : t('viewer.fullScreen')}
              aria-pressed={full}
              onClick={toggleFull}
              data-testid="viewer-full-screen"
            >
              {full ? <Minimize /> : <Maximize />}
            </Button>
          ) : null}
          <Button
            variant="ghost"
            size="icon"
            className="text-white hover:bg-white/15 hover:text-white"
            aria-label={t('viewer.download')}
            onClick={() =>
              void downloadPhoto(photo).catch((error: unknown) => {
                if (!(error instanceof DOMException && error.name === 'AbortError')) toast.error(t('selection.downloadFailed'))
              })
            }
          >
            <Download />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className={cn('text-white hover:bg-white/15 hover:text-white', info && 'bg-white/15')}
            aria-label={t('viewer.info')}
            aria-pressed={info}
            onClick={toggleInfo}
          >
            <Info />
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" className="text-white hover:bg-white/15 hover:text-white" aria-label={t('selection.more')}>
                <MoreVertical />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {photo.kind === 'image' ? (
                <DropdownMenuItem
                  onSelect={() => {
                    const image = root.current?.querySelector<HTMLImageElement>('img[data-viewer-image]')
                    if (image?.complete && image.naturalWidth) setEditingImage(image.src)
                    else toast.error(t('editor.loadFailed'))
                  }}
                  data-testid="viewer-edit"
                >
                  <SlidersHorizontal />
                  {t('editor.open')}
                </DropdownMenuItem>
              ) : null}
              {canCopyImages() && photo.kind === 'image' ? (
                <DropdownMenuItem onSelect={() => void copyShown()} data-testid="viewer-copy-png">
                  <Copy />
                  {t('viewer.copyPng')}
                </DropdownMenuItem>
              ) : null}
              {photo.folder.source === 'owned' ? (
                <DropdownMenuItem onSelect={() => setAdding(true)} data-testid="viewer-add-to-album">
                  <BookImage />
                  {t('albums.addTo')}
                </DropdownMenuItem>
              ) : (
                <DropdownMenuItem onSelect={() => void saveToLibrary([photo])} data-testid="viewer-save-to-library">
                  <ImageDown />
                  {t('saveToLibrary.action', { count: 1 })}
                </DropdownMenuItem>
              )}
              <DropdownMenuItem onSelect={() => setShortcuts(true)}>
                <Keyboard />
                {t('viewer.shortcuts')}
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => markAndLeave('archived', !archived)}>
                {archived ? <ArchiveRestore /> : <Archive />}
                {archived ? t('selection.unarchive') : t('selection.archive')}
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => markAndLeave('hidden', !hidden)}>
                {hidden ? <Eye /> : <EyeOff />}
                {hidden ? t('selection.unhide') : t('selection.hide')}
              </DropdownMenuItem>
              {mayTrash(photo, session.accountId) ? (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onSelect={() => setTrashing(true)}>
                    <Trash2 />
                    {t('selection.trash')}
                  </DropdownMenuItem>
                </>
              ) : null}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>

        <div className="flex size-full items-center justify-center px-2 pb-4 pt-16 sm:px-16">
          <Picture key={photo.id} photo={photo} />
        </div>

        {prev ? (
          <button
            type="button"
            aria-label={t('viewer.previous')}
            onClick={() => onNavigate(prev)}
            className="absolute left-2 top-1/2 hidden size-11 -translate-y-1/2 items-center justify-center rounded-full bg-black/40 text-white hover:bg-black/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white sm:flex"
          >
            <ChevronLeft />
          </button>
        ) : null}
        {next ? (
          <button
            type="button"
            aria-label={t('viewer.next')}
            onClick={() => onNavigate(next)}
            className="absolute right-2 top-1/2 hidden size-11 -translate-y-1/2 items-center justify-center rounded-full bg-black/40 text-white hover:bg-black/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white sm:flex"
          >
            <ChevronRight />
          </button>
        ) : null}
      </div>
      {info ? (
        <InfoPanel photo={photo} onClose={toggleInfo} onEdit={mayWrite(photo.folder, photo.file, session.accountId) ? () => setEditing(true) : undefined} />
      ) : null}
      <EditDetailsDialog photo={photo} open={editing} onClose={() => setEditing(false)} />
      <AddToAlbumDialog photos={[photo]} open={adding} onClose={() => setAdding(false)} onAdded={() => setAdding(false)} />
      {editingImage ? <ImageEditor photo={photo} source={editingImage} onClose={() => setEditingImage(null)} /> : null}
      <ShortcutsDialog
        open={shortcuts}
        onOpenChange={setShortcuts}
        enabled={lettersOn}
        onEnabledChange={setShortcutsEnabled}
        sections={[
          {
            name: t('viewer.keys.moving'),
            shortcuts: [
              { name: t('viewer.keys.previousNext'), keys: ['←', '→'] },
              { name: t('viewer.keys.close'), keys: ['Esc'] },
            ],
          },
          {
            name: t('viewer.keys.showing'),
            shortcuts: [
              { name: t('viewer.keys.info'), keys: ['I'] },
              { name: t('viewer.keys.fullScreen'), keys: ['F'] },
              { name: t('viewer.keys.slideshow'), keys: ['Space'] },
              { name: t('viewer.keys.zoom'), keys: ['+', '−', '0'] },
              { name: t('viewer.keys.help'), keys: ['?'] },
            ],
          },
        ]}
      />
      <ConfirmDestructive
        open={trashing}
        onOpenChange={setTrashing}
        title={t('selection.trashTitle', { count: 1 })}
        description={t('selection.trashDescription', { count: 1 })}
        submit={t('selection.trash')}
        pending={trash.isPending}
        errorFallback={t('selection.trashFailed', { count: 1 })}
        onConfirm={() => {
          // A live photo's video goes with its still.
          void (async () => {
            for (const part of filesOf(photo)) await trash.mutateAsync({ folder: part.folder, file: part.file })
          })().then(
            () => {
              setTrashing(false)
              leave()
              toast.success(t('selection.trashed', { count: 1 }))
            },
            () => toast.error(t('selection.trashFailed', { count: 1 })),
          )
        }}
      />
    </div>
  )
}
