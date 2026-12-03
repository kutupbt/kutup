import { Archive, ArchiveRestore, BookImage, CalendarClock, Download, Eye, EyeOff, Heart, ImageDown, ImageMinus, ImageUp, Share2, Trash2 } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { shareRole } from '@kutup/drive-core/fileShares'
import { useTrashFile } from '@kutup/drive-core/mutations'
import { FileShareDialog, type FileShareTarget } from '@kutup/drive-ui/FileShareDialog'
import { useRequiredSession } from '@kutup/session/store'
import { ConfirmDestructive } from '@kutup/ui/components/confirm-destructive'
import { AddToAlbumDialog } from '../albums/AddToAlbumDialog'
import { useRemoveFromAlbum, useSetAlbumCover, type Album } from '../albums/albums'
import { useLibraryContext } from '../library/libraryContext'
import { notYours, useSaveToLibrary } from '../library/saveToLibrary'
import type { MarkKind } from '../library/marks'
import { filesOf, type Photo } from '../library/library'
import { downloadPhoto, downloadPhotosZip, FsaRequiredError } from './downloads'
import { mayTrash } from './mayTrash'
import { mayWrite } from '../library/catchUp'
import { FixDetailsDialog } from '../viewer/FixDetailsDialog'

/** One thing to do with photos, as the selection bar and the right-click menu show it. */
export interface PhotoAction {
  id: string
  label: string
  icon: ReactNode
  onSelect: () => void
  disabled?: boolean
  /** A button of its own in the selection bar (the others are under "More"). */
  quick?: boolean
  /** A toggle that is on (favourite). */
  pressed?: boolean
  /** A line before it in a menu. */
  separated?: boolean
  testId?: string
}

/**
 * What can be done with `photos`: download, favourite, share one, fix
 * details, albums, archive, hide, move to trash. One list for the selection
 * bar and the right-click menu; `dialogs` must be rendered once beside
 * whichever shows it. `onClear` is called when the photos leave the page or
 * the work is done.
 */
export function useSelectionActions(photos: Photo[], album: Album | undefined, onClear: () => void): { actions: PhotoAction[]; dialogs: ReactNode } {
  const { t } = useTranslation()
  const session = useRequiredSession()
  const trash = useTrashFile()
  const [confirming, setConfirming] = useState(false)
  const [sharing, setSharing] = useState<FileShareTarget | null>(null)
  const [downloading, setDownloading] = useState(false)
  const [adding, setAdding] = useState(false)
  // Fix the date and place of many at once: those this account may change.
  const [fixing, setFixing] = useState(false)
  const writable = photos.filter((p) => mayWrite(p.folder, p.file, session.accountId))
  const removeFromAlbum = useRemoveFromAlbum()
  const setCover = useSetAlbumCover()
  // Someone else's photos (in their album shared with you): saved as your own.
  const saveToLibrary = useSaveToLibrary()
  const theirs = notYours(photos)
  // Only your own photos go in albums (others' are theirs to share).
  const own = photos.filter((p) => p.folder.source === 'owned')
  // In an album: its owner takes out any photo, a member those they put in.
  const removable = album ? photos.filter((p) => album.owned || p.addedBy === session.accountId) : []
  const trashablePhotos = photos.filter((p) => mayTrash(p, session.accountId))
  // A live photo's video goes with its still.
  const trashable = trashablePhotos.flatMap(filesOf)
  const only = photos.length === 1 ? photos[0] : null
  const role = only ? shareRole(only.folder, only.file) : null
  const { marks } = useLibraryContext()
  const ids = photos.map((p) => p.id)
  // A mark goes on unless every selected photo has it already.
  const allHave = (set: ReadonlySet<string>) => ids.every((id) => set.has(id))
  const allFavourite = allHave(marks.favourites)
  const allArchived = allHave(marks.archived)
  const allHidden = allHave(marks.hidden)

  function mark(kind: MarkKind, on: boolean, done: string) {
    marks.set(kind, ids, on).then(
      () => {
        toast.success(t(done, { count: ids.length }))
        // Archiving or hiding takes them off this page: nothing is left selected.
        if (kind !== 'favourites') onClear()
      },
      () => toast.error(t('selection.markFailed')),
    )
  }

  async function download() {
    setDownloading(true)
    try {
      if (only) await downloadPhoto(only)
      else {
        const id = toast.loading(t('selection.zipping', { done: 0, count: photos.length }))
        try {
          await downloadPhotosZip(photos.flatMap(filesOf), t('selection.archiveName'), (done, total) =>
            toast.loading(t('selection.zipping', { done, count: total }), { id }),
          )
          toast.dismiss(id)
        } catch (error) {
          toast.dismiss(id)
          throw error
        }
      }
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') return
      toast.error(error instanceof FsaRequiredError ? t('selection.tooLargeForBrowser') : t('selection.downloadFailed'))
    } finally {
      setDownloading(false)
    }
  }

  async function moveToTrash() {
    let failed = 0
    for (const photo of trashable) {
      try {
        await trash.mutateAsync({ folder: photo.folder, file: photo.file })
      } catch {
        failed++
      }
    }
    setConfirming(false)
    onClear()
    if (failed > 0) toast.error(t('selection.trashFailed', { count: failed }))
    else toast.success(t('selection.trashed', { count: trashablePhotos.length }))
  }

  const actions: PhotoAction[] = [
    {
      id: 'favourite',
      label: allFavourite ? t('selection.unfavourite') : t('selection.favourite'),
      icon: <Heart className={allFavourite ? 'fill-current' : undefined} />,
      onSelect: () => mark('favourites', !allFavourite, allFavourite ? 'selection.unfavourited' : 'selection.favourited'),
      quick: true,
      pressed: allFavourite,
    },
    { id: 'download', label: t('selection.download'), icon: <Download />, onSelect: () => void download(), disabled: downloading, quick: true },
  ]
  if (only && role) {
    actions.push({ id: 'share', label: t('selection.share'), icon: <Share2 />, onSelect: () => setSharing({ folder: only.folder, file: only.file, role }), quick: true })
  }
  if (writable.length > 0) actions.push({ id: 'fix', label: t('fix.open'), icon: <CalendarClock />, onSelect: () => setFixing(true), testId: 'selection-fix' })
  if (own.length > 0) actions.push({ id: 'addTo', label: t('albums.addTo'), icon: <BookImage />, onSelect: () => setAdding(true) })
  if (album?.owned && only && album.record?.coverFileId !== only.id) {
    actions.push({
      id: 'cover',
      label: t('albums.setCover'),
      icon: <ImageUp />,
      testId: 'album-set-cover',
      onSelect: () =>
        setCover.mutate(
          { album, photo: only },
          {
            onSuccess: () => {
              toast.success(t('albums.coverSet'))
              onClear()
            },
            onError: () => toast.error(t('albums.failed')),
          },
        ),
    })
  }
  if (album && removable.length > 0) {
    actions.push({
      id: 'removeFrom',
      label: t('albums.removeFrom'),
      icon: <ImageMinus />,
      onSelect: () =>
        removeFromAlbum.mutate(
          { album, photos: removable },
          {
            onSuccess: () => {
              toast.success(t('albums.removed', { count: removable.length }))
              onClear()
            },
            onError: () => toast.error(t('albums.failed')),
          },
        ),
    })
  }
  if (theirs.length > 0) {
    actions.push({
      id: 'save',
      label: t('saveToLibrary.action', { count: theirs.length }),
      icon: <ImageDown />,
      testId: 'selection-save-to-library',
      onSelect: () => {
        void saveToLibrary(theirs)
        onClear()
      },
    })
  }
  actions.push(
    {
      id: 'archive',
      label: allArchived ? t('selection.unarchive') : t('selection.archive'),
      icon: allArchived ? <ArchiveRestore /> : <Archive />,
      onSelect: () => mark('archived', !allArchived, allArchived ? 'selection.unarchived' : 'selection.archived'),
      separated: true,
    },
    {
      id: 'hide',
      label: allHidden ? t('selection.unhide') : t('selection.hide'),
      icon: allHidden ? <Eye /> : <EyeOff />,
      onSelect: () => mark('hidden', !allHidden, allHidden ? 'selection.unhidden' : 'selection.hiddenDone'),
    },
  )
  if (trashablePhotos.length > 0) {
    actions.push({ id: 'trash', label: t('selection.trash'), icon: <Trash2 />, onSelect: () => setConfirming(true), separated: true })
  }

  const dialogs = (
    <>
    <ConfirmDestructive
      open={confirming}
      onOpenChange={setConfirming}
      title={t('selection.trashTitle', { count: trashablePhotos.length })}
      description={t('selection.trashDescription', { count: trashablePhotos.length })}
      warning={photos.some((p) => !mayTrash(p, session.accountId)) ? t('selection.trashSome', { count: photos.filter((p) => !mayTrash(p, session.accountId)).length }) : undefined}
      warningVariant="warn"
      submit={t('selection.trash')}
      pending={trash.isPending}
      errorFallback={t('selection.trashFailed', { count: trashablePhotos.length })}
      onConfirm={() => void moveToTrash()}
    />
    <FileShareDialog target={sharing} onClose={() => setSharing(null)} />
    <AddToAlbumDialog photos={own} open={adding} onClose={() => setAdding(false)} onAdded={onClear} />
    <FixDetailsDialog
      photos={writable}
      open={fixing}
      onClose={() => setFixing(false)}
      onDone={() => {
        setFixing(false)
        onClear()
      }}
    />
    </>
  )
  return { actions, dialogs }
}
