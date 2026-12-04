import { ArrowDownUp, LogOut, MoreVertical, Pencil, Share2, Trash2, Upload } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { toast } from 'sonner'
import { Button } from '@kutup/ui/components/button'
import { ConfirmDestructive } from '@kutup/ui/components/confirm-destructive'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from '@kutup/ui/components/dropdown-menu'
import type { AlbumOrder } from '@kutup/crypto/album'
import { GridSkeleton } from '@kutup/ui/components/skeleton'
import { EmptyState } from '@kutup/ui/components/states'
import { useLibraryContext } from '../library/libraryContext'
import { PhotoGrid } from '../timeline/PhotoGrid'
import { NameAlbumDialog } from './NameAlbumDialog'
import { ShareAlbumDialog } from './ShareAlbumDialog'
import {
  AlbumGone,
  useAddToAlbum,
  useAlbumItems,
  useAlbums,
  useDeleteAlbum,
  useLeaveAlbum,
  useRenameAlbum,
  useSetAlbumOrder,
} from './albums'
import { inAlbumOrder } from './order'

const ORDERS: { order: AlbumOrder; label: string }[] = [
  { order: 'newest', label: 'albums.orderNewest' },
  { order: 'oldest', label: 'albums.orderOldest' },
  { order: 'added', label: 'albums.orderAdded' },
]

/** One album: its photos in the order its owner chose (newest first until then). */
export function AlbumPage() {
  const { t } = useTranslation()
  const { id } = useParams()
  const navigate = useNavigate()
  const { index, photos: library, marks, upload, preferences } = useLibraryContext()
  const albums = useAlbums()
  const album = albums.data?.find((a) => a.id === id)
  const items = useAlbumItems(album, index, library)
  const rename = useRenameAlbum()
  const remove = useDeleteAlbum()
  const leave = useLeaveAlbum()
  const setOrder = useSetAlbumOrder()
  const [renaming, setRenaming] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [sharing, setSharing] = useState(false)
  const [leaving, setLeaving] = useState(false)
  // Upload into this album (Ente's): into the library, then here once the
  // library lists them all (those it had already go in too).
  const picker = useRef<HTMLInputElement>(null)
  const addToAlbum = useAddToAlbum()
  const [pending, setPending] = useState<{ albumId: string; ids: string[] } | null>(null)
  useEffect(() => {
    if (!pending || !album || pending.albumId !== album.id) return
    const found = pending.ids.map((fileId) => library.find((p) => p.id === fileId))
    if (found.some((p) => !p)) return
    setPending(null)
    if (!found.length) return
    addToAlbum.mutate(
      { album, photos: found as NonNullable<(typeof found)[number]>[] },
      { onSuccess: () => toast.success(t('albums.uploadedInto', { count: found.length, name: album.name })), onError: () => toast.error(t('albums.failed')) },
    )
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs as the library fills
  }, [pending, library, album])

  if (albums.isPending || (album && items.isPending)) return <GridSkeleton label={t('albums.loading')} />
  if (!album) {
    return (
      <div className="px-4 py-6 md:px-8">
        <EmptyState
          title={t('albums.notFoundTitle')}
          description={t('albums.notFound')}
          action={
            <Button asChild variant="outline">
              <Link to="/albums">{t('albums.all')}</Link>
            </Button>
          }
        />
      </div>
    )
  }
  if (items.isError) {
    const gone = items.error instanceof AlbumGone
    return (
      <div className="px-4 py-6 md:px-8">
        <EmptyState
          title={gone ? t('albums.goneTitle', { name: album.name }) : t('albums.loadFailedTitle')}
          description={gone ? t('albums.gone', { owner: album.ownerAccount }) : t('albums.loadFailed')}
          action={
            gone ? (
              <Button
                variant="outline"
                loading={leave.isPending}
                onClick={() =>
                  leave.mutate(
                    { album },
                    { onSuccess: () => void navigate('/albums', { replace: true }), onError: () => toast.error(t('albums.failed')) },
                  )
                }
              >
                {t('albums.forget')}
              </Button>
            ) : (
              <Button variant="outline" onClick={() => void items.refetch()}>
                {t('albums.retry')}
              </Button>
            )
          }
        />
      </div>
    )
  }
  // Hidden photos stay out of sight here too.
  const order = album.record?.order ?? 'newest'
  const shown = inAlbumOrder((items.data ?? []).filter((p) => !marks.hidden.has(p.id)), order)
  return (
    <>
      <PhotoGrid
        photos={shown}
        title={album.ownerAccount ? t('albums.sharedTitle', { name: album.name, owner: album.ownerAccount }) : album.name}
        album={album}
        grouped={order !== 'added'}
        dropToUpload={false}
        empty={{ title: t('albums.emptyAlbumTitle'), description: t('albums.emptyAlbum') }}
        actions={
          <>
          {album.canAdd ? (
            <>
              <Button variant="outline" size="sm" disabled={!preferences} onClick={() => picker.current?.click()} data-testid="album-upload">
                <Upload className="size-4" /> {t('albums.upload')}
              </Button>
              <input
                ref={picker}
                type="file"
                multiple
                accept="image/*,video/*,.heic,.heif,.dng,.cr2,.cr3,.nef,.arw,.raf,.orf,.rw2"
                className="sr-only"
                tabIndex={-1}
                aria-hidden
                onChange={(e) => {
                  const files = [...(e.target.files ?? [])]
                  e.target.value = ''
                  if (files.length) void upload(files, (ids) => setPending({ albumId: album.id, ids }))
                }}
              />
            </>
          ) : null}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" aria-label={t('albums.menu')}>
                <MoreVertical />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {album.owned ? (
                <>
                  <DropdownMenuItem onSelect={() => setSharing(true)}>
                    <Share2 /> {t('albums.share')}
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => setRenaming(true)}>
                    <Pencil /> {t('albums.rename')}
                  </DropdownMenuItem>
                  <DropdownMenuSub>
                    <DropdownMenuSubTrigger data-testid="album-order">
                      <ArrowDownUp /> {t('albums.order')}
                    </DropdownMenuSubTrigger>
                    <DropdownMenuSubContent>
                      <DropdownMenuRadioGroup
                        value={order}
                        onValueChange={(value) =>
                          setOrder.mutate({ album, order: value as AlbumOrder }, { onError: () => toast.error(t('albums.failed')) })
                        }
                      >
                        {ORDERS.map((o) => (
                          <DropdownMenuRadioItem key={o.order} value={o.order}>
                            {t(o.label)}
                          </DropdownMenuRadioItem>
                        ))}
                      </DropdownMenuRadioGroup>
                    </DropdownMenuSubContent>
                  </DropdownMenuSub>
                  <DropdownMenuItem onSelect={() => setDeleting(true)}>
                    <Trash2 /> {t('albums.delete')}
                  </DropdownMenuItem>
                </>
              ) : (
                <DropdownMenuItem onSelect={() => setLeaving(true)}>
                  <LogOut /> {t('albums.leave')}
                </DropdownMenuItem>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
          </>
        }
      />
      {album.owned ? <ShareAlbumDialog album={album} open={sharing} onClose={() => setSharing(false)} /> : null}
      <ConfirmDestructive
        open={leaving}
        onOpenChange={setLeaving}
        title={t('albums.leaveTitle', { name: album.name })}
        description={album.folder.source === 'remote' ? t('albums.leaveRemoteDescription') : t('albums.leaveDescription')}
        submit={t('albums.leave')}
        pending={leave.isPending}
        errorFallback={t('albums.failed')}
        onConfirm={() =>
          leave.mutate(
            { album },
            {
              onSuccess: () => {
                setLeaving(false)
                void navigate('/albums', { replace: true })
              },
            },
          )
        }
      />
      <NameAlbumDialog
        open={renaming}
        title={t('albums.rename')}
        initial={album.name}
        pending={rename.isPending}
        onClose={() => setRenaming(false)}
        onSubmit={(name) => rename.mutate({ album, name }, { onSuccess: () => setRenaming(false), onError: () => toast.error(t('albums.failed')) })}
      />
      <ConfirmDestructive
        open={deleting}
        onOpenChange={setDeleting}
        title={t('albums.deleteTitle', { name: album.name })}
        description={t('albums.deleteDescription')}
        submit={t('albums.delete')}
        pending={remove.isPending}
        errorFallback={t('albums.failed')}
        onConfirm={() =>
          remove.mutate(
            { album },
            {
              onSuccess: () => {
                setDeleting(false)
                void navigate('/albums', { replace: true })
              },
            },
          )
        }
      />
    </>
  )
}
