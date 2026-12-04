import { Film, ImageIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useTrashFile } from '@kutup/drive-core/mutations'
import { Button } from '@kutup/ui/components/button'
import { Checkbox } from '@kutup/ui/components/checkbox'
import { ConfirmDestructive } from '@kutup/ui/components/confirm-destructive'
import { PageBody, PageHeader } from '@kutup/ui/components/page'
import { EmptyState } from '@kutup/ui/components/states'
import { formatBytes } from '@kutup/ui/lib/format'
import { cn } from '@kutup/ui/lib/cn'
import { formatTaken } from '../library/format'
import { filesOf, type Photo } from '../library/library'
import { useLibraryContext } from '../library/libraryContext'
import { useThumbnail } from '../timeline/useThumbnail'
import { largeItems, type LargeFilter } from './largeFiles'

/** How many rows show at first, and how many more each "Show more" adds. */
const PAGE = 100
const FILTERS: LargeFilter[] = ['all', 'photos', 'videos']

function Thumb({ photo }: { photo: Photo }) {
  const url = useThumbnail(photo.file, 'sm', photo.folder)
  return (
    <div className="flex size-12 shrink-0 items-center justify-center overflow-hidden rounded bg-muted">
      {url ? (
        <img src={url} alt="" className="size-full object-cover" draggable={false} />
      ) : photo.kind === 'video' ? (
        <Film className="size-5 text-muted-foreground" aria-hidden />
      ) : (
        <ImageIcon className="size-5 text-muted-foreground" aria-hidden />
      )}
    </div>
  )
}

/**
 * Large files (Ente's): the photos and videos in your own storage, biggest
 * first, to free space by moving some to the trash. Restored from the trash
 * like any other; the space comes back when the trash is emptied.
 */
export function LargeFilesPage() {
  const { t, i18n } = useTranslation()
  const { photos } = useLibraryContext()
  const trash = useTrashFile()
  const [filter, setFilter] = useState<LargeFilter>('all')
  const [shown, setShown] = useState(PAGE)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [confirming, setConfirming] = useState(false)
  const [working, setWorking] = useState(false)
  const items = useMemo(() => largeItems(photos, filter), [photos, filter])
  // Photos that went away (trashed here or elsewhere) leave the selection.
  const chosen = items.filter((i) => selected.has(i.photo.id))
  const bytes = chosen.reduce((n, i) => n + i.size, 0)
  const allChosen = items.length > 0 && chosen.length === items.length

  function toggle(id: string, on: boolean) {
    setSelected((now) => {
      const next = new Set(now)
      if (on) next.add(id)
      else next.delete(id)
      return next
    })
  }

  async function remove() {
    setWorking(true)
    let failed = 0
    for (const { photo } of chosen) {
      try {
        for (const part of filesOf(photo)) await trash.mutateAsync({ folder: part.folder, file: part.file })
      } catch {
        failed += 1
      }
    }
    setWorking(false)
    setConfirming(false)
    setSelected(new Set())
    if (failed) toast.error(t('largeFiles.someFailed', { count: failed }))
    else toast.success(t('largeFiles.removed', { count: chosen.length, size: formatBytes(bytes, i18n.language) }))
  }

  return (
    <PageBody className="px-4 py-6 md:px-8 md:py-8">
      <PageHeader
        title={t('largeFiles.title')}
        description={t('largeFiles.description')}
        actions={
          <Button variant="destructive" disabled={!chosen.length} onClick={() => setConfirming(true)} data-testid="large-files-remove">
            {t('largeFiles.remove', { count: chosen.length, size: formatBytes(bytes, i18n.language) })}
          </Button>
        }
      />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="flex flex-wrap gap-2" role="group" aria-label={t('largeFiles.show')}>
          {FILTERS.map((id) => (
            <button
              key={id}
              type="button"
              aria-pressed={filter === id}
              onClick={() => {
                setFilter(id)
                setShown(PAGE)
              }}
              className={cn('rounded-full border px-3 py-1 text-sm', filter === id ? 'border-primary bg-primary text-primary-foreground' : 'hover:bg-accent')}
              data-testid={`large-files-${id}`}
            >
              {t(`largeFiles.filter.${id}`)}
            </button>
          ))}
        </div>
        {items.length ? (
          <Button
            variant="ghost"
            size="sm"
            className="ml-auto"
            onClick={() => setSelected(allChosen ? new Set() : new Set(items.map((i) => i.photo.id)))}
          >
            {allChosen ? t('largeFiles.selectNone') : t('largeFiles.selectAll', { count: items.length })}
          </Button>
        ) : null}
      </div>
      {items.length === 0 ? (
        <EmptyState title={t('largeFiles.noneTitle')} description={t('largeFiles.none')} />
      ) : (
        <>
          <ul className="divide-y rounded-md border" data-testid="large-files-list">
            {items.slice(0, shown).map(({ photo, size }) => (
              <li key={photo.id} className="flex items-center gap-3 p-2 text-sm" data-testid="large-files-item" data-name={photo.file.name ?? ''}>
                <Checkbox
                  checked={selected.has(photo.id)}
                  onCheckedChange={(on) => toggle(photo.id, on === true)}
                  aria-label={t('largeFiles.choose', { name: photo.file.name ?? '' })}
                />
                <Thumb photo={photo} />
                <div className="min-w-0 flex-1">
                  <p className="truncate font-medium">{photo.file.name}</p>
                  <p className="truncate text-muted-foreground">
                    {formatTaken(photo, i18n.language).date}
                    {photo.live ? ` · ${t('largeFiles.live')}` : ''}
                  </p>
                </div>
                <span className="shrink-0 tabular-nums text-muted-foreground">{formatBytes(size, i18n.language)}</span>
              </li>
            ))}
          </ul>
          {items.length > shown ? (
            <div className="mt-3 flex justify-center">
              <Button variant="outline" onClick={() => setShown((n) => n + PAGE)}>
                {t('largeFiles.more', { count: Math.min(PAGE, items.length - shown) })}
              </Button>
            </div>
          ) : null}
        </>
      )}
      <ConfirmDestructive
        open={confirming}
        onOpenChange={setConfirming}
        title={t('largeFiles.confirmTitle', { count: chosen.length })}
        description={t('largeFiles.confirm', { size: formatBytes(bytes, i18n.language) })}
        submit={t('largeFiles.confirmSubmit')}
        pending={working}
        errorFallback={t('largeFiles.someFailed', { count: 1 })}
        onConfirm={() => void remove()}
      />
    </PageBody>
  )
}
