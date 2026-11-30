import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useTrashFile } from '@kutup/drive-core/mutations'
import api from '@kutup/session/client'
import { useRequiredSession } from '@kutup/session/store'
import { Button } from '@kutup/ui/components/button'
import { Checkbox } from '@kutup/ui/components/checkbox'
import { ConfirmDestructive } from '@kutup/ui/components/confirm-destructive'
import { PageBody, PageHeader } from '@kutup/ui/components/page'
import { EmptyState } from '@kutup/ui/components/states'
import { formatBytes } from '@kutup/ui/lib/format'
import { addToAlbum, useAlbums } from '../albums/albums'
import { useLibraryContext } from '../library/libraryContext'
import { mayTrash } from '../timeline/mayTrash'
import { albumsToJoin, duplicateGroups } from './dedup'

/**
 * Duplicates already in the library (Ente's "Remove duplicates"): copies
 * with the same content, one kept per group, the others moved to the trash,
 * the kept one first put in every album of yours the others were in.
 */
export function DuplicatesPage() {
  const { t, i18n } = useTranslation()
  const session = useRequiredSession()
  const { photos } = useLibraryContext()
  const albums = useAlbums()
  const trash = useTrashFile()
  const groups = useMemo(() => duplicateGroups(photos, (p) => mayTrash(p, session.accountId)), [photos, session.accountId])
  const [skipped, setSkipped] = useState<Set<string>>(new Set())
  const [confirming, setConfirming] = useState(false)
  const [working, setWorking] = useState(false)
  const chosen = groups.filter((g) => !skipped.has(g.hash))
  const count = chosen.reduce((n, g) => n + g.remove.length, 0)
  const bytes = chosen.reduce((n, g) => n + g.remove.reduce((m, p) => m + p.file.size, 0), 0)
  // Your own albums' file ids (the server lists them in the clear).
  const own = (albums.data ?? []).filter((a) => a.owned && a.folder.source === 'owned')
  const members = useQuery({
    queryKey: ['photos', 'album-members', own.map((a) => a.id).join(',')],
    enabled: groups.length > 0 && !!albums.data,
    queryFn: async () =>
      new Map(
        await Promise.all(
          own.map(async (album) => {
            const { data } = await api.get<{ file: { id: string } }[]>(`/photos/albums/${album.id}/items`)
            return [album.id, new Set(data.map((item) => item.file.id))] as const
          }),
        ),
      ),
  })

  async function remove() {
    if (!members.data) return
    setWorking(true)
    let failed = 0
    for (const group of chosen) {
      try {
        for (const albumId of albumsToJoin(group, members.data)) {
          const album = own.find((a) => a.id === albumId)
          if (album) await addToAlbum(album, [group.keep])
        }
        for (const photo of group.remove) await trash.mutateAsync({ folder: photo.folder, file: photo.file })
      } catch {
        failed += 1
      }
    }
    setWorking(false)
    setConfirming(false)
    setSkipped(new Set())
    if (failed) toast.error(t('duplicates.someFailed', { count: failed }))
    else toast.success(t('duplicates.removed', { count }))
  }

  return (
    <PageBody className="px-4 py-6 md:px-8 md:py-8">
      <PageHeader
        title={t('duplicates.title')}
        description={t('duplicates.description')}
        actions={
          groups.length ? (
            <Button variant="destructive" disabled={!count || !members.data} onClick={() => setConfirming(true)} data-testid="duplicates-remove">
              {t('duplicates.remove', { count, size: formatBytes(bytes, i18n.language) })}
            </Button>
          ) : null
        }
      />
      {groups.length === 0 ? (
        <EmptyState title={t('duplicates.noneTitle')} description={t('duplicates.none')} />
      ) : (
        <ul className="space-y-2" data-testid="duplicates-groups">
          {groups.map((group) => (
            <li key={group.hash} className="flex items-start gap-3 rounded-md border p-3 text-sm" data-testid="duplicates-group">
              <Checkbox
                checked={!skipped.has(group.hash)}
                onCheckedChange={(on) =>
                  setSkipped((now) => {
                    const next = new Set(now)
                    if (on === true) next.delete(group.hash)
                    else next.add(group.hash)
                    return next
                  })
                }
                aria-label={t('duplicates.choose', { name: group.keep.file.name })}
                className="mt-0.5"
              />
              <div className="min-w-0 flex-1">
                <p className="truncate">
                  {t('duplicates.keep')} <span className="font-medium">{group.keep.file.name}</span>
                </p>
                <p className="truncate text-muted-foreground">
                  {t('duplicates.goes', { count: group.remove.length })} {group.remove.map((p) => p.file.name).join(', ')}
                </p>
              </div>
              <span className="shrink-0 text-muted-foreground">{formatBytes(group.keep.file.size, i18n.language)}</span>
            </li>
          ))}
        </ul>
      )}
      <ConfirmDestructive
        open={confirming}
        onOpenChange={setConfirming}
        title={t('duplicates.confirmTitle', { count })}
        description={t('duplicates.confirm')}
        submit={t('duplicates.confirmSubmit')}
        pending={working}
        errorFallback={t('duplicates.someFailed', { count: 1 })}
        onConfirm={() => void remove()}
      />
    </PageBody>
  )
}
