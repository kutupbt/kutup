import { useState, type ReactNode } from 'react'
import { ContextMenu, ContextMenuContent, ContextMenuItem, ContextMenuSeparator, ContextMenuTrigger } from '@kutup/ui/components/context-menu'
import type { Album } from '../albums/albums'
import type { Photo } from '../library/library'
import { useSelectionActions } from './selectionActions'

/**
 * The right-click menu of the grid (Ente's): the selection's actions, for the
 * selection when the photo is in it, else for that photo alone. One menu for
 * the whole grid, as Drive's explorer has; anywhere but a photo keeps the
 * browser's own menu.
 */
export function PhotoContextMenu({
  photos,
  selected,
  album,
  onClear,
  children,
}: {
  photos: readonly Photo[]
  selected: ReadonlySet<string>
  album?: Album
  /** The selection is done with (the photos left the page, or the work is over). */
  onClear: () => void
  children: ReactNode
}) {
  const [target, setTarget] = useState<Photo[]>([])
  const fromSelection = target.length > 0 && target.every((p) => selected.has(p.id)) && target.length === selected.size
  const { actions, dialogs } = useSelectionActions(target, album, () => {
    if (fromSelection) onClear()
  })
  return (
    <>
      <ContextMenu>
        <ContextMenuTrigger
          asChild
          onContextMenu={(e) => {
            const tile = (e.target as HTMLElement).closest<HTMLElement>('[data-photo-id]')
            const photo = tile ? photos.find((p) => p.id === tile.dataset.photoId) : undefined
            if (!photo) {
              // Not on a photo: the browser's own menu.
              e.preventDefault()
              return
            }
            setTarget(selected.has(photo.id) ? photos.filter((p) => selected.has(p.id)) : [photo])
          }}
        >
          {children}
        </ContextMenuTrigger>
        <ContextMenuContent data-testid="photo-context-menu">
          {actions.map((a, i) => [
            a.separated && i > 0 ? <ContextMenuSeparator key={`${a.id}-line`} /> : null,
            <ContextMenuItem key={a.id} disabled={a.disabled} onSelect={a.onSelect}>
              {a.icon}
              {a.label}
            </ContextMenuItem>,
          ])}
        </ContextMenuContent>
      </ContextMenu>
      {dialogs}
    </>
  )
}
