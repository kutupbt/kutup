import { MoreHorizontal, X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@kutup/ui/components/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@kutup/ui/components/dropdown-menu'
import type { Album } from '../albums/albums'
import type { Photo } from '../library/library'
import { useSelectionActions } from './selectionActions'

/** What to do with the selected photos: download, share one, move to trash. */
export function SelectionBar({ photos, album, onClear }: { photos: Photo[]; album?: Album; onClear: () => void }) {
  const { t } = useTranslation()
  const { actions, dialogs } = useSelectionActions(photos, album, onClear)
  const quick = actions.filter((a) => a.quick)
  const more = actions.filter((a) => !a.quick)
  return (
    <div className="sticky top-14 z-20 flex items-center gap-2 border-b border-border bg-background/95 px-3 py-2 backdrop-blur-sm md:px-8">
      <Button variant="ghost" size="icon" aria-label={t('selection.clear')} onClick={onClear}>
        <X />
      </Button>
      <p className="min-w-0 flex-1 truncate text-sm font-medium">{t('selection.count', { count: photos.length })}</p>
      {quick.map((a) => (
        <Button key={a.id} variant="outline" size="sm" aria-pressed={a.pressed} disabled={a.disabled} onClick={a.onSelect}>
          {a.icon} <span className="hidden sm:inline">{a.label}</span>
        </Button>
      ))}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline" size="sm" aria-label={t('selection.more')}>
            <MoreHorizontal />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {more.map((a, i) => [
            a.separated && i > 0 ? <DropdownMenuSeparator key={`${a.id}-line`} /> : null,
            <DropdownMenuItem key={a.id} disabled={a.disabled} onSelect={a.onSelect} data-testid={a.testId}>
              {a.icon}
              {a.label}
            </DropdownMenuItem>,
          ])}
        </DropdownMenuContent>
      </DropdownMenu>
      {dialogs}
    </div>
  )
}
