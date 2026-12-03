import { Search } from 'lucide-react'
import { useMemo, useState, type FormEvent, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { cn } from '../lib/cn'
import { filterItems, type CommanderItem } from '../lib/commanderItems'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from './dialog'
import { Kbd } from './shortcuts-dialog'

/**
 * Quick actions (Proton's `Commander`, Meta+K): a filter field over the
 * app's actions, ↑ ↓ to choose, Enter to run one. The app binds the key.
 */
export function Commander({ open, onOpenChange, items }: { open: boolean; onOpenChange: (open: boolean) => void; items: readonly CommanderItem[] }) {
  const { t } = useTranslation()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const shown = useMemo(() => filterItems(items, query), [items, query])
  const close = () => {
    onOpenChange(false)
    setQuery('')
    setActive(0)
  }
  const run = (item: CommanderItem | undefined) => {
    if (!item) return
    close()
    item.action()
  }
  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (!shown.length) return
    if (event.key === 'ArrowDown') {
      event.preventDefault()
      setActive((index) => (index + 1) % shown.length)
    } else if (event.key === 'ArrowUp') {
      event.preventDefault()
      setActive((index) => (index - 1 + shown.length) % shown.length)
    }
  }
  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      <DialogContent className="max-w-md p-0" data-testid="commander">
        <DialogTitle className="sr-only">{t('commander.title')}</DialogTitle>
        <DialogDescription className="sr-only">{t('commander.description')}</DialogDescription>
        <form
          onSubmit={(event: FormEvent) => {
            event.preventDefault()
            run(shown[active])
          }}
          className="flex items-center gap-2 border-b border-border px-4 py-3"
        >
          <Search className="size-4 shrink-0 text-muted-foreground" aria-hidden />
          <input
            autoFocus
            value={query}
            onChange={(event) => {
              setQuery(event.target.value)
              setActive(0)
            }}
            onKeyDown={onKeyDown}
            placeholder={t('commander.placeholder')}
            aria-label={t('commander.placeholder')}
            role="combobox"
            aria-expanded
            aria-controls="commander-list"
            aria-activedescendant={shown[active] ? `commander-${shown[active].id}` : undefined}
            className="min-w-0 flex-1 bg-transparent text-base outline-none"
            data-testid="commander-input"
          />
        </form>
        <span className="sr-only" aria-live="polite">
          {query ? t('commander.found', { count: shown.length }) : ''}
        </span>
        <ul id="commander-list" role="listbox" className="max-h-80 overflow-y-auto p-2">
          {shown.length === 0 ? <li className="px-3 py-2 text-sm text-muted-foreground">{t('commander.none')}</li> : null}
          {shown.map((item, index) => (
            <li
              key={item.id}
              id={`commander-${item.id}`}
              role="option"
              aria-selected={index === active}
              onMouseMove={() => setActive(index)}
              onClick={() => run(item)}
              className={cn('flex cursor-pointer items-center gap-3 rounded-md px-3 py-2 text-sm', index === active && 'bg-accent')}
              data-testid="commander-item"
            >
              <item.icon className="size-4 shrink-0 text-muted-foreground" />
              <span className="min-w-0 flex-1 truncate">{item.label}</span>
              {item.keys?.map((key) => <Kbd key={key}>{key}</Kbd>)}
            </li>
          ))}
        </ul>
      </DialogContent>
    </Dialog>
  )
}
