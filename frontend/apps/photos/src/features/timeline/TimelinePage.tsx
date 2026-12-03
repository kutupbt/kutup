import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router-dom'
import { Button } from '@kutup/ui/components/button'
import { useLibraryContext } from '../library/libraryContext'
import { cn } from '@kutup/ui/lib/cn'
import { PhotoGrid } from './PhotoGrid'
import { isOfType, parseType, typesPresent } from './types'

/**
 * Every photo and video in the library, but those archived or hidden, with
 * Proton's type filters above them (`?type=`, a chip for each type the
 * library has).
 */
export function TimelinePage() {
  const { t } = useTranslation()
  const { photos, marks } = useLibraryContext()
  const [params, setParams] = useSearchParams()
  const type = parseType(params.get('type'))
  const visible = useMemo(
    () => photos.filter((p) => !marks.archived.has(p.id) && !marks.hidden.has(p.id)),
    [photos, marks.archived, marks.hidden],
  )
  const present = useMemo(() => typesPresent(visible, marks.favourites), [visible, marks.favourites])
  const shown = useMemo(() => (type ? visible.filter((p) => isOfType(p, type, marks.favourites)) : visible), [visible, type, marks.favourites])
  const choose = (next: string | null) =>
    setParams((now) => {
      const p = new URLSearchParams(now)
      if (next) p.set('type', next)
      else p.delete('type')
      return p
    })
  const chip = (id: string | null, label: string) => (
    <button
      key={id ?? 'all'}
      type="button"
      aria-pressed={type === id}
      onClick={() => choose(id)}
      className={cn('rounded-full border px-3 py-1 text-sm', type === id ? 'border-primary bg-primary text-primary-foreground' : 'hover:bg-accent')}
      data-testid={`photos-type-${id ?? 'all'}`}
    >
      {label}
    </button>
  )
  return (
    <PhotoGrid
      photos={shown}
      filters={
        present.length ? (
          <div className="flex flex-wrap gap-2" role="group" aria-label={t('types.label')}>
            {chip(null, t('types.all'))}
            {present.map((id) => chip(id, t(`types.${id}`)))}
          </div>
        ) : null
      }
      title={t('timeline.title')}
      empty={{
        title: t('timeline.emptyTitle'),
        description: t('timeline.emptyDescription'),
        action: (
          <Button asChild variant="outline">
            <Link to="/settings">{t('timeline.chooseFolders')}</Link>
          </Button>
        ),
      }}
    />
  )
}
