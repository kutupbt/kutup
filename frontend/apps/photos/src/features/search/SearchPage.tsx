import { BookImage } from 'lucide-react'
import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useSearchParams } from 'react-router-dom'
import { useAlbums } from '../albums/albums'
import { useLibraryContext } from '../library/libraryContext'
import { PhotoGrid } from '../timeline/PhotoGrid'
import { fold, queryWords, searchPhotos } from './photoSearch'

/**
 * `/search?q=`: the library's photos holding every word asked (name,
 * caption, camera, kind, when taken), and above them the albums whose name
 * does, as Ente's search suggests albums. Hidden photos stay out of it.
 */
export function SearchPage() {
  const { t, i18n } = useTranslation()
  const [params] = useSearchParams()
  const query = params.get('q') ?? ''
  const { photos, marks } = useLibraryContext()
  const albums = useAlbums()
  const found = useMemo(
    () => searchPhotos(photos.filter((p) => !marks.hidden.has(p.id)), query, i18n.language),
    [photos, marks.hidden, query, i18n.language],
  )
  const words = queryWords(query)
  const albumsFound = words.length ? (albums.data ?? []).filter((album) => words.every((word) => fold(album.name).includes(word))) : []
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {albumsFound.length ? (
        <ul className="flex flex-wrap gap-2 px-4 pt-4" aria-label={t('search.albums')} data-testid="photos-search-albums">
          {albumsFound.map((album) => (
            <li key={album.id}>
              <Link to={`/albums/${album.id}`} className="flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm hover:bg-accent">
                <BookImage className="size-4 text-muted-foreground" aria-hidden />
                {album.name}
              </Link>
            </li>
          ))}
        </ul>
      ) : null}
      <PhotoGrid
        photos={found}
        title={t('search.title', { query })}
        empty={{ title: t('search.noneTitle'), description: t('search.noneDescription') }}
      />
    </div>
  )
}
