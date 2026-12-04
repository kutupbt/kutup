import { Download, ExternalLink, FolderOpen, Info } from 'lucide-react'
import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { toast } from 'sonner'
import { EmptyState, LoadingPanel } from '@kutup/ui/components/states'
import { folderHex } from '../drive/colors'
import { useDriveSource, useSessionSource } from '@kutup/drive-source/context'
import type { SearchHitView } from '@kutup/drive-source/search'
import type { FileView, FolderTree, FolderView } from '@kutup/drive-source/source'
import { Button } from '@kutup/ui/components/button'
import { folderPath } from '@kutup/drive-source/routes'
import { openAddress } from '../drive/openAddress'
import { Explorer, type ExplorerAction } from '../explorer/Explorer'
import { useExplorerPrefs } from '../explorer/prefs'
import { filterItems, itemKey, sortItems, type ExplorerItem } from '../explorer/sort'
import { Toolbar } from '../explorer/Toolbar'
import type { ExplorerPrefs } from '../explorer/prefs'
import { FileThumbnail } from '../thumbnails/FileThumbnail'
import { matches, terms } from '@kutup/editors/search'
import { DetailsDialog } from '../details/DetailsDialog'
import { FilterBar } from './FilterBar'
import { activeFilters, filtersFromParams, modifiedSince, passesFilters, withFilters, type FilterSubject, type SearchFilters } from './filters'

type Hit = { folder: FolderView; file?: undefined } | { folder: FolderView; file: FileView }

/** "My files › Projects › 2024", or the shared folder's name for shared items. */
function trail(index: FolderTree, folder: FolderView, myFiles: string): string {
  if (folder.source !== 'owned') return folder.name ?? ''
  const names: string[] = []
  let at: FolderView | undefined = folder
  while (at && !at.isRoot) {
    names.unshift(at.name ?? '…')
    at = at.parentId ? index.byId.get(at.parentId) : undefined
  }
  return [myFiles, ...names].join(' › ')
}

/**
 * Search results: every folder and file whose name has all the words of the
 * query, from all of My files and everything shared with you, in the
 * toolbar's order. Each says where it lives. A source searches in the
 * browser over its own index, or on its server (`DriveSource.useSearch`);
 * the source is fixed for the app's life, so one of the two always runs.
 */
export function SearchPage() {
  const source = useDriveSource()
  const [params, setParams] = useSearchParams()
  const query = params.get('q') ?? ''
  const filters = useMemo(() => filtersFromParams(params), [params])
  const [prefs, updatePrefs] = useExplorerPrefs()
  const page: PageProps = {
    query,
    filters,
    setFilters: (next) => setParams(withFilters(params, next), { replace: true }),
    prefs,
    updatePrefs,
  }
  return source.useSearch ? <ServerSearchPage {...page} /> : <IndexSearchPage {...page} />
}

interface PageProps {
  query: string
  filters: SearchFilters
  setFilters: (next: SearchFilters) => void
  prefs: ExplorerPrefs
  updatePrefs: ReturnType<typeof useExplorerPrefs>[1]
}

/** Searching in the browser over the source's index (Kutup: only the browser can read names). */
function IndexSearchPage({ query, filters, setFilters, prefs, updatePrefs }: PageProps) {
  const { t, i18n } = useTranslation()
  const session = useSessionSource()
  const me = session.accountId
  const source = useDriveSource()
  const { index, files, loading } = source.useSearchIndex!(true)
  // What this account shares, for the "Shared by me" filter.
  const sharedByMe = source.useSharedLookup()

  const { items, hits } = useMemo(() => {
    const hits = new Map<string, Hit>()
    const items: ExplorerItem[] = []
    if (!index) return { items, hits }
    const now = new Date()
    // A folder's creator is its owner; a file's, its uploader (on this server: another server's ids are its own).
    const folderSubject = (folder: FolderView): FilterSubject => ({
      modifiedAt: folder.updatedAt,
      owned: folder.source === 'owned',
      createdByMe: folder.source !== 'remote' && folder.ownerAccountId === me,
      sharedByMe: Boolean(sharedByMe?.(folder)),
    })
    const fileSubject = (folder: FolderView, file: FileView): FilterSubject => ({
      modifiedAt: file.updatedAt,
      owned: folder.source === 'owned',
      createdByMe: folder.source !== 'remote' && file.uploaderAccountId === me,
      sharedByMe: Boolean(sharedByMe?.(folder, file)),
    })
    const q = terms(query)
    for (const folder of index.all) {
      if (folder.isRoot || !folder.name || !matches(folder.name, q)) continue
      if (!passesFilters(folderSubject(folder), filters, now)) continue
      const item: ExplorerItem = {
        type: 'folder',
        id: folder.remoteShareId ?? folder.id,
        name: folder.name,
        kind: 'folder',
        size: null,
        modifiedAt: folder.updatedAt,
        color: folderHex(folder.color),
      }
      items.push(item)
      hits.set(itemKey(item), { folder })
    }
    for (const { folder, file } of files) {
      if (!matches(file.name!, q)) continue
      if (!passesFilters(fileSubject(folder, file), filters, now)) continue
      const item: ExplorerItem = {
        type: 'file',
        id: file.id,
        name: file.name!,
        kind: file.kind,
        size: file.size,
        modifiedAt: file.updatedAt,
      }
      items.push(item)
      hits.set(itemKey(item), { folder, file })
    }
    return { items, hits }
  }, [index, files, query, filters, sharedByMe, me])

  const shown = useMemo(
    () => sortItems(filterItems(items, prefs.kinds), prefs.sort, i18n.language),
    [items, prefs.kinds, prefs.sort, i18n.language],
  )

  const containerOf = (hit: Hit): FolderView | undefined =>
    hit.file ? hit.folder : hit.folder.parentId ? index?.byId.get(hit.folder.parentId) : undefined

  return (
    <SearchResults
      query={query}
      filters={filters}
      setFilters={setFilters}
      prefs={prefs}
      updatePrefs={updatePrefs}
      items={shown}
      hits={hits}
      tree={index}
      loading={loading || (filters.sharedByMe && sharedByMe === undefined)}
      containerOf={containerOf}
      locationOf={(hit) => {
        const where = index ? containerOf(hit) : undefined
        return where && index ? trail(index, where, t('nav.myFiles')) : null
      }}
    />
  )
}

/**
 * Searching on the source's server: hits come page by page in the
 * toolbar's sort, kind-filtered there, and stay in the order given, so
 * rows never move as pages arrive.
 */
function ServerSearchPage({ query, filters, setFilters, prefs, updatePrefs }: PageProps) {
  const { t } = useTranslation()
  const source = useDriveSource()
  const tree = source.useFolders().data
  // "Today" is midnight here: resolved in the browser, never on the server.
  const since = useMemo(() => (filters.modified ? modifiedSince(filters.modified, new Date()) : null), [filters.modified])
  const search = source.useSearch!(query, filters, { sort: prefs.sort, kinds: prefs.kinds, modifiedSince: since })

  const { items, hits, locations } = useMemo(() => {
    const hits = new Map<string, Hit>()
    const locations = new Map<string, SearchHitView['location']>()
    const items: ExplorerItem[] = []
    for (const hit of search.hits) {
      const item: ExplorerItem = hit.file
        ? { type: 'file', id: hit.file.id, name: hit.file.name ?? '', kind: hit.file.kind, size: hit.file.size, modifiedAt: hit.file.updatedAt }
        : {
            type: 'folder',
            id: hit.folder.remoteShareId ?? hit.folder.id,
            name: hit.folder.name ?? '',
            kind: 'folder',
            size: null,
            modifiedAt: hit.folder.updatedAt,
            color: folderHex(hit.folder.color),
          }
      const key = itemKey(item)
      if (hits.has(key)) continue
      items.push(item)
      hits.set(key, hit.file ? { folder: hit.folder, file: hit.file } : { folder: hit.folder })
      locations.set(key, hit.location)
    }
    return { items, hits, locations }
  }, [search.hits])

  const containerOf = (hit: Hit): FolderView | undefined =>
    hit.file ? hit.folder : hit.folder.parentId ? tree?.byId.get(hit.folder.parentId) : undefined

  return (
    <SearchResults
      query={query}
      filters={filters}
      setFilters={setFilters}
      prefs={prefs}
      updatePrefs={updatePrefs}
      items={items}
      hits={hits}
      tree={tree}
      loading={search.loading}
      failed={Boolean(search.error) && items.length === 0}
      more={search.hasMore ? search.loadMore : undefined}
      containerOf={containerOf}
      locationOf={(hit, item) => {
        const names = locations.get(itemKey(item)) ?? []
        return (hit.folder.source === 'owned' ? [t('nav.myFiles'), ...names] : names).join(' › ') || null
      }}
    />
  )
}

interface ResultsProps extends PageProps {
  /** The rows, in the order to show. */
  items: ExplorerItem[]
  hits: Map<string, Hit>
  /** Every folder, for details and "Show in folder" (undefined while loading). */
  tree: FolderTree | undefined
  loading: boolean
  /** The search failed with nothing to show. */
  failed?: boolean
  /** Loads the next page, when there is one. */
  more?: () => void
  containerOf: (hit: Hit) => FolderView | undefined
  locationOf: (hit: Hit, item: ExplorerItem) => string | null
}

function SearchResults({ query, filters, setFilters, prefs, updatePrefs, items: shown, hits, tree, loading, failed, more, containerOf, locationOf }: ResultsProps) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const source = useDriveSource()
  const filtering = activeFilters(filters) > 0
  const [selection, setSelection] = useState<Set<string>>(new Set())
  const [details, setDetails] = useState<Hit | null>(null)

  const open = (item: ExplorerItem) => {
    const hit = hits.get(itemKey(item))
    if (!hit) return
    if (!hit.file) {
      if (source.isOpen(hit.folder)) void navigate(folderPath(hit.folder))
    } else if (hit.folder.source === 'remote') {
      void save(hit)
    } else {
      openAddress(navigate, source.fileAddress(hit.folder, hit.file))
    }
  }

  async function save(hit: Hit) {
    try {
      if (hit.file) await source.downloadFile(hit.folder, hit.file)
      else if ((await source.downloadFolderZip(hit.folder, () => {})) === 'empty') toast.info(t('drive.zipEmpty'))
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') return
      const failure = source.downloadFailure(error)
      toast.error(failure === 'zipTooLarge' ? t('drive.zipTooLarge') : failure === 'fileTooLarge' ? t('drive.fileTooLargeForBrowser') : t('drive.downloadFailed'))
    }
  }

  const actionsFor = (item: ExplorerItem): ExplorerAction[] => {
    const hit = hits.get(itemKey(item))
    if (!hit) return []
    const actions: ExplorerAction[] = [
      { id: 'open', label: t('drive.actions.open'), icon: <ExternalLink />, onSelect: () => open(item) },
    ]
    const container = containerOf(hit)
    if (container) {
      actions.push({
        id: 'show',
        label: t('search.showInFolder'),
        icon: <FolderOpen />,
        onSelect: () => void navigate(folderPath(container)),
      })
    }
    actions.push({
      id: 'download',
      label: hit.file ? t('drive.actions.download') : t('drive.actions.downloadZip'),
      icon: <Download />,
      onSelect: () => void save(hit),
    })
    actions.push({ id: 'details', label: t('drive.actions.details'), icon: <Info />, onSelect: () => setDetails(hit), separated: true })
    return actions
  }

  return (
    <div className="relative flex min-h-[calc(100svh-3.5rem)] flex-col">
      <div className="sticky top-14 z-20 flex min-h-12 flex-wrap items-center gap-2 border-b border-border bg-background/95 px-3 py-1.5 backdrop-blur-sm md:px-6">
        <h1 className="min-w-0 flex-1 truncate text-sm font-medium" aria-live="polite">
          {loading && shown.length === 0
            ? t('search.searching', { query })
            : more
              ? t('search.resultsMore', { count: shown.length, query })
              : t('search.results', { count: shown.length, query })}
        </h1>
        <Toolbar prefs={prefs} update={updatePrefs} />
      </div>
      <FilterBar filters={filters} onChange={setFilters} />
      {shown.length === 0 ? (
        loading ? (
          <LoadingPanel label={t('search.searching', { query })} />
        ) : (
          <EmptyState
            title={failed ? t('search.failedTitle') : t('search.noneTitle')}
            description={failed ? t('search.failed') : filtering ? t('search.noneFiltered', { query }) : t('search.none', { query })}
          />
        )
      ) : (
        <Explorer
          items={shown}
          view={prefs.view}
          sort={prefs.sort}
          onSortField={(field) =>
            updatePrefs(
              field === prefs.sort.field
                ? { dir: prefs.sort.dir === 'asc' ? 'desc' : 'asc' }
                : { field, dir: field === 'name' || field === 'type' ? 'asc' : 'desc' },
            )
          }
          selection={selection}
          onSelectionChange={setSelection}
          onOpen={open}
          actionsFor={actionsFor}
          renderPreview={
            prefs.showPreviews
              ? (item) => {
                  const hit = hits.get(itemKey(item))
                  return hit?.file ? <FileThumbnail folder={hit.folder} file={hit.file} /> : null
                }
              : undefined
          }
          subtitleFor={(item) => {
            const hit = hits.get(itemKey(item))
            return hit ? locationOf(hit, item) : null
          }}
        />
      )}
      {more && shown.length > 0 ? (
        <div className="flex justify-center p-4">
          <Button variant="outline" loading={loading} onClick={more} data-testid="search-more">
            {t('search.loadMore')}
          </Button>
        </div>
      ) : null}
      {tree ? <DetailsDialog targets={details ? [details] : null} index={tree} onClose={() => setDetails(null)} /> : null}
    </div>
  )
}
