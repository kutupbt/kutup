import type { ItemKind } from './kinds'
import type { FileView, FolderView } from './source'

// Search's contract between the screens and a source (docs/plans/
// drive-screens.md, PR 3a): the filters, the sort and what a source that
// searches on its server answers with. A source searches either in the
// browser over its own index (Kutup, whose names only the browser can
// read) or on its server (`DriveSource.useSearch`).

export const MODIFIED_WITHIN = ['today', 'week', 'month', 'year'] as const
export type ModifiedWithin = (typeof MODIFIED_WITHIN)[number]
export const PLACES = ['mine', 'shared'] as const
export type Place = (typeof PLACES)[number]
export const CREATORS = ['me', 'others'] as const
export type Creator = (typeof CREATORS)[number]

/** The search page's filters, as its URL carries them. */
export interface SearchFilters {
  modified: ModifiedWithin | null
  place: Place | null
  createdBy: Creator | null
  sharedByMe: boolean
}

export const SORT_FIELDS = ['modified', 'name', 'size', 'type'] as const
export type SortField = (typeof SORT_FIELDS)[number]
export type SortDir = 'asc' | 'desc'

/** The toolbar's sort. */
export interface SortSpec {
  field: SortField
  dir: SortDir
  /** Dolphin's option; Google Drive's default (off) mixes them. */
  foldersFirst: boolean
}

/**
 * What a server search is asked beside the query and the filters: the
 * toolbar's sort and type filter, and `modifiedSince`, the filters'
 * `modified` resolved in the browser ("today" is local midnight here, which
 * the server cannot know). The server answers in this order and with only
 * these kinds, so every page it returns stays as it is when the next comes.
 */
export interface SearchOrder {
  sort: SortSpec
  /** Kinds to keep; empty keeps everything. */
  kinds: ReadonlySet<ItemKind>
  /** The earliest change to keep, when `filters.modified` is set; use it, not `filters.modified`. */
  modifiedSince: Date | null
}

/** One result of a server search: a folder, or a file in `folder`. */
export interface SearchHitView {
  folder: FolderView
  file?: FileView
  /**
   * Where it lives, as folder names: from below My files down to the
   * folder that holds it (the page puts "My files" first for one's own),
   * or from the shared folder down for something shared with the person.
   */
  location: string[]
}

/** A server search's answer, page by page. */
export interface ServerSearch {
  /** Every hit loaded so far, in the order asked for. */
  hits: SearchHitView[]
  loading: boolean
  error: unknown
  hasMore: boolean
  loadMore: () => void
}
