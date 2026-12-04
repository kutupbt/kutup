import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import type { SearchFilters, SearchHitView, SearchOrder } from '@kutup/drive-source/search'
import type { FileView, FolderView } from '@kutup/drive-source/source'
import type { ExplorerProps } from '../explorer/Explorer'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, values?: { count?: number }) => (values?.count !== undefined ? `${key}:${values.count}` : key),
    i18n: { language: 'en' },
  }),
}))
// The list itself is the Explorer's: here, its rows in the order given and where each lives.
vi.mock('../explorer/Explorer', () => ({
  Explorer: ({ items, subtitleFor }: ExplorerProps) => (
    <ul>
      {items.map((item) => (
        <li key={item.id} data-testid="row">
          {item.name} | {subtitleFor?.(item)}
        </li>
      ))}
    </ul>
  ),
}))
vi.mock('../explorer/Toolbar', () => ({ Toolbar: () => null }))
vi.mock('./FilterBar', () => ({ FilterBar: () => null }))
vi.mock('../details/DetailsDialog', () => ({ DetailsDialog: () => null }))
vi.mock('../thumbnails/FileThumbnail', () => ({ FileThumbnail: () => null }))

const folder = (id: string, source: FolderView['source'], name: string): FolderView => ({
  id,
  parentId: null,
  name,
  color: null,
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-01T00:00:00Z',
  ownerAccount: source === 'owned' ? null : 'bob@example.org',
  ownerAccountId: source === 'owned' ? 'me' : 'bob',
  canUpload: true,
  canDelete: true,
  canManage: source === 'owned',
  isRoot: false,
  source,
})
const file = (id: string, name: string, size: number): FileView =>
  ({ id, name, size, kind: 'document', updatedAt: '2026-02-01T00:00:00Z', uploaderAccountId: 'me' }) as unknown as FileView

const projects = folder('f1', 'owned', 'Projects')
const team = folder('f2', 'shared', 'Team')
// Deliberately not in name order: the page must keep the server's.
const hits: SearchHitView[] = [
  { folder: projects, file: file('a', 'zeta report.pdf', 10), location: ['Projects'] },
  { folder: team, file: file('b', 'alpha report.pdf', 20), location: ['Team', 'Q1'] },
]

const calls: { query: string; filters: SearchFilters; order: SearchOrder }[] = []
const loadMore = vi.fn()
const source = {
  useFolders: () => ({ data: undefined }),
  useSharedLookup: () => undefined,
  isOpen: () => true,
  useSearch: (query: string, filters: SearchFilters, order: SearchOrder) => {
    calls.push({ query, filters, order })
    return { hits, loading: false, error: null, hasMore: true, loadMore }
  },
}
vi.mock('@kutup/drive-source/context', () => ({
  useDriveSource: () => source,
  useSessionSource: () => ({ accountId: 'me' }),
}))

const { SearchPage } = await import('./SearchPage')

describe('SearchPage on a server search', () => {
  it("asks with the toolbar's order and today's local midnight, and keeps the order given", () => {
    render(
      <MemoryRouter initialEntries={['/search?q=report&modified=today&sort=name&dir=asc&kind=document']}>
        <SearchPage />
      </MemoryRouter>,
    )
    const last = calls.at(-1)!
    expect(last.query).toBe('report')
    expect(last.filters.modified).toBe('today')
    expect(last.order.sort).toMatchObject({ field: 'name', dir: 'asc' })
    expect([...last.order.kinds]).toEqual(['document'])
    const now = new Date()
    expect(last.order.modifiedSince?.getTime()).toBe(new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime())

    const rows = screen.getAllByTestId('row').map((row) => row.textContent)
    expect(rows).toEqual(['zeta report.pdf | nav.myFiles › Projects', 'alpha report.pdf | Team › Q1'])
    expect(screen.getByText('search.resultsMore:2')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('search-more'))
    expect(loadMore).toHaveBeenCalledTimes(1)
  })
})
