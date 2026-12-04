import { renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { DriveSourceProvider, SessionSourceProvider } from '@kutup/drive-source/provider'
import type { SessionSource } from '@kutup/drive-source/session'
import type { DriveSource, FolderView } from '@kutup/drive-source/source'
import { NEW_DOCUMENTS, type NewDocument } from '@kutup/drive-source/documents'
import { offeredDocuments, useCreateActions } from './useCreateActions'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))

// Only what the New menu reads from the drive source.
const source = (newDocuments: readonly NewDocument[]) => ({
  useUploadActions: () => ({ uploadFiles: vi.fn(), uploadDirectory: vi.fn(), refreshFolder: vi.fn(), settled: vi.fn(), createFile: vi.fn() }),
  useCreateFolder: () => ({ mutate: vi.fn(), isPending: false }),
  isOpen: () => true,
  namesIn: () => Promise.resolve([]),
  capabilities: { invites: false, folderColors: false, newDocuments },
}) as unknown as DriveSource

const session = (newPasswordUrl: SessionSource['newPasswordUrl']): SessionSource => ({
  accountId: 'me',
  useShortcutsEnabled: () => true,
  setShortcutsEnabled: () => Promise.resolve(),
  newPasswordUrl,
})

const folder = { id: 'f1', name: 'Docs', source: 'owned', canUpload: true, canManage: true } as unknown as FolderView

function actionIds(s: SessionSource, newDocuments: readonly NewDocument[] = NEW_DOCUMENTS) {
  const wrapper = ({ children }: { children: ReactNode }) => (
    <MemoryRouter>
      <SessionSourceProvider session={s}>
        <DriveSourceProvider source={source(newDocuments)}>{children}</DriveSourceProvider>
      </SessionSourceProvider>
    </MemoryRouter>
  )
  return renderHook(() => useCreateActions(folder), { wrapper }).result.current.actions
}
const ids = (s: SessionSource, newDocuments?: readonly NewDocument[]) => actionIds(s, newDocuments).map((a) => a.id)

describe('the New menu and the passwords capability', () => {
  it('offers a new password vault where the session has a password app', () => {
    expect(ids(session((id) => `/pass/new?folder=${id}`))).toContain('new-vault')
  })

  it('leaves it out where there is none (no link into an app that is not there)', () => {
    const offered = ids(session(null))
    expect(offered).not.toContain('new-vault')
    expect(offered.length).toBeGreaterThan(0)
  })
})

describe('the New menu and the documents a source can open', () => {
  const documents = (kinds: readonly NewDocument[]) => offeredDocuments(kinds).map((d) => d.type)
  const isDocument = (a: { id: string }) => NEW_DOCUMENTS.some((d) => a.id === `new-${d}`)

  it('keeps the menu order, whatever order the source lists them in', () => {
    expect(documents([])).toEqual([])
    expect(documents(['whiteboard', 'note'])).toEqual(['note', 'whiteboard'])
    expect(documents([...NEW_DOCUMENTS].reverse())).toEqual([...NEW_DOCUMENTS])
  })

  it('offers all of them, after a separator, for a source that opens them all (Kutup)', () => {
    const actions = actionIds(session(null))
    const docs = actions.filter(isDocument)
    expect(docs.map((a) => a.id)).toEqual(NEW_DOCUMENTS.map((d) => `new-${d}`))
    expect(docs.map((a) => Boolean(a.separated))).toEqual(NEW_DOCUMENTS.map((_, i) => i === 0))
  })

  it('offers only some, the first after the separator', () => {
    const docs = actionIds(session(null), ['map', 'note']).filter(isDocument)
    expect(docs.map((a) => [a.id, Boolean(a.separated)])).toEqual([['new-note', true], ['new-map', false]])
  })

  it('with none, folders and uploads only: no documents and no separator', () => {
    const actions = actionIds(session(null), [])
    expect(actions.map((a) => a.id)).toEqual(['new-folder', 'upload-files', 'upload-folder'])
    expect(actions.some((a) => a.separated)).toBe(false)
  })
})

