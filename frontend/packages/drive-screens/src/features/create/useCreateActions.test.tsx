import { renderHook } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { DriveSourceProvider, SessionSourceProvider } from '@kutup/drive-source/provider'
import type { SessionSource } from '@kutup/drive-source/session'
import type { DriveSource, FolderView } from '@kutup/drive-source/source'
import { useCreateActions } from './useCreateActions'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))

// Only what the New menu reads from the drive source.
const drive = {
  useUploadActions: () => ({ uploadFiles: vi.fn(), uploadDirectory: vi.fn(), refreshFolder: vi.fn(), settled: vi.fn(), createFile: vi.fn() }),
  useCreateFolder: () => ({ mutate: vi.fn(), isPending: false }),
  isOpen: () => true,
  namesIn: () => Promise.resolve([]),
} as unknown as DriveSource

const session = (newPasswordUrl: SessionSource['newPasswordUrl']): SessionSource => ({
  accountId: 'me',
  useShortcutsEnabled: () => true,
  setShortcutsEnabled: () => Promise.resolve(),
  newPasswordUrl,
})

const folder = { id: 'f1', name: 'Docs', source: 'owned', canUpload: true } as unknown as FolderView

function actionIds(s: SessionSource) {
  const wrapper = ({ children }: { children: ReactNode }) => (
    <MemoryRouter>
      <SessionSourceProvider session={s}>
        <DriveSourceProvider source={drive}>{children}</DriveSourceProvider>
      </SessionSourceProvider>
    </MemoryRouter>
  )
  return renderHook(() => useCreateActions(folder), { wrapper }).result.current.actions.map((a) => a.id)
}

describe('the New menu and the passwords capability', () => {
  it('offers a new password vault where the session has a password app', () => {
    expect(actionIds(session((id) => `/pass/new?folder=${id}`))).toContain('new-vault')
  })

  it('leaves it out where there is none (no link into an app that is not there)', () => {
    const ids = actionIds(session(null))
    expect(ids).not.toContain('new-vault')
    expect(ids.length).toBeGreaterThan(0)
  })
})
