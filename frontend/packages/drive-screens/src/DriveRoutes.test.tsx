import { render, screen } from '@testing-library/react'
import { MemoryRouter, Outlet, Route, Routes } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))
// The pages themselves are tested on their own; here only which one a path opens.
vi.mock('./features/folder/FolderPage', () => ({ FolderPage: () => <p>folder</p> }))
vi.mock('./features/search/SearchPage', () => ({ SearchPage: () => <p>search</p> }))
vi.mock('./features/settings/DriveSettingsPage', () => ({ DriveSettingsPage: () => <p>settings</p> }))
vi.mock('./features/shared/SharedByMePage', () => ({ SharedByMePage: () => <p>shared-by-me</p> }))
vi.mock('./features/shared/SharedPage', () => ({ SharedPage: () => <p>shared</p> }))
vi.mock('./features/trash/TrashPage', () => ({ TrashPage: () => <p>trash</p> }))

const { DriveRoutes } = await import('./DriveRoutes')

function Frame() {
  return (
    <div data-testid="frame">
      <Outlet />
    </div>
  )
}

// As Kutup's app mounts them: under a catch-all, beside a route of its own.
function at(path: string) {
  render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/file/:cid/:fid" element={<p>file</p>} />
        <Route path="*" element={<DriveRoutes frame={<Frame />} />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('DriveRoutes', () => {
  it.each([
    ['/', 'folder'],
    ['/folders/abc', 'folder'],
    ['/remote/s1', 'folder'],
    ['/shared', 'shared'],
    ['/shared-by-me', 'shared-by-me'],
    ['/search', 'search'],
    ['/trash', 'trash'],
    ['/settings', 'settings'],
  ])('%s opens %s in the frame', (path, page) => {
    at(path)
    expect(screen.getByTestId('frame')).toHaveTextContent(page)
  })

  it('an unknown path is "not found", in the frame', () => {
    at('/nowhere/at/all')
    expect(screen.getByTestId('frame')).toHaveTextContent('notFound.title')
  })

  it("leaves the app's own routes to the app", () => {
    at('/file/c1/f1')
    expect(screen.queryByTestId('frame')).toBeNull()
    expect(screen.getByText('file')).toBeInTheDocument()
  })
})
