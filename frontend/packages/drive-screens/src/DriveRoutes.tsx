import type { ReactNode } from 'react'
import { Route, Routes } from 'react-router-dom'
import { FolderPage } from './features/folder/FolderPage'
import { SearchPage } from './features/search/SearchPage'
import { DriveSettingsPage } from './features/settings/DriveSettingsPage'
import { SharedByMePage } from './features/shared/SharedByMePage'
import { SharedPage } from './features/shared/SharedPage'
import { TrashPage } from './features/trash/TrashPage'
import { NotFoundPage } from './NotFoundPage'

/**
 * Drive's pages in their frame: `frame` is the app's `<DriveFrame>` with its
 * account parts (it renders the page through react-router's `<Outlet />`).
 * Mounted under a catch-all route, beside the app's own routes (in Kutup: a
 * file opened full screen).
 */
export function DriveRoutes({ frame }: { frame: ReactNode }) {
  return (
    <Routes>
      <Route element={frame}>
        <Route index element={<FolderPage />} />
        <Route path="folders/:id" element={<FolderPage />} />
        <Route path="remote/:shareId" element={<FolderPage />} />
        <Route path="shared" element={<SharedPage />} />
        <Route path="shared-by-me" element={<SharedByMePage />} />
        <Route path="search" element={<SearchPage />} />
        <Route path="trash" element={<TrashPage />} />
        <Route path="settings" element={<DriveSettingsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  )
}
