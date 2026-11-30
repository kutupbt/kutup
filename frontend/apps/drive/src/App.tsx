import { useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, type ReactNode } from 'react'
import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { useKeepFileSharesCurrent } from '@kutup/drive-core/fileShares'
import { FileRoute } from '@kutup/editors/FileRoute'
import { setUnauthenticatedHandler } from '@kutup/session/client'
import { requestFork } from '@kutup/session/fork'
import { ManifestSignerWarnings } from '@kutup/drive-ui/ManifestSignerWarnings'
import { DriveSourceProvider, PublicSourceProvider, SessionSourceProvider } from '@kutup/drive-source/provider'
import { Toaster } from '@kutup/ui/components/sonner'
import { TooltipProvider } from '@kutup/ui/components/tooltip'
import { Boot } from './app/Boot'
import { DriveShell } from './app/DriveShell'
import { NewMenu } from './features/create/NewMenu'
import { CurrentFolderProvider } from './features/drive/currentFolder'
import { FolderPage } from './features/folder/FolderPage'
import { PublicSharePage } from './public/PublicSharePage'
import { SearchPage } from './features/search/SearchPage'
import { SharedByMePage } from './features/shared/SharedByMePage'
import { SharedPage } from './features/shared/SharedPage'
import { TrashPage } from './features/trash/TrashPage'
import { kutupDriveSource } from './source/kutupSource'
import { DriveSettingsPage } from './features/settings/DriveSettingsPage'
import { UploadPanel } from '@kutup/drive-ui/UploadPanel'
import { useRequiredSession } from '@kutup/session/store'
import { kutupPublicSource } from './source/kutupPublic'
import { kutupSessionSource } from './source/kutupSession'
import { useUploadActions } from './source/kutup/uploads/useUploadActions'
import { setThumbnailStoredListener } from '@kutup/drive-core/thumbnailQueue'
import { NotFoundPage } from './NotFoundPage'

/** Thumbnails stored in the background show up without a reload. */
function ThumbnailRefresh() {
  const queryClient = useQueryClient()
  useEffect(() => {
    setThumbnailStoredListener(() => void queryClient.invalidateQueries({ queryKey: ['files'] }))
    return () => setThumbnailStoredListener(null)
  }, [queryClient])
  return null
}

/** When the sign-in ends (signed out elsewhere, expired), ask the account app again. */
function UnauthenticatedHandler() {
  useEffect(() => {
    setUnauthenticatedHandler(() => requestFork('drive'))
  }, [])
  return null
}

/** Files shared by themselves follow the owner's key changes (docs/plans/drive-file-sharing.md). */
function FileSharesUpkeep() {
  useKeepFileSharesCurrent()
  return null
}

/** The upload queue, and the uploads a reload or a crash stopped, to go on with. */
function DriveUploadPanel() {
  const session = useRequiredSession()
  const { resumeOne } = useUploadActions()
  return <UploadPanel resume={{ owner: session.accountId, onResume: resumeOne }} />
}

/** The signed-in session as the screens read it (once Boot has it). */
function KutupSession({ children }: { children: ReactNode }) {
  const { accountId } = useRequiredSession()
  const session = useMemo(() => kutupSessionSource(accountId), [accountId])
  return <SessionSourceProvider session={session}>{children}</SessionSourceProvider>
}

/** Everything behind the session: the Drive shell and its pages. */
function SignedIn() {
  return (
    <Boot>
      <KutupSession>
      <DriveSourceProvider source={kutupDriveSource}>
        <UnauthenticatedHandler />
        <FileSharesUpkeep />
        <ThumbnailRefresh />
        <CurrentFolderProvider>
          <Routes>
            {/* A file opens full screen, outside the Drive frame. */}
            <Route path="/file/:cid/:fid" element={<FileRoute />} />
            <Route path="/shared/file/:fid" element={<FileRoute shared />} />
            <Route element={<DriveShell primaryAction={<NewMenu />} />}>
              <Route index element={<FolderPage />} />
              <Route path="/folders/:id" element={<FolderPage />} />
              <Route path="/remote/:shareId" element={<FolderPage />} />
              <Route path="/shared" element={<SharedPage />} />
              <Route path="/shared-by-me" element={<SharedByMePage />} />
              <Route path="/search" element={<SearchPage />} />
              <Route path="/trash" element={<TrashPage />} />
              <Route path="/settings" element={<DriveSettingsPage />} />
              <Route path="*" element={<NotFoundPage />} />
            </Route>
          </Routes>
          <DriveUploadPanel />
        </CurrentFolderProvider>
      </DriveSourceProvider>
      </KutupSession>
    </Boot>
  )
}

export function App() {
  return (
    <BrowserRouter>
      <TooltipProvider delayDuration={300}>
        <Routes>
          {/* Public links need no account: they bypass the session boot entirely. */}
          <Route
            path="/s/:token"
            element={
              <PublicSourceProvider source={kutupPublicSource}>
                <PublicSharePage />
              </PublicSourceProvider>
            }
          />
          <Route path="*" element={<SignedIn />} />
        </Routes>
        {/* Outside the routes so a toast survives the navigation after a save. */}
        <Toaster />
        <ManifestSignerWarnings />
      </TooltipProvider>
    </BrowserRouter>
  )
}
