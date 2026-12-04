import type { FolderView } from './source'

// The Drive screens' own routes (`DriveRoutes`), which any app holding the
// screens shares: a folder's page. Where a file opens is the source's
// (`DriveSource.fileAddress`).

/** A folder's page in the Drive screens. */
export function folderPath(folder: Pick<FolderView, 'id' | 'source' | 'remoteShareId' | 'isRoot'>): string {
  if (folder.isRoot) return '/'
  // A file shared by itself has no folder to go back to.
  if (folder.source === 'file') return '/shared'
  if (folder.source === 'remote' && folder.remoteShareId) return `/remote/${folder.remoteShareId}`
  return `/folders/${folder.id}`
}
