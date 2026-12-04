// What the screens need to know about the folder tree, whatever the source.

import type { FolderTree, FolderView } from './source'

/** Whether `candidate` is `folder` or somewhere inside it (nothing goes into itself). */
export function isWithin(tree: Pick<FolderTree, 'byId'>, candidate: FolderView, folder: FolderView): boolean {
  let at: FolderView | undefined = candidate
  while (at) {
    if (at.id === folder.id && at.source === folder.source) return true
    at = at.parentId ? tree.byId.get(at.parentId) : undefined
  }
  return false
}

/**
 * Whether a folder stays where it is, as it is: the root, or the top of a
 * place (`fixed`). It is never renamed, moved, copied or moved to trash.
 */
export function isFixed(folder: Pick<FolderView, 'isRoot' | 'fixed'>): boolean {
  return folder.isRoot || folder.fixed === true
}

/** Whether a folder may be renamed or moved to trash: one may manage it, and it is not fixed. */
export function mayRemove(folder: Pick<FolderView, 'isRoot' | 'fixed' | 'canManage'>): boolean {
  return folder.canManage && !isFixed(folder)
}
