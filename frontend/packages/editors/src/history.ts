// A file's version history as Drive shows it (Proton Drive's
// `RevisionsModal`): every revision the server still holds, newest first,
// the one the file's metadata commits to marked current. Whole files list
// their whole-file versions and the original upload; notes, code files and
// place lists list their saved Yjs states (and the upload they began from).

import { deleteVersion, listVersions, patchVersion, type VersionRow } from '@kutup/collab/api'
import type { AccountRef } from '@kutup/crypto/accountRef'
import { holdsYjsState, ORIGINAL, type HistoryEntry } from './historyGroups'
import type { DriveFile } from '@kutup/drive-core/model'

export { deleteVersion, listVersions, patchVersion, type VersionRow }
export { groupHistory, holdsYjsState, mayDeleteEntry, ORIGINAL, type HistoryEntry, type HistoryGroup } from './historyGroups'

/** A version row's `remoteAuthor`, which the server sends as `{ server, accountId }`. */
function remoteAuthorOf(row: VersionRow): AccountRef | null {
  const value = row.remoteAuthor as unknown
  if (value && typeof value === 'object') {
    const { server, accountId } = value as Partial<AccountRef>
    if (typeof server === 'string' && typeof accountId === 'string') return { server, accountId }
  }
  return null
}

function fromRow(row: VersionRow): HistoryEntry {
  return {
    id: row.id,
    kind: row.kind,
    createdAt: row.createdAt,
    authorAccountId: row.authorAccountId || null,
    remoteAuthor: remoteAuthorOf(row),
    sizeBytes: row.sizeBytes,
    label: row.label,
    keepForever: row.keepForever,
    keyGeneration: row.keyGeneration,
    revisionContentEnvelope: row.revisionContentEnvelope,
    current: false,
  }
}

/**
 * The history of `file` from its version rows (newest first, as listed):
 * the revisions of the kind its content is, and the original upload while
 * it is kept. The current entry is the one the sealed metadata commits to
 * (a whole file's content revision, a note's saved state); failing that,
 * the newest.
 */
export function fileHistory(
  file: Pick<DriveFile, 'name' | 'content' | 'stateRevisionId' | 'originalRevisionId' | 'originalPruned' | 'uploaderAccountId' | 'createdAt' | 'originalKeyGeneration' | 'originalSizeBytes'>,
  rows: readonly VersionRow[],
): HistoryEntry[] {
  const yjs = holdsYjsState(file.name)
  const kind = yjs ? 'yjs' : 'file'
  const entries = rows.filter((row) => row.kind === kind).map(fromRow)
  if (!file.originalPruned && file.originalRevisionId) {
    entries.push({
      id: ORIGINAL,
      kind: 'file',
      createdAt: file.createdAt,
      authorAccountId: file.uploaderAccountId,
      remoteAuthor: null,
      sizeBytes: file.originalSizeBytes ?? 0,
      label: null,
      keepForever: false,
      keyGeneration: file.originalKeyGeneration,
      revisionContentEnvelope: null,
      current: false,
    })
  }
  entries.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
  const committed = yjs ? file.stateRevisionId : file.content?.revisionId
  const current =
    entries.find((e) => (e.id === ORIGINAL ? file.originalRevisionId : e.id) === committed) ??
    // A note never saved has its upload as its content.
    (yjs ? (entries.find((e) => e.kind === 'yjs') ?? entries[0]) : entries[0])
  if (current) current.current = true
  return entries
}

