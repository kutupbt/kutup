// The pure half of a file's version history (no network): what an entry
// is, which file holds Yjs state, who may delete an entry and the groups
// the history is shown in. The Drive screens use these without loading
// `@kutup/collab/api`; `./history` adds reading the history from the server.

import type { AccountRef } from '@kutup/crypto/accountRef'
import { editorKindFor } from '@kutup/drive-core/editorKind'
import { isListName } from '@kutup/map/list'

/** The id `DELETE …/versions/{vid}` takes for the original upload. */
export const ORIGINAL = 'original'

export interface HistoryEntry {
  /** A version id, or {@link ORIGINAL} for the first upload. */
  id: string
  /** `file`: the whole file; `yjs`: a note's (or code file's, place list's) saved state. */
  kind: 'file' | 'yjs'
  createdAt: string
  /** Who saved it, by permanent id: on this server, or `remoteAuthor` on another one. */
  authorAccountId: string | null
  remoteAuthor: AccountRef | null
  /** As stored (sealed): what it counts towards storage. */
  sizeBytes: number
  label: string | null
  keepForever: boolean
  keyGeneration: number
  revisionContentEnvelope: string | null
  /** What the file holds now. */
  current: boolean
}

/** Whether a file's content is Yjs state (a note or code file, a place list), not its bytes. */
export function holdsYjsState(name: string | null): boolean {
  return name !== null && (editorKindFor(name) === 'text' || isListName(name))
}

/**
 * Who may delete `entry` (the server's rule, `DELETE …/versions/{vid}`):
 * the file's owner, or whoever saved it (the original: whoever uploaded
 * it); never the current content, and the original only once a whole-file
 * version replaced it.
 */
export function mayDeleteEntry(
  entry: HistoryEntry,
  history: readonly HistoryEntry[],
  me: string,
  owner: string,
): boolean {
  if (entry.current) return false
  if (entry.id === ORIGINAL && !history.some((e) => e.kind === 'file' && e.id !== ORIGINAL)) return false
  return me === owner || (entry.remoteAuthor === null && entry.authorAccountId === me)
}

export interface HistoryGroup<E = HistoryEntry> {
  /** `today`, `yesterday`, `weekday`, `lastWeek`, `month` or `year`: what the title says. */
  kind: 'today' | 'yesterday' | 'weekday' | 'lastWeek' | 'month' | 'year'
  /** Stable key (`d3`, `m10`, `2025`). */
  key: string
  /** The day, month or year it names, for the title (`weekday`, `month`, `year`). */
  date: Date
  entries: E[]
}

function startOfDay(date: Date): Date {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate())
}

/** Monday of the week `date` is in (weeks start on Monday, as in Turkey and most of Europe). */
function startOfWeek(date: Date): Date {
  const day = startOfDay(date)
  day.setDate(day.getDate() - ((day.getDay() + 6) % 7))
  return day
}

/**
 * The earlier versions in groups, as Proton's `getCategorizedRevisions`:
 * today, yesterday, each other day of this week, last week, each other month
 * of this year, then each year. Order kept (newest first).
 */
export function groupHistory<E extends { createdAt: string } = HistoryEntry>(entries: readonly E[], now = new Date()): HistoryGroup<E>[] {
  const today = startOfDay(now).getTime()
  const yesterday = new Date(today)
  yesterday.setDate(yesterday.getDate() - 1)
  const thisWeek = startOfWeek(now)
  const lastWeek = new Date(thisWeek)
  lastWeek.setDate(lastWeek.getDate() - 7)
  const groups = new Map<string, HistoryGroup<E>>()
  for (const entry of entries) {
    const at = new Date(entry.createdAt)
    const day = startOfDay(at).getTime()
    let kind: HistoryGroup<E>['kind']
    let key: string
    if (day >= today) [kind, key] = ['today', 'today']
    else if (day >= yesterday.getTime()) [kind, key] = ['yesterday', 'yesterday']
    else if (day >= thisWeek.getTime()) [kind, key] = ['weekday', `d${at.getDay()}`]
    else if (day >= lastWeek.getTime()) [kind, key] = ['lastWeek', 'lastWeek']
    else if (at.getFullYear() === now.getFullYear()) [kind, key] = ['month', `m${at.getMonth()}`]
    else [kind, key] = ['year', String(at.getFullYear())]
    const group = groups.get(key)
    if (group) group.entries.push(entry)
    else groups.set(key, { kind, key, date: at, entries: [entry] })
  }
  return [...groups.values()]
}
