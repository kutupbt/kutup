import { isAxiosError } from 'axios'
import type { AccountRoots } from '@kutup/crypto/accountRoots'
import { hashBlob } from '@kutup/crypto/contentHash'
import {
  contentHash as contentHashOf,
  folderHashKey,
  nameHash as nameHashOf,
  topLevelHashKey,
} from '@kutup/crypto/driveNames'
import { UploadNameTaken, type FreeName } from '@kutup/files/upload/streamUpload'
import api from '@kutup/session/client'
import { folderKeyAt, type KeyringFolder } from './keyring'
import { folderLocation, type DriveFile, type Folder } from './model'
import { randomBytes } from '@kutup/crypto/random'
import { canonicalName } from '@kutup/drive-source/names'

/**
 * Names unique in a folder (docs/plans/drive-unique-names.md). Every write
 * that names something sends the name's hash under its place's hash key —
 * the folder's, from its first key, or the account's for top-level folders
 * — and the server keeps the hashes apart without reading a name. A file's
 * content hash, under the same key, lets an upload of a file already there
 * be skipped.
 */

/** Where a name lives: in a folder, or at the account's top level. */
export type NamePlace = { kind: 'folder'; folder: KeyringFolder } | { kind: 'top'; roots: TopLevelRoots }

/** What the top-level hash key comes from: the account's current Drive root. */
type TopLevelRoots = Pick<AccountRoots, 'driveRoot' | 'driveGeneration'>

const folderKeys = new Map<string, Promise<Uint8Array>>()
let topKey: { driveRoot: string; key: Promise<Uint8Array> } | null = null

function hashKey(place: NamePlace): Promise<Uint8Array> {
  if (place.kind === 'top') {
    const { roots } = place
    if (topKey?.driveRoot !== roots.driveRoot) topKey = { driveRoot: roots.driveRoot, key: topLevelHashKey(roots) }
    return topKey.key
  }
  const { folder } = place
  // The first key, reached through the folder's history: the same through
  // every rotation, so the cache is per folder.
  let pending = folderKeys.get(folder.id)
  if (!pending) {
    pending = folderKeyAt(folder, 1).then((first) => folderHashKey(first, folder.id))
    pending.catch(() => folderKeys.delete(folder.id))
    folderKeys.set(folder.id, pending)
  }
  return pending
}

export const inFolder = (folder: KeyringFolder): NamePlace => ({ kind: 'folder', folder })
export const atTopLevel = (roots: TopLevelRoots): NamePlace => ({ kind: 'top', roots })

/** The hash `name` is kept unique by in `place`. */
export async function nameHashIn(place: NamePlace, name: string): Promise<string> {
  return nameHashOf(await hashKey(place), name)
}

/**
 * What a write naming something in `place` sends besides its hash: at the
 * top level, the Drive-root generation the hash key came from, which the
 * server records (docs/plans/identity-rotation.md §3); in a folder, nothing.
 */
export function hashGenerationOf(place: NamePlace): { nameHashGeneration?: number } {
  return place.kind === 'top' ? { nameHashGeneration: place.roots.driveGeneration } : {}
}

/** A write's name fields for `name` in `place`: its hash and, at the top level, the hash key's generation. */
export async function nameFieldsIn(place: NamePlace, name: string): Promise<{ nameHash: string; nameHashGeneration?: number }> {
  return { nameHash: await nameHashIn(place, name), ...hashGenerationOf(place) }
}

/**
 * A hash for a name nobody can compute: a file renamed by someone without
 * its folder's key (a file shared by itself). The name stays unique only
 * by chance until the owner renames or moves it — the owner may see two
 * items with the same name meanwhile, as Proton's keyless renames do.
 */
export function randomNameHash(): string {
  const bytes = randomBytes(32)
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/** The hash a file's content is recognised by in `folder`, from its SHA-256 (base64). */
export async function contentHashIn(folder: KeyringFolder, contentSha256: string): Promise<string> {
  return contentHashOf(await hashKey(inFolder(folder)), contentSha256)
}

// Shared with every Drive data source (docs/plans/drive-source.md).
export { canonicalName } from '@kutup/drive-source/names'

/** What holds a taken name, as the server says. */
export interface NameHolder {
  kind: 'file' | 'folder'
  id: string
  contentHash: string | null
}

/** The name is taken in that place (`409 nameTaken`). */
export class NameTaken extends Error {
  constructor(readonly holder: NameHolder | null) {
    super('an item with this name is already here')
  }
}

/** The holder of a `409 nameTaken` from a response body; null if it is not one. */
export function nameTakenFromBody(status: number, body: unknown): NameTaken | null {
  if (status !== 409 || !body || typeof body !== 'object') return null
  const { code, holder } = body as { code?: unknown; holder?: Partial<NameHolder> }
  if (code !== 'nameTaken') return null
  const valid = holder && (holder.kind === 'file' || holder.kind === 'folder') && typeof holder.id === 'string'
  return new NameTaken(valid ? { kind: holder.kind!, id: holder.id!, contentHash: holder.contentHash ?? null } : null)
}

/** `error` as a `NameTaken` when it is one (an API call or an upload refused for the name). */
export function asNameTaken(error: unknown): NameTaken | null {
  if (error instanceof NameTaken) return error
  if (error instanceof UploadNameTaken) return new NameTaken(error.holder)
  if (isAxiosError(error) && error.response) return nameTakenFromBody(error.response.status, error.response.data)
  return null
}

/** Whether `error` is the server's "name taken" (`DriveSource.isNameTaken`, `NameDialog`'s `nameTaken`). */
export function isNameTaken(error: unknown): boolean {
  return asNameTaken(error) !== null
}

/**
 * The first of `name (2)`, `name (3)`, … not in `taken` (canonical names);
 * a file's extension stays at the end. A name already ending in a number in
 * brackets counts on from it.
 */
export function freeName(name: string, taken: ReadonlySet<string>): string {
  if (!taken.has(canonicalName(name))) return name
  const dot = name.lastIndexOf('.')
  const [stem, extension] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, '']
  const numbered = /^(.*) \((\d+)\)$/.exec(stem)
  const base = numbered ? numbered[1] : stem
  for (let n = numbered ? Number(numbered[2]) + 1 : 2; ; n++) {
    const candidate = `${base} (${n})${extension}`
    if (!taken.has(canonicalName(candidate))) return candidate
  }
}

/**
 * `name`, then `name (2)`, `name (3)`, … (a file's extension stays at the
 * end; a name already ending in a number in brackets counts on from it):
 * the names `findAvailableName` tries, `count` of them from the `skip`th.
 */
export function numberedNames(name: string, skip: number, count: number): string[] {
  const dot = name.lastIndexOf('.')
  const [stem, extension] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, '']
  const numbered = /^(.*) \((\d+)\)$/.exec(stem)
  const base = numbered ? numbered[1] : stem
  const first = numbered ? Number(numbered[2]) : 1
  const names: string[] = []
  for (let i = skip; i < skip + count; i++) {
    const n = first + i
    names.push(n === first ? name : `${base} (${n})${extension}`)
  }
  return names
}

/** The most hashes one `available-hashes` call takes (Proton's batch). */
export const AVAILABLE_BATCH = 10
/** How many batches `findAvailableName` tries before giving up. */
const MAX_BATCHES = 100

/** Which of `hashes` (at most 10) are free in `place`, as the server says. */
export async function availableHashes(place: NamePlace, hashes: string[]): Promise<Set<string>> {
  const path = place.kind === 'top' ? '/drive/top-level-available-hashes' : `/drive/collections/${place.folder.id}/available-hashes`
  const { data } = await api.post<{ available: string[] }>(path, { hashes })
  return new Set(data.available)
}

/**
 * The first of `name`, `name (2)`, … free in `place`, with its hash: the
 * server is asked ten at a time (Proton's `findAvailableName`), so names
 * this device has not listed count too. With `skipName`, `name` itself is
 * known to be taken and is not asked about.
 */
export async function findAvailableName(
  place: NamePlace,
  name: string,
  opts: { skipName?: boolean } = {},
): Promise<{ name: string; hash: string }> {
  for (let batch = 0; batch < MAX_BATCHES; batch++) {
    const skip = batch * AVAILABLE_BATCH + (opts.skipName ? 1 : 0)
    const names = numberedNames(name, skip, AVAILABLE_BATCH)
    const hashes = await Promise.all(names.map((n) => nameHashIn(place, n)))
    const free = await availableHashes(place, hashes)
    const at = hashes.findIndex((h) => free.has(h))
    if (at >= 0) return { name: names[at], hash: hashes[at] }
  }
  throw new Error('no free name found')
}

/**
 * A new file whose name was taken while it uploaded commits under the next
 * free one in `folder`, as "Keep both" names it (`streamUpload`'s and
 * `resumeUpload`'s `freeName`): nothing is sent again.
 */
export function freeNameIn(folder: KeyringFolder): FreeName {
  return async (taken) => {
    const free = await findAvailableName(inFolder(folder), taken, { skipName: true })
    return { name: free.name, nameHash: free.hash }
  }
}

/** `name` without the ` (n)` `freeName` adds before its extension. */
export function unnumberedName(name: string): string {
  const dot = name.lastIndexOf('.')
  const [stem, extension] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, '']
  return `${stem.replace(/ \(\d+\)$/, '')}${extension}`
}

/** The canonical names in a folder: its files' and its subfolders'. */
export function namesIn(files: Pick<DriveFile, 'name'>[], subfolders: Pick<Folder, 'name'>[]): Set<string> {
  const names = new Set<string>()
  for (const item of [...files, ...subfolders]) if (item.name) names.add(canonicalName(item.name))
  return names
}

/** What is directly in a folder, as listed and decrypted. */
export interface FolderListing {
  files: DriveFile[]
  subfolders: Folder[]
}

/** What an upload of `file` into a folder comes to, against its listing. */
export type UploadPlan =
  /** The name is free. */
  | { kind: 'free' }
  /** A file with the name and the same content is there: nothing to send. */
  | { kind: 'same'; holder: DriveFile }
  /** Something else holds the name: the person chooses. `sha256`: the local file's, when it was read to compare. */
  | { kind: 'taken'; holder: { kind: 'file'; file: DriveFile } | { kind: 'folder'; folder: Folder }; sha256?: string }

/**
 * Whether `file` can go into `folder` under its name. A file with that name
 * and the same size whose content hash is known has the local file hashed
 * (SHA-256, the whole file read once) to tell an identical file from a
 * different one; one without a content hash (uploaded before this, or
 * edited since) is always a choice, never skipped silently.
 */
export async function planUpload(folder: Folder, file: File, listing: FolderListing, signal?: AbortSignal): Promise<UploadPlan> {
  const name = canonicalName(file.name)
  const subfolder = listing.subfolders.find((f) => f.name !== null && canonicalName(f.name) === name)
  if (subfolder) return { kind: 'taken', holder: { kind: 'folder', folder: subfolder } }
  const holder = listing.files.find((f) => f.name !== null && canonicalName(f.name) === name)
  if (!holder) return { kind: 'free' }
  if (holder.contentHash && holder.size === file.size && folder.key) {
    const digest = await hashBlob(file, signal)
    if ((await contentHashIn(folder, digest)) === holder.contentHash) return { kind: 'same', holder }
    return { kind: 'taken', holder: { kind: 'file', file: holder }, sha256: digest }
  }
  return { kind: 'taken', holder: { kind: 'file', file: holder } }
}

/**
 * Record what a just-uploaded file's content is recognised by in its folder
 * (`PUT /files/:id/content-hash`). Best effort: without it, a later upload
 * of the same file asks instead of being skipped. Folders on other servers
 * keep no content hash yet.
 */
export async function recordContentHash(folder: Folder, fileId: string, contentSha256: string | null): Promise<void> {
  if (!contentSha256 || !folder.key || folderLocation(folder).kind !== 'local') return
  try {
    await api.put(`/drive/files/${fileId}/content-hash`, { contentHash: await contentHashIn(folder, contentSha256) })
  } catch (error) {
    console.warn('names: could not record a content hash', error)
  }
}

/**
 * Upload `file` into `folder` under its name, sent with the name's hash;
 * if the server finds the name taken, under the next free name
 * (`name (2)`…, from `findAvailableName`) instead. For uploads that never
 * replace anything (a photo whose camera reused a name, a new document),
 * so nothing is asked. Its content hash is recorded once it is stored.
 */
export async function uploadUnderFreeName<T extends { fileId: string; contentSha256: string | null }>(
  folder: Folder,
  file: File,
  upload: (file: File, nameHash: string) => Promise<T>,
): Promise<T> {
  let attempt = file
  let hash = await nameHashIn(inFolder(folder), file.name)
  for (let tries = 0; ; tries++) {
    try {
      const uploaded = await upload(attempt, hash)
      await recordContentHash(folder, uploaded.fileId, uploaded.contentSha256)
      return uploaded
    } catch (error) {
      if (!asNameTaken(error) || tries >= 3) throw error
      const free = await findAvailableName(inFolder(folder), file.name, { skipName: true })
      hash = free.hash
      attempt = new File([file], free.name, { type: file.type, lastModified: file.lastModified })
    }
  }
}
