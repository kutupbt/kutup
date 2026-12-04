import type { NavigateFunction } from 'react-router-dom'
import { isListName } from '@kutup/map/list'
import { appUrl } from '@kutup/session/apps'
import { getClientType } from '@kutup/session/client'
import type { Folder } from '@kutup/drive-core/model'
import type { FileAddress } from '@kutup/drive-source/source'
import { isVaultName, opensInOffice } from '@kutup/drive-core/editorKind'

// Each file has one address, whichever app it was opened from
// (docs/architecture.md, "File editor route"): what is edited opens in Office —
// notes and code, office documents, PDFs, whiteboards — a place list in
// Maps, a KeePass vault in Pass, and anything else (photos, videos, audio,
// other files) in Drive.

/** The app a file opens in. */
export type FileApp = 'drive' | 'office' | 'maps' | 'pass'

/** The apps that hold the file page: Drive and Office. */
export type FilePageApp = Exclude<FileApp, 'maps' | 'pass'>

type FolderPlace = Partial<Pick<Folder, 'source' | 'remoteShareId' | 'remoteFileShareId'>>

/**
 * The app `name` opens in. A vault on another server stays in Drive: Pass
 * opens this server's vaults only.
 */
export function appFor(name: string | null, folder?: FolderPlace): FileApp {
  if (!name) return 'drive'
  if (isListName(name)) return 'maps'
  if (isVaultName(name)) return folder && (folder.remoteFileShareId || (folder.source === 'remote' && folder.remoteShareId)) ? 'drive' : 'pass'
  if (opensInOffice(name)) return 'office'
  return 'drive'
}

/** Where a vault opens: its page in Pass. */
export function passVaultUrl(fileId: string): string {
  return appUrl('pass', `/v/${fileId}`)
}

/** The app this page belongs to. */
export function currentApp(): FilePageApp {
  return getClientType() === 'web-office' ? 'office' : 'drive'
}

/** Where `from` came from, when it is one of the apps the back button knows. */
export function openedFrom(value: string | null): FilePageApp | null {
  return value === 'drive' || value === 'office' ? value : null
}

/** A folder's page in Drive: the Drive screens' route (`@kutup/drive-source/routes`). */
export { folderPath } from '@kutup/drive-source/routes'

/** A file's page, in whichever of Drive and Office opens it: the same path in both. */
export function filePath(folder: Pick<Folder, 'id' | 'source'>, fileId: string): string {
  if (folder.source === 'file') return `/shared/file/${fileId}`
  return `/file/${folder.id}/${fileId}`
}

/**
 * Where a place list opens: in the Maps app (docs/plans/maps.md, step 4).
 * Opened from Drive, it is marked so that its back button returns to the
 * folder.
 */
export function mapsListUrl(folder: Pick<Folder, 'id' | 'source' | 'remoteShareId'>, fileId: string, fromDrive = true): string {
  const path = folder.source === 'file'
    ? `/shared/${fileId}`
    : folder.source === 'remote' && folder.remoteShareId
      ? `/remote/${folder.remoteShareId}/${fileId}`
      : `/lists/${folder.id}/${fileId}`
  return appUrl('maps', fromDrive ? `${path}?from=drive` : path)
}

/**
 * A file's address in the app that opens it, marked with the app it was
 * opened from (`from`) so that its back button returns there.
 */
export function fileUrl(folder: Pick<Folder, 'id' | 'source' | 'remoteShareId'> & FolderPlace, file: { id: string; name: string | null }, from: FilePageApp): string {
  const app = appFor(file.name, folder)
  if (app === 'maps') return mapsListUrl(folder, file.id, from === 'drive')
  if (app === 'pass') return passVaultUrl(file.id)
  return appUrl(app, `${filePath(folder, file.id)}?from=${from}`)
}

/**
 * Where a file opens from this app (Kutup's `DriveSource.fileAddress`): its
 * page here when this app opens it, otherwise its address in the app that
 * does.
 */
export function kutupFileAddress(folder: Pick<Folder, 'id' | 'source' | 'remoteShareId'> & FolderPlace, file: { id: string; name: string | null }): FileAddress {
  const here = currentApp()
  return appFor(file.name, folder) === here
    ? { kind: 'page', path: filePath(folder, file.id) }
    : { kind: 'url', url: fileUrl(folder, file, here) }
}

/** Open a file: on this page when this app opens it, otherwise in the app that does. */
export function openFile(navigate: NavigateFunction, folder: Pick<Folder, 'id' | 'source' | 'remoteShareId'> & FolderPlace, file: { id: string; name: string | null }): void {
  const address = kutupFileAddress(folder, file)
  if (address.kind === 'page') void navigate(address.path)
  else window.location.assign(address.url)
}

/**
 * A public link's folder page, in Drive. `hash` is the link's fragment
 * (`#v1.…`): the key goes along, never through a server.
 */
export function publicFolderUrl(token: string, hash: string): string {
  return appUrl('drive', `/s/${encodeURIComponent(token)}${hash}`)
}

/** A document in a public link's folder, on Office; `hash` as above. */
export function publicDocumentUrl(token: string, fileId: string, hash: string): string {
  return appUrl('office', `/s/${encodeURIComponent(token)}/${encodeURIComponent(fileId)}${hash}`)
}
