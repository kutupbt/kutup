import type { NavigateFunction } from 'react-router-dom'
import type { FileAddress } from '@kutup/drive-source/source'

/** Open a file where its source says: a route of this app, or another app's address. */
export function openAddress(navigate: NavigateFunction, address: FileAddress): void {
  if (address.kind === 'page') void navigate(address.path)
  else window.location.assign(address.url)
}
