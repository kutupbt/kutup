// Kutup's SessionSource (docs/plans/drive-source.md, "PR 2"): today's session code,
// unchanged: the signed-in account, the shortcuts preference, and Kutup Pass for a new
// password vault.

import type { SessionSource } from '@kutup/drive-source/session'
import { appUrl } from '@kutup/session/apps'
import { setShortcutsEnabled, useShortcutsEnabled } from '@kutup/session/shortcuts'

/** The session source for the signed-in account `accountId`. */
export function kutupSessionSource(accountId: string): SessionSource {
  return {
    accountId,
    useShortcutsEnabled,
    setShortcutsEnabled,
    // A password vault is made in Pass, which asks for its password (Drive holds no vault
    // keys); Pass opens it in this folder.
    newPasswordUrl: (folderId) => appUrl('pass', `/new?folder=${encodeURIComponent(folderId)}`),
  }
}
