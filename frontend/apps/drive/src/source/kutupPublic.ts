// Kutup's PublicSource (docs/plans/drive-source.md, "PR 2"): today's public link code,
// unchanged. The link's key stays in the URL fragment and in this code; the page only
// gets the views, the decisions and the actions.

import type { PublicFileView, PublicSource } from '@kutup/drive-source/public'
import { publicDocumentUrl } from '@kutup/editors/paths'
import {
  downloadPublicFile,
  loadShare,
  openPublicFilePlayback,
  publicFailure,
  publicRetryAfter,
  type PublicFile,
} from '@kutup/editors/public/share'
import { loadAppDirectory } from '@kutup/session/apps'
import { reportPublicLink } from '@kutup/drive-core/linkReports'

// The page only ever holds files this source gave it: Kutup's own objects.
const kutup = (file: PublicFileView) => file as PublicFile

export const kutupPublicSource: PublicSource = {
  // The app origins first: a document's address on Office comes from them.
  loadShare: async (token, password) => (await loadAppDirectory(), loadShare(token, password)),
  failure: publicFailure,
  retryAfter: publicRetryAfter,
  readable: (file) => Boolean(kutup(file).fileKey),
  playable: (file) => Boolean(kutup(file).fileKey && kutup(file).content),
  download: (token, file) => downloadPublicFile(token, kutup(file)),
  openPlayback: (token, file, signal, onProgress, onFallback) => openPublicFilePlayback(token, kutup(file), signal, onProgress, onFallback),
  // Office reads the document with the link's key, from the fragment.
  documentUrl: (token, file) => publicDocumentUrl(token, file.row.id, window.location.hash),
  report: reportPublicLink,
}
