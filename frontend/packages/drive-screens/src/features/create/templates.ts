import { newDocument, uniqueName, type DocumentKind, type NewDocument } from '@kutup/drive-source/documents'
import { encodeListJson, LIST_EXTENSION, LIST_MIME } from '@kutup/map/list'

// What "New → …" creates. Each is an ordinary encrypted upload of a small
// starting file; the editors take it from there. The documents are the
// Office home's too (@kutup/drive-core/documents); a map is Drive's and
// Maps' alone.

// The kinds are the source contract's (`@kutup/drive-source/documents`).
export { NEW_DOCUMENTS, type NewDocument } from '@kutup/drive-source/documents'

export { uniqueName }

export function newDocumentFile(type: NewDocument, baseName: string, taken: Iterable<string>): File {
  if (type !== 'map') return newDocument(type satisfies DocumentKind, baseName, taken)
  const name = uniqueName(baseName, LIST_EXTENSION, taken)
  return new File([encodeListJson([]).slice()], name, { type: LIST_MIME })
}
