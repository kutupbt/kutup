import { FileSpreadsheet, FileText, FileType, FolderPlus, FolderUp, KeyRound, MapPin, PenTool, Presentation, Upload } from 'lucide-react'
import { useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { toast } from 'sonner'
import { filesToFolderEntries } from '@kutup/files/upload/uploadFolder'
import { NameDialog } from '@kutup/drive-ui/NameDialog'
import { useDriveSource, useSessionSource } from '@kutup/drive-source/context'
import type { FolderView } from '@kutup/drive-source/source'
import { openAddress } from '../drive/openAddress'
import type { ExplorerAction } from '../explorer/Explorer'
import { newDocumentFile, type NewDocument } from './templates'

const DOCUMENTS: { type: NewDocument; icon: ReactNode }[] = [
  { type: 'note', icon: <FileText /> },
  { type: 'document', icon: <FileType /> },
  { type: 'spreadsheet', icon: <FileSpreadsheet /> },
  { type: 'presentation', icon: <Presentation /> },
  { type: 'whiteboard', icon: <PenTool /> },
  { type: 'map', icon: <MapPin /> },
]

/** The documents the New menu offers: those the source can open, in the menu's order. */
export function offeredDocuments(kinds: readonly NewDocument[]): { type: NewDocument; icon: ReactNode }[] {
  return DOCUMENTS.filter((d) => kinds.includes(d.type))
}

/**
 * What can be made in a folder: a subfolder, uploads, new documents. Shared
 * by the sidebar's New button and the right-click menu on empty space, so
 * both offer exactly the same things. Only what the folder allows is
 * offered — no subfolders in a folder shared with you (the server refuses
 * them), no documents in a folder on another server (the editors cannot
 * open it yet), and only the documents the source can open
 * (`capabilities.newDocuments`): with none, folders and uploads alone.
 *
 * `elements` (the file pickers and the folder-name dialog) must be rendered
 * by the caller.
 */
export function useCreateActions(target: FolderView | null): {
  actions: ExplorerAction[]
  busy: boolean
  elements: ReactNode
} {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const source = useDriveSource()
  const { newPasswordUrl } = useSessionSource()
  const { uploadFiles, uploadDirectory, settled, createFile } = source.useUploadActions()
  const createFolder = source.useCreateFolder()
  const [naming, setNaming] = useState(false)
  const [creating, setCreating] = useState<NewDocument | null>(null)
  const filesInput = useRef<HTMLInputElement>(null)
  const folderInput = useRef<HTMLInputElement>(null)

  if (!target || !source.isOpen(target) || !target.canUpload) return { actions: [], busy: false, elements: null }
  const folder = target

  async function createDocument(type: NewDocument) {
    setCreating(type)
    try {
      const file = newDocumentFile(type, t(`newMenu.untitled.${type}`), await source.namesIn(folder))
      const uploaded = await createFile(folder, file)
      settled()
      if (uploaded) openAddress(navigate, source.fileAddress(folder, { id: uploaded.fileId, name: file.name }))
    } catch {
      toast.error(t('newMenu.createFailed'))
    } finally {
      setCreating(null)
    }
  }

  const actions: ExplorerAction[] = []
  if (folder.canManage) {
    actions.push({ id: 'new-folder', label: t('newMenu.folder'), icon: <FolderPlus />, onSelect: () => setNaming(true) })
  }
  actions.push({ id: 'upload-files', label: t('newMenu.uploadFiles'), icon: <Upload />, onSelect: () => filesInput.current?.click() })
  if (folder.canManage) {
    actions.push({ id: 'upload-folder', label: t('newMenu.uploadFolder'), icon: <FolderUp />, onSelect: () => folderInput.current?.click() })
  }
  if (folder.source !== 'remote') {
    offeredDocuments(source.capabilities.newDocuments).forEach(({ type, icon }, i) =>
      actions.push({
        id: `new-${type}`,
        label: t(`newMenu.documents.${type}`),
        icon,
        onSelect: () => void createDocument(type),
        separated: i === 0,
      }),
    )
  }
  // A password vault is made in the password app (capability `passwords`), which
  // asks for its password (Drive holds no vault keys) and opens it in this folder.
  if (newPasswordUrl && (folder.source === 'owned' || folder.source === 'shared')) {
    actions.push({
      id: 'new-vault',
      label: t('newMenu.vault'),
      icon: <KeyRound />,
      onSelect: () => window.location.assign(newPasswordUrl(folder.id)),
    })
  }

  const elements = (
    <>
      <input
        ref={filesInput}
        type="file"
        multiple
        hidden
        onChange={(e) => {
          const files = Array.from(e.target.files ?? [])
          e.target.value = ''
          if (files.length) uploadFiles(folder, files)
        }}
      />
      <input
        ref={folderInput}
        type="file"
        hidden
        // Non-standard but universal: pick a directory, get its files with relative paths.
        {...({ webkitdirectory: '' } as Record<string, string>)}
        onChange={(e) => {
          const files = Array.from(e.target.files ?? [])
          e.target.value = ''
          const entries = filesToFolderEntries(files)
          if (entries.length) uploadDirectory(folder, entries, entries[0]?.relativePath[0] ?? files[0].name)
        }}
      />
      <NameDialog
        nameTaken={source.isNameTaken}
        open={naming}
        title={t('newMenu.folderTitle')}
        initial={t('newMenu.untitledFolder')}
        submit={t('newMenu.create')}
        creating
        pending={createFolder.isPending}
        error={createFolder.error}
        onClose={() => {
          setNaming(false)
          createFolder.reset()
        }}
        onSubmit={(name) => createFolder.mutate({ parent: folder, name }, { onSuccess: () => setNaming(false) })}
      />
    </>
  )

  return { actions, busy: creating !== null, elements }
}
