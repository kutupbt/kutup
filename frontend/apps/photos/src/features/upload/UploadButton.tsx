import { FolderUp, Upload } from 'lucide-react'
import { useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@kutup/ui/components/button'
import { useLibraryContext } from '../library/libraryContext'

/** Media types the pickers offer, and Google Takeout's `.json` sidecars (read, not uploaded). */
const ACCEPT = 'image/*,video/*,.heic,.heif,.dng,.cr2,.cr3,.nef,.arw,.raf,.orf,.rw2,.json'

/**
 * Pick photos and videos, or a folder of them (a Google Takeout export with
 * its sidecars), to upload into the upload folder.
 */
export function UploadButton() {
  const { t } = useTranslation()
  const { upload, preferences } = useLibraryContext()
  const input = useRef<HTMLInputElement>(null)
  const folder = useRef<HTMLInputElement>(null)
  const take = (target: HTMLInputElement) => {
    const files = [...(target.files ?? [])]
    target.value = ''
    if (files.length) void upload(files)
  }
  return (
    <>
      <Button className="w-full justify-start" disabled={!preferences} onClick={() => input.current?.click()}>
        <Upload /> {t('upload.button')}
      </Button>
      <Button variant="ghost" size="sm" className="mt-1 w-full justify-start" disabled={!preferences} onClick={() => folder.current?.click()} data-testid="upload-folder">
        <FolderUp /> {t('upload.folder')}
      </Button>
      <input
        ref={folder}
        type="file"
        multiple
        // A folder and everything in it (Chromium, Firefox, Safari).
        {...{ webkitdirectory: '' }}
        className="sr-only"
        tabIndex={-1}
        aria-hidden
        onChange={(e) => take(e.target)}
      />
      <input
        ref={input}
        type="file"
        multiple
        accept={ACCEPT}
        className="sr-only"
        tabIndex={-1}
        aria-hidden
        onChange={(e) => take(e.target)}
      />
    </>
  )
}
