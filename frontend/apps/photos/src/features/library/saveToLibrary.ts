import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import type { MediaMetadataV1 } from '@kutup/crypto'
import { readPhoto } from '../timeline/downloads'
import { filesOf, type Photo } from './library'
import { useLibraryContext } from './libraryContext'

// Save a photo someone shared with you into your own library (Proton's
// "Save to my photos"): its content is read and uploaded as a new photo of
// yours, with the original's details (date, place, caption). A live photo
// comes with its video. One your library already has is skipped, as any
// upload of the same photo is.

/** Photos among `photos` that are someone else's: those that can be saved. */
export function notYours(photos: readonly Photo[]): Photo[] {
  return photos.filter((p) => p.folder.source !== 'owned')
}

export function useSaveToLibrary(): (photos: readonly Photo[]) => Promise<void> {
  const { t } = useTranslation()
  const { upload } = useLibraryContext()
  return useCallback(
    async (photos: readonly Photo[]) => {
      const chosen = notYours(photos)
      if (!chosen.length) return
      const files: File[] = []
      const details = new Map<File, MediaMetadataV1>()
      try {
        for (const photo of chosen) {
          for (const part of filesOf(photo)) {
            const name = part.file.name ?? 'photo'
            const file = new File([await readPhoto(part)], name, { type: part.file.mimeType })
            files.push(file)
            if (part.media) details.set(file, part.media)
          }
        }
      } catch {
        toast.error(t('saveToLibrary.readFailed'))
        return
      }
      await upload(files, (ids) => (ids.length ? toast.success(t('saveToLibrary.saved', { count: chosen.length })) : toast.error(t('saveToLibrary.failed'))), details)
    },
    [t, upload],
  )
}
