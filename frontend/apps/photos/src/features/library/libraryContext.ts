import type { MediaMetadataV1 } from '@kutup/crypto'
import { createContext, useContext } from 'react'
import type { useLibrary } from './library'
import type { Marks } from './marks'

export type Library = ReturnType<typeof useLibrary> & {
  /**
   * Upload photos and videos into the upload folder; `onUploaded` gets the
   * library's ids of them all (those already there too) once every one is
   * settled, as an album uploading into itself needs.
   */
  upload: (files: File[], onUploaded?: (ids: string[]) => void, details?: ReadonlyMap<File, MediaMetadataV1>) => Promise<void>
  /** Your favourites, archived and hidden photos. */
  marks: Marks
}

export const LibraryContext = createContext<Library | null>(null)

export function useLibraryContext(): Library {
  const library = useContext(LibraryContext)
  if (!library) throw new Error('useLibraryContext outside LibraryProvider')
  return library
}
