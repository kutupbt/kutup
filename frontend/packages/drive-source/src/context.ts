// The app passes its DriveSource once, at the top (DriveSourceProvider); the
// screens read it here.

import { createContext, useContext } from 'react'
import type { PublicSource } from './public'
import type { SessionSource } from './session'
import type { DriveSource } from './source'

export const DriveSourceContext = createContext<DriveSource | null>(null)

export function useDriveSource(): DriveSource {
  const source = useContext(DriveSourceContext)
  if (!source) throw new Error('useDriveSource outside DriveSourceProvider')
  return source
}

export const SessionSourceContext = createContext<SessionSource | null>(null)

export function useSessionSource(): SessionSource {
  const session = useContext(SessionSourceContext)
  if (!session) throw new Error('useSessionSource outside SessionSourceProvider')
  return session
}

export const PublicSourceContext = createContext<PublicSource | null>(null)

export function usePublicSource(): PublicSource {
  const source = useContext(PublicSourceContext)
  if (!source) throw new Error('usePublicSource outside PublicSourceProvider')
  return source
}
