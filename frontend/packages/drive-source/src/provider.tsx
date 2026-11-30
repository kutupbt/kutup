import type { ReactNode } from 'react'
import { DriveSourceContext, PublicSourceContext, SessionSourceContext } from './context'
import type { PublicSource } from './public'
import type { SessionSource } from './session'
import type { DriveSource } from './source'

export function DriveSourceProvider({ source, children }: { source: DriveSource; children: ReactNode }) {
  return <DriveSourceContext.Provider value={source}>{children}</DriveSourceContext.Provider>
}

export function SessionSourceProvider({ session, children }: { session: SessionSource; children: ReactNode }) {
  return <SessionSourceContext.Provider value={session}>{children}</SessionSourceContext.Provider>
}

export function PublicSourceProvider({ source, children }: { source: PublicSource; children: ReactNode }) {
  return <PublicSourceContext.Provider value={source}>{children}</PublicSourceContext.Provider>
}
