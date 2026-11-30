import type { ReactNode } from 'react'
import { DriveSourceContext, SessionSourceContext } from './context'
import type { SessionSource } from './session'
import type { DriveSource } from './source'

export function DriveSourceProvider({ source, children }: { source: DriveSource; children: ReactNode }) {
  return <DriveSourceContext.Provider value={source}>{children}</DriveSourceContext.Provider>
}

export function SessionSourceProvider({ session, children }: { session: SessionSource; children: ReactNode }) {
  return <SessionSourceContext.Provider value={session}>{children}</SessionSourceContext.Provider>
}
