import { useSyncExternalStore } from 'react'

/** Below Tailwind's `md`: a phone, where the sidebar is a sheet. */
const QUERY = '(max-width: 767px)'

/**
 * Whether the window is narrow (Proton's `viewportWidth['<=small']`): the
 * week and month views are for wider screens, so a phone shows one day.
 */
export function useNarrow(): boolean {
  return useSyncExternalStore(
    (listener) => {
      const media = window.matchMedia(QUERY)
      media.addEventListener('change', listener)
      return () => media.removeEventListener('change', listener)
    },
    () => window.matchMedia(QUERY).matches,
    () => false,
  )
}
