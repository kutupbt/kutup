// A player's state around an `open` function (moved unchanged from drive-core, which
// re-exports it): what both the signed-in screens and the public pages play with.

import { useEffect, useState } from 'react'
import type { Playback, PlaybackFallback } from './source'

export type PlaybackState = { kind: 'loading'; read: number } | Playback | { kind: 'failed' }

/**
 * What `open` gives while `enabled`, closed when `key` changes or the
 * component goes. `key` names what is played (a file and its content). A
 * stream that fails before it plays becomes what `open`'s `onFallback`
 * hands over.
 */
export function usePlaybackOf(
  open: (signal: AbortSignal, onProgress: (read: number) => void, onFallback: (next: PlaybackFallback) => void) => Promise<Playback>,
  key: string,
  enabled = true,
): PlaybackState {
  const [state, setState] = useState<PlaybackState>({ kind: 'loading', read: 0 })
  useEffect(() => {
    if (!enabled) return
    const controller = new AbortController()
    let opened: Playback | null = null
    let alive = true
    setState({ kind: 'loading', read: 0 })
    open(
      controller.signal,
      (read) => alive && setState({ kind: 'loading', read }),
      // The first playback's close ends what replaced it.
      (next) => alive && setState(next),
    ).then(
      (playback) => {
        opened = playback
        if (!alive) {
          if (playback.kind === 'ready') playback.close()
          return
        }
        setState(playback)
      },
      () => alive && setState({ kind: 'failed' }),
    )
    return () => {
      alive = false
      controller.abort()
      if (opened?.kind === 'ready') opened.close()
    }
    // What is played is named by `key`; `open` is a new closure each render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, enabled])
  return state
}
