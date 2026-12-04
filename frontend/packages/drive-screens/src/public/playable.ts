import type { PublicFileView, PublicSource } from '@kutup/drive-source/public'
import { chooseViewer } from '@kutup/editors/viewers/dispatch'

/** Whether a public link's file plays here: video and audio do, where the source can stream it. */
export function playsInPublicPlayer(source: PublicSource, file: PublicFileView): boolean {
  const kind = file.name && source.playable(file) ? chooseViewer(file.name)?.kind : undefined
  return kind === 'video' || kind === 'audio'
}
