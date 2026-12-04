import type { LinkReport } from '@kutup/drive-source/public'
import api from '@kutup/session/client'

/** Kutup's report of a public link: to this server's administrators (link_reports.rs). */
export async function reportPublicLink(token: string, report: LinkReport): Promise<void> {
  await api.post(`/drive/public-links/${encodeURIComponent(token)}/report`, report)
}
