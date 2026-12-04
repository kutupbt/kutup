// What a public link's page needs (docs/plans/drive-source.md, "PR 2"): a third source,
// apart from DriveSource and SessionSource on purpose. The page runs with no account or
// session (Kutup takes the link's key from the URL fragment), and cannot reach account
// calls: the lint rule keeps useDriveSource and useSessionSource out of it.

import type { Playback, PlaybackFallback } from './source'

/** A file a public link shows, in Kutup's field names (its objects are these). */
export interface PublicFileView {
  row: { id: string; createdAt: string }
  /** Null when it could not be read (Kutup: the link's key did not open it). */
  name: string | null
  mimeType: string
  size: number
}

/** What a public link shows: a folder's files, or one file. */
export interface PublicShareView {
  shareType: 'collection' | 'file'
  /** Who shared it (`alice@example.org`). */
  ownerAccount: string
  files: PublicFileView[]
}

/** Why a link cannot be shown; the page says it in words. */
export type PublicFailure =
  | 'missingKey'
  | 'newerLink'
  | 'notFound'
  | 'expired'
  | 'removed'
  | 'blocked'
  | 'blockedLegal'
  | 'sharingOff'
  | 'signInRequired'
  | 'badKey'
  | 'waiting'
  | 'passwordRequired'
  | 'passwordWrong'
  | 'passwordLocked'
  | 'other'

/** Why a public link is reported: the reasons the report dialog offers. */
export const REPORT_REASONS = ['phishing', 'malware', 'illegal', 'abuse', 'other'] as const
export type ReportReason = (typeof REPORT_REASONS)[number]

/** A report of a public link to its server's administrators, sent without an account. */
export interface LinkReport {
  reason: ReportReason
  /** What the reporter wrote (trimmed; may be empty). */
  details: string
  /** The whole link, key included, when the reporter hands it over; null otherwise. */
  link: string | null
  /** A protected link's password, given with the link; null otherwise. */
  linkPassword: string | null
}

export interface PublicSource {
  /** What the link `token` shows; `password` for a protected link. */
  loadShare: (token: string, password?: string) => Promise<PublicShareView>
  /** Why loading failed, and when to try again (seconds), from the error loadShare threw. */
  failure: (error: unknown) => PublicFailure
  retryAfter: (error: unknown) => number | null
  /** Whether a file's content can be read here (downloaded, opened). */
  readable: (file: PublicFileView) => boolean
  /** Whether it can be streamed to a player (its content is known). */
  playable: (file: PublicFileView) => boolean
  /** Saves a file to this device. */
  download: (token: string, file: PublicFileView) => Promise<void>
  /** A video's or song's playback (as DriveSource's openPlayback). */
  openPlayback: (
    token: string,
    file: PublicFileView,
    signal?: AbortSignal,
    onProgress?: (read: number) => void,
    onFallback?: (next: PlaybackFallback) => void,
  ) => Promise<Playback>
  /** Capability `documents`: where an office document opens to be read; null without. */
  documentUrl: ((token: string, file: PublicFileView) => string) | null
  /**
   * Capability `reports`: reports a link to the server's administrators;
   * null where nobody receives reports (the page offers no Report button).
   */
  report: ((token: string, report: LinkReport) => Promise<void>) | null
}
