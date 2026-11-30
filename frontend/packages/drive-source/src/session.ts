// What the Drive screens need from the signed-in session (docs/plans/drive-source.md,
// "PR 2"): data and capabilities only. The account's parts of the frame (user menu, app
// switcher, banner) are props of the frame, not part of this interface.

export interface SessionSource {
  /** The signed-in account's id: what the screens compare owners and uploaders with. */
  accountId: string
  /** Whether keyboard shortcuts are on (the person's preference). */
  useShortcutsEnabled: () => boolean
  /** Saves the preference (the switch waits for it). */
  setShortcutsEnabled: (on: boolean) => Promise<void>
  /**
   * Capability `passwords`: where "New password vault" in the New menu leads (Kutup Pass,
   * opened in that folder); null where there is no password app, and the item is not shown.
   */
  newPasswordUrl: ((folderId: string) => string) | null
}
