/**
 * Whether a key press may be an app's shortcut (Proton's `isBusy`): not while
 * typing, not with a dialog or menu open, not with a modifier. Whether
 * shortcuts are on is the caller's to add: Kutup's apps ask the account
 * (`@kutup/session/shortcuts`, `isShortcutKey`), the Drive screens their
 * SessionSource (docs/plans/drive-source.md, PR 2).
 */
export function isShortcutPress(event: KeyboardEvent): boolean {
  if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return false
  const target = event.target
  if (target instanceof HTMLElement && (target.isContentEditable || target.closest('input, textarea, select, [role="dialog"], [role="alertdialog"], [role="menu"]'))) {
    return false
  }
  return !document.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="menu"][data-state="open"]')
}
