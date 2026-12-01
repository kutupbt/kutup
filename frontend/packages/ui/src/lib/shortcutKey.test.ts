import { afterEach, describe, expect, it } from 'vitest'
import { isShortcutPress } from './shortcutKey'

function press(key: string, target: Element = document.body, init: KeyboardEventInit = {}): KeyboardEvent {
  const event = new KeyboardEvent('keydown', { key, bubbles: true, ...init })
  Object.defineProperty(event, 'target', { value: target })
  return event
}

afterEach(() => {
  document.body.innerHTML = ''
})

describe('isShortcutPress', () => {
  it('takes a plain key on the page', () => {
    expect(isShortcutPress(press('w'))).toBe(true)
  })

  it('never takes a key typed into a field, with a modifier, or with a dialog or menu open', () => {
    // (jsdom has no isContentEditable: an editable element is not checked here.)
    const input = document.createElement('input')
    document.body.append(input)
    expect(isShortcutPress(press('w', input))).toBe(false)
    expect(isShortcutPress(press('w', document.body, { ctrlKey: true }))).toBe(false)
    expect(isShortcutPress(press('w', document.body, { metaKey: true }))).toBe(false)
    expect(isShortcutPress(press('w', document.body, { altKey: true }))).toBe(false)
    const menu = document.createElement('div')
    menu.setAttribute('role', 'menu')
    menu.setAttribute('data-state', 'open')
    document.body.append(menu)
    expect(isShortcutPress(press('w'))).toBe(false)
  })
})
