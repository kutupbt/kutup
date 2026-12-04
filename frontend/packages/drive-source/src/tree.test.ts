import { describe, expect, it } from 'vitest'
import { isFixed, mayRemove } from './tree'

const folder = (over: { isRoot?: boolean; fixed?: boolean; canManage?: boolean } = {}) => ({ isRoot: false, canManage: true, ...over })

describe('fixed folders', () => {
  it('are the root and the tops of places', () => {
    expect(isFixed(folder())).toBe(false)
    expect(isFixed(folder({ fixed: false }))).toBe(false)
    expect(isFixed(folder({ isRoot: true }))).toBe(true)
    expect(isFixed(folder({ fixed: true }))).toBe(true)
  })

  it('are never renamed or moved to trash, whatever one may manage', () => {
    expect(mayRemove(folder())).toBe(true)
    expect(mayRemove(folder({ canManage: false }))).toBe(false)
    expect(mayRemove(folder({ fixed: true }))).toBe(false)
    expect(mayRemove(folder({ isRoot: true }))).toBe(false)
  })
})
