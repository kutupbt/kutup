// @vitest-environment jsdom
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { PublicNotice } from './PublicNotice'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))

// jsdom has no ResizeObserver (the dialog's fields measure themselves); sizing is not what is tested here.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
}

describe('PublicNotice', () => {
  it('offers a report where the server receives them', () => {
    render(<PublicNotice owner="alice" token="t1" report={vi.fn()} />)
    fireEvent.click(screen.getByRole('button', { name: 'reportLink.button' }))
    expect(screen.getByRole('dialog')).toBeTruthy()
    expect(screen.getByText('reportLink.title')).toBeTruthy()
  })

  it('offers none where nobody receives them: no button, no dialog', () => {
    render(<PublicNotice owner="alice" token="t1" report={null} />)
    expect(screen.getByTestId('public-notice')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'reportLink.button' })).toBeNull()
    expect(screen.queryByRole('dialog')).toBeNull()
  })
})
