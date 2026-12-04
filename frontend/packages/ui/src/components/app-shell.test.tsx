import { render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { AppShell } from './app-shell'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))

function shell(lockup?: ReactNode) {
  return render(
    <MemoryRouter>
      <AppShell appName="Drive" lockup={lockup} nav={null}>
        <p>page</p>
      </AppShell>
    </MemoryRouter>,
  )
}

describe("AppShell's lockup", () => {
  it("is Kutup's by default: the mark, Kutup and the app's name", () => {
    shell()
    expect(screen.getAllByText('Kutup').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Drive').length).toBeGreaterThan(0)
  })

  it("is the app's own where it gives one", () => {
    shell(<span>Another app</span>)
    expect(screen.getAllByText('Another app').length).toBeGreaterThan(0)
    expect(screen.queryByText('Kutup')).toBeNull()
  })
})
