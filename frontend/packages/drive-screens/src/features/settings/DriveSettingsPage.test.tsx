import { QueryClient, QueryClientProvider, type UseQueryResult } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { DriveSourceProvider, SessionSourceProvider } from '@kutup/drive-source/provider'
import type { SessionSource } from '@kutup/drive-source/session'
import type { DriveSource, VersionRetention } from '@kutup/drive-source/source'
import { DriveSettingsPage } from './DriveSettingsPage'

vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))

const session: SessionSource = { accountId: 'me', useShortcutsEnabled: () => true, setShortcutsEnabled: () => Promise.resolve(), newPasswordUrl: null }

function renderWith(retention: UseQueryResult<VersionRetention> | null) {
  const drive = {
    useVersionRetention: () => retention,
    useSetVersionRetention: () => ({ mutate: vi.fn(), isPending: false, isError: false, error: null }),
  } as unknown as DriveSource
  render(
    <QueryClientProvider client={new QueryClient()}>
      <SessionSourceProvider session={session}>
        <DriveSourceProvider source={drive}>
          <DriveSettingsPage />
        </DriveSourceProvider>
      </SessionSourceProvider>
    </QueryClientProvider>,
  )
}

describe('Drive settings: version retention', () => {
  it('shows the period where the source has the setting', () => {
    renderWith({ data: { days: 30, choices: [30, 90] }, isError: false, error: null } as unknown as UseQueryResult<VersionRetention>)
    expect(screen.getByTestId('drive-version-retention')).toBeInTheDocument()
  })

  it('shows nothing about versions where the source has no such setting', () => {
    renderWith(null)
    expect(screen.queryByTestId('drive-version-retention')).toBeNull()
    expect(screen.queryByText('settings.versions.title')).toBeNull()
    expect(screen.getByText('settings.view.title')).toBeInTheDocument()
  })
})
