import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, renderHook, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { useKutupSetVersionRetention, useKutupVersionRetention } from './versions'

const get = vi.hoisted(() => vi.fn())
const patch = vi.hoisted(() => vi.fn())
vi.mock('@kutup/session/client', () => ({ default: { get, patch } }))

function setup() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  return { queryClient, wrapper }
}

// The settings page and the version dialog read retention through the source; Kutup's keeps
// today's query (key ['me'], GET /account) so the cache and its invalidation are unchanged.
describe("Kutup's version retention", () => {
  it('offers the administrators\' periods with the account\'s own, sorted, from the same query as before', async () => {
    get.mockResolvedValue({ data: { versionRetentionDays: 45, versionRetentionChoices: [90, 30, 365] } })
    const { queryClient, wrapper } = setup()
    const { result } = renderHook(() => useKutupVersionRetention(), { wrapper })
    await waitFor(() => expect(result.current.data).toBeDefined())
    expect(result.current.data).toEqual({ days: 45, choices: [30, 45, 90, 365] })
    expect(get).toHaveBeenCalledWith('/account')
    expect(queryClient.getQueryData(['me'])).toEqual({ versionRetentionDays: 45, versionRetentionChoices: [90, 30, 365] })
  })

  it('saves a new period to the account and refreshes it', async () => {
    patch.mockResolvedValue({ data: {} })
    const { queryClient, wrapper } = setup()
    const invalidate = vi.spyOn(queryClient, 'invalidateQueries')
    const { result } = renderHook(() => useKutupSetVersionRetention(), { wrapper })
    await act(() => result.current.mutateAsync(90))
    expect(patch).toHaveBeenCalledWith('/account', { versionRetentionDays: 90 })
    expect(invalidate).toHaveBeenCalledWith({ queryKey: ['me'] })
  })
})
