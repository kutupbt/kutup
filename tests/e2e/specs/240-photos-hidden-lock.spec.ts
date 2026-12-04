import { expect, test } from '../fixtures/test'
import { appUrl, newAccount, registerAccount, submitThroughRateLimit } from '../fixtures/apps'

// Photos' Hidden behind the account's PIN, or its password without one
// (Ente's gate; docs/plans/account-pin.md). A right answer holds in that tab
// for the site's photos.hidden_unlock_seconds; another tab asks again.

const PASSWORD = 'Deneme123*PhotosHiddenLockPassword'

test('Hidden asks for the password, then for the PIN once the account has one', async ({ browser }) => {
  test.slow()
  const context = await browser.newContext()
  await registerAccount(context, newAccount('phidden', PASSWORD))
  const page = await context.newPage()
  await page.goto(appUrl('photos', '/hidden'))
  const gate = page.getByTestId('hidden-gate')
  await expect(gate.getByTestId('hidden-gate-password')).toBeVisible({ timeout: 120_000 })
  await gate.getByTestId('hidden-gate-password').fill('not-the-password')
  await gate.getByTestId('hidden-gate-open').click()
  await expect(gate.getByText('That is not your Kutup password.')).toBeVisible({ timeout: 60_000 })
  await gate.getByTestId('hidden-gate-password').fill(PASSWORD)
  await gate.getByTestId('hidden-gate-open').click()
  await expect(gate).toHaveCount(0, { timeout: 60_000 })

  // The account gets a PIN (Settings → Security).
  const account = await context.newPage()
  await account.goto(appUrl('account', '/settings/security'))
  await account.getByTestId('account-pin-set').click({ timeout: 60_000 })
  const dialog = account.getByRole('dialog', { name: 'Set a PIN' })
  await dialog.getByLabel('Your Kutup password').fill(PASSWORD)
  await dialog.getByLabel('New PIN (six digits)').fill('246802')
  await dialog.getByLabel('The PIN again').fill('246802')
  await submitThroughRateLimit(account, 'Set PIN', account.getByText('Your account has a PIN.'), () => dialog.getByLabel('Your Kutup password').fill(PASSWORD))

  // Another tab: Hidden asks for the PIN, counts a wrong one, opens on the right one.
  const again = await context.newPage()
  await again.goto(appUrl('photos', '/hidden'))
  const pinGate = again.getByTestId('hidden-gate')
  await pinGate.getByTestId('hidden-gate-pin').fill('111111', { timeout: 120_000 })
  await pinGate.getByTestId('hidden-gate-open').click()
  await expect(pinGate.getByText('Wrong PIN. 2 tries left before you are signed out.')).toBeVisible({ timeout: 60_000 })
  await pinGate.getByTestId('hidden-gate-pin').fill('246802')
  await pinGate.getByTestId('hidden-gate-open').click()
  await expect(pinGate).toHaveCount(0, { timeout: 60_000 })
  await context.close()
})
