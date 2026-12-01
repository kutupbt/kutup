import { expect, test } from '../fixtures/test'
import { appUrl, newAccount, registerAccount, submitThroughRateLimit } from '../fixtures/apps'

// The account's PIN (docs/plans/account-pin.md): set in Settings →
// Security with the account password, reported there, and removed the same
// way. Pass's lock and Photos' Hidden use it (specs 151 and the Photos
// Hidden spec).

const PASSWORD = 'Deneme123*AccountPinPassword'

test("the account's PIN is set and removed in Security settings", async ({ browser }) => {
  test.slow()
  const context = await browser.newContext()
  await registerAccount(context, newAccount('accpin', PASSWORD))
  const page = await context.newPage()
  await page.goto(appUrl('account', '/settings/security'))
  const section = page.getByTestId('account-pin')
  await expect(section.getByTestId('account-pin-status')).toHaveText('No PIN set.', { timeout: 60_000 })

  await section.getByTestId('account-pin-set').click()
  const dialog = page.getByRole('dialog', { name: 'Set a PIN' })
  await dialog.getByLabel('Your Kutup password').fill(PASSWORD)
  await dialog.getByLabel('New PIN (six digits)').fill('246802')
  await dialog.getByLabel('The PIN again').fill('246802')
  await submitThroughRateLimit(page, 'Set PIN', section.getByText('Your account has a PIN.'), () => dialog.getByLabel('Your Kutup password').fill(PASSWORD))

  await section.getByTestId('account-pin-remove').click()
  const removing = page.getByRole('dialog', { name: 'Remove the PIN' })
  await removing.getByLabel('Your Kutup password').fill(PASSWORD)
  await submitThroughRateLimit(page, 'Remove PIN', section.getByText('No PIN set.'), () => removing.getByLabel('Your Kutup password').fill(PASSWORD))
  await context.close()
})
