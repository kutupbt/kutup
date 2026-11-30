import { expect, test } from '../fixtures/test'
import { appUrl, newAccount, registerAccount } from '../fixtures/apps'

// A second time zone beside the hours (Proton's "Show secondary time
// zone"; docs/plans/calendar.md, E2 §7): its offset over the column, each
// hour on its clock, on the account (so after a reload too), and the zone
// kept while hidden.

const PASSWORD = 'Deneme123*CalendarSecondZonePassword'

test('a second time zone shows its hours beside the view and is kept while hidden', async ({ browser }) => {
  test.slow()
  const context = await browser.newContext({ timezoneId: 'Europe/Istanbul', locale: 'en-GB', viewport: { width: 1400, height: 1000 } })
  await context.addInitScript(() => {
    localStorage.setItem('kutup.calendar.notificationBannerDismissed', '1')
  })
  await registerAccount(context, newAccount('calzone2', PASSWORD))
  const page = await context.newPage()
  await page.goto(appUrl('calendar', '/?view=week&date=2026-12-03'))
  await expect(page.getByTestId('calendar-list-item').first()).toBeVisible({ timeout: 120_000 })
  await expect(page.getByTestId('calendar-secondary-hours')).toHaveCount(0)

  // Tokyo beside Istanbul: six hours ahead.
  await page.getByTestId('calendar-settings-open').click()
  const saved = page.waitForResponse((answer) => answer.request().method() === 'PUT' && new URL(answer.url()).pathname === '/api/v1/calendar/settings')
  await page.getByTestId('settings-secondary-show').click()
  await saved
  await page.getByTestId('settings-secondary-zone').click()
  await page.getByRole('option', { name: 'Asia/Tokyo', exact: true }).click()
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('calendar-secondary-zone')).toHaveText('GMT+9', { timeout: 30_000 })
  const hours = page.getByTestId('calendar-secondary-hours').locator('div')
  await expect(hours.nth(9)).toHaveText('15:00')
  await expect(hours.nth(20)).toHaveText('02:00')

  // On the account: there after a reload.
  await page.reload()
  await expect(page.getByTestId('calendar-secondary-zone')).toHaveText('GMT+9', { timeout: 60_000 })

  // Hidden, then shown again: Tokyo was kept.
  await page.getByTestId('calendar-settings-open').click()
  await page.getByTestId('settings-secondary-show').click()
  await expect(page.getByTestId('calendar-secondary-hours')).toHaveCount(0)
  await page.getByTestId('settings-secondary-show').click()
  await expect(page.getByTestId('settings-secondary-zone')).toContainText('Asia/Tokyo')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('calendar-secondary-zone')).toHaveText('GMT+9')
  await context.close()
})
