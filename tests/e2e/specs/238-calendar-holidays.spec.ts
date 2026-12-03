import { expect, test } from '../fixtures/test'
import { appUrl, newAccount, registerAccount } from '../fixtures/apps'

// Holiday calendars (Proton's "Add holiday calendar"; docs/plans/calendar.md,
// D-4): the administrator's directory, a country and its language chosen;
// the one added is a calendar from a URL (E5a),
// and the dialog says so when it is added already. Whether the outside
// feed answers is E5a's (its status shows on the calendar); not waited on.

const PASSWORD = 'Deneme123*CalendarHolidaysPassword'

test('a holiday calendar is added from the directory, once', async ({ browser }) => {
  test.slow()
  const context = await browser.newContext({ viewport: { width: 1400, height: 1000 } })
  await context.addInitScript(() => {
    localStorage.setItem('kutup.calendar.notificationBannerDismissed', '1')
  })
  await registerAccount(context, newAccount('calholiday', PASSWORD))
  const page = await context.newPage()
  await page.goto(appUrl('calendar', '/?view=week&date=2026-12-03'))
  await expect(page.getByTestId('calendar-list-item').first()).toBeVisible({ timeout: 120_000 })

  await page.getByTestId('calendar-add-holidays').click()
  const dialog = page.getByTestId('holidays-dialog')
  await dialog.getByTestId('holidays-country').click({ timeout: 30_000 })
  await page.getByRole('option', { name: /^(Türkiye|Turkey)$/ }).click()
  await dialog.getByTestId('holidays-language').click()
  await page.getByRole('option', { name: 'Turkish', exact: true }).click()
  const created = page.waitForRequest((sent) => sent.method() === 'POST' && new URL(sent.url()).pathname === '/api/v1/calendar/calendars')
  await dialog.getByTestId('holidays-add').click()
  // A calendar from a URL: the directory's address goes with it, and nothing else in the clear.
  const body = (await created).postData() ?? ''
  expect(body).toContain('tr.turkish%23holiday')
  expect(body).not.toContain('tatiller')
  await expect(dialog).toBeHidden({ timeout: 30_000 })
  await expect(page.getByTestId('calendar-list-item').filter({ hasText: "Türkiye'deki tatiller" })).toBeVisible({ timeout: 30_000 })

  // Added already: the dialog says so.
  await page.getByTestId('calendar-add-holidays').click()
  await dialog.getByTestId('holidays-country').click({ timeout: 30_000 })
  await page.getByRole('option', { name: /^(Türkiye|Turkey)$/ }).click()
  await dialog.getByTestId('holidays-language').click()
  await page.getByRole('option', { name: 'Turkish', exact: true }).click()
  await expect(dialog.getByTestId('holidays-added')).toBeVisible({ timeout: 30_000 })
  await expect(dialog.getByTestId('holidays-add')).toBeDisabled()
  await context.close()
})
