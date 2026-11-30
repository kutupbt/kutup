import { expect, test } from '../fixtures/test'
import { appUrl, newAccount, registerAccount } from '../fixtures/apps'

// Today's date in the tab's icon (Proton's useCalendarFavicon) and printing
// the shown range (Proton's only-print head): the browser's own print
// leaves out the sidebar, the header and the toolbar, heads the page with
// the range, the zone and the shown calendars, and prints the whole day.

const PASSWORD = 'Deneme123*CalendarPrintPassword'

test("the tab's icon shows today, and a printed week is whole and headed", async ({ browser }) => {
  test.slow()
  const context = await browser.newContext({ timezoneId: 'UTC', locale: 'en-GB', viewport: { width: 1400, height: 900 } })
  await context.addInitScript(() => {
    localStorage.setItem('kutup.calendar.notificationBannerDismissed', '1')
  })
  await registerAccount(context, newAccount('calprint', PASSWORD))
  const page = await context.newPage()
  await page.goto(appUrl('calendar', '/?view=week&date=2026-12-03'))
  await expect(page.getByTestId('calendar-list-item').first()).toBeVisible({ timeout: 120_000 })

  // The icon: today's day of the month, drawn in the page.
  const day = String(new Date().getUTCDate())
  await expect
    .poll(async () => decodeURIComponent((await page.locator('link[rel="icon"]').getAttribute('href')) ?? ''))
    .toContain(`>${day}</text>`)

  // On screen: no print head; in print: the head, no chrome, the whole day.
  await expect(page.getByTestId('calendar-print-head')).toBeHidden()
  await page.emulateMedia({ media: 'print' })
  const head = page.getByTestId('calendar-print-head')
  await expect(head).toBeVisible()
  await expect(head).toContainText('December 2026')
  await expect(head).toContainText('UTC')
  await expect(head).toContainText('My calendar')
  await expect(page.getByTestId('calendar-today')).toBeHidden()
  await expect(page.locator('aside').first()).toBeHidden()
  const scroller = page.getByTestId('calendar-scroller')
  const sizes = await scroller.evaluate((el) => ({ shown: el.clientHeight, whole: el.scrollHeight }))
  expect(sizes.shown).toBeGreaterThanOrEqual(sizes.whole)
  await page.emulateMedia({ media: 'screen' })
  await expect(head).toBeHidden()
  await context.close()
})
