import { expect, test } from '../fixtures/test'
import { appUrl, newAccount, registerAccount } from '../fixtures/apps'
import { addEvent, calendarAccount, today } from '../fixtures/calendar'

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

// Proton's collapsed sidebar: a rail with the logo, "New event" as an icon
// and a button to open it again, remembered in this browser.
test('the sidebar folds to a rail and stays folded after a reload', async ({ browser }) => {
  test.slow()
  const context = await browser.newContext({ viewport: { width: 1400, height: 900 } })
  await context.addInitScript(() => {
    localStorage.setItem('kutup.calendar.notificationBannerDismissed', '1')
  })
  await registerAccount(context, newAccount('calrail', PASSWORD))
  const page = await context.newPage()
  await page.goto(appUrl('calendar', '/?view=week&date=2026-12-03'))
  await expect(page.getByTestId('calendar-list-item').first()).toBeVisible({ timeout: 120_000 })

  await page.getByTestId('shell-collapse').click()
  await expect(page.getByTestId('shell-rail')).toBeVisible()
  await expect(page.getByTestId('calendar-list-item')).toHaveCount(0)
  await page.reload()
  await expect(page.getByTestId('shell-rail')).toBeVisible({ timeout: 60_000 })

  // "New event" from the rail.
  await page.getByTestId('event-new-rail').click()
  await expect(page.getByRole('dialog', { name: 'New event' })).toBeVisible()
  await page.keyboard.press('Escape')

  await page.getByTestId('shell-expand').click()
  await expect(page.getByTestId('calendar-list-item').first()).toBeVisible()
  await expect(page.getByTestId('shell-rail')).toHaveCount(0)
  await context.close()
})

// Proton's narrow screens: week and month are for wider ones, so a phone
// shows one day, and → steps a day.
test('a phone shows one day at a time', async ({ browser }) => {
  test.slow()
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, hasTouch: true })
  await context.addInitScript(() => {
    localStorage.setItem('kutup.calendar.notificationBannerDismissed', '1')
  })
  await registerAccount(context, newAccount('calphone', PASSWORD))
  const page = await context.newPage()
  await page.goto(appUrl('calendar', '/?view=week&date=2026-12-03'))
  await expect(page.getByTestId('calendar-week')).toBeVisible({ timeout: 120_000 })
  await expect(page.getByTestId('calendar-view-week')).toBeHidden()
  await expect(page.getByTestId('calendar-week').locator('[data-day]')).toHaveCount(1)
  await page.getByTestId('calendar-next').click()
  await expect.poll(() => new URL(page.url()).searchParams.get('date')).toBe('2026-12-04')
  await context.close()
})

// The agenda (calendar.md §13): the next 30 days' events as a list, by day;
// A or 4 opens it, → moves 30 days on, an event opens as on the grid.
test('the agenda lists the coming days that have events', async ({ browser }) => {
  test.slow()
  const { context, page } = await calendarAccount(browser, 'calagenda', PASSWORD, 'Work')
  await addEvent(page, 11, 'Board meeting')
  await page.keyboard.press('a')
  await expect.poll(() => new URL(page.url()).searchParams.get('view')).toBe('agenda')
  const day = page.getByTestId('calendar-agenda-day').filter({ hasText: 'Board meeting' })
  await expect(day).toHaveCount(1, { timeout: 30_000 })
  await expect(day).toHaveAttribute('data-day', today())
  await day.getByText('Board meeting').click()
  await expect(page.getByTestId('event-popover-edit')).toBeVisible()
  await page.keyboard.press('Escape')
  // Thirty days on: nothing there.
  await page.getByTestId('calendar-next').click()
  await expect(page.getByTestId('calendar-agenda-empty')).toBeVisible({ timeout: 30_000 })
  await context.close()
})
