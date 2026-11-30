import { expect, test, type BrowserContext } from '../fixtures/test'
import { appUrl, newAccount, registerAccount, signIn } from '../fixtures/apps'

// Calendar's settings on the account (docs/plans/calendar.md, E2 §7):
// week numbers, the default view, a calendar's length for new events, and
// Proton's "Time zone changed" question when this device's zone is not the
// account's. They follow the account to another browser.

const PASSWORD = 'Deneme123*CalendarSettingsPassword'

async function calendarIn(context: BrowserContext, path = '/') {
  const page = await context.newPage()
  await page.goto(appUrl('calendar', path))
  await expect(page.getByTestId('calendar-list-item').first()).toBeVisible({ timeout: 120_000 })
  return page
}

test('calendar settings follow the account; a changed time zone is asked about once', async ({ browser }) => {
  test.slow()
  const person = newAccount('calset', PASSWORD)
  // This device is in Istanbul: the account takes its zone at the start.
  const first = await browser.newContext({ timezoneId: 'Europe/Istanbul', viewport: { width: 1400, height: 1000 } })
  await registerAccount(first, person)
  let page = await calendarIn(first, '/?view=week&date=2026-12-03')
  await expect(page.getByTestId('zone-prompt')).toHaveCount(0)

  // Week numbers, the month by default.
  await page.getByTestId('calendar-settings-open').click()
  await page.getByTestId('settings-week-numbers').click()
  await expect(page.getByTestId('calendar-title-week')).toHaveText('Week 49')
  await page.getByTestId('settings-default-view').click()
  await page.getByRole('option', { name: 'Month' }).click()
  await page.keyboard.press('Escape')
  await page.goto(appUrl('calendar', '/?date=2026-12-03'))
  await expect(page.getByTestId('calendar-month')).toBeVisible({ timeout: 60_000 })
  await expect(page.getByTestId('calendar-week-number').first()).toHaveText('49')

  // A calendar's length for new events: a click in the week makes an hour.
  await page.getByTestId('calendar-list-item').first().hover()
  await page.getByRole('button', { name: /^Edit / }).first().click()
  await page.getByTestId('calendar-duration').click()
  await page.getByRole('option', { name: '60 minutes' }).click()
  await page.getByTestId('calendar-save').click()
  await expect(page.getByText('Calendar saved').last()).toBeVisible({ timeout: 30_000 })
  await page.goto(appUrl('calendar', '/?view=week&date=2026-12-03'))
  await expect(page.getByTestId('calendar-list-item').first()).toBeVisible({ timeout: 60_000 })
  await page.getByTestId('calendar-scroller').evaluate((el) => {
    el.scrollTop = 8 * 48
  })
  await page.getByTestId('calendar-slot-2026-12-03-18').click()
  // The new event lasts the calendar's hour, in this browser's clock ("9:00 AM" or "09:00").
  await expect(page.getByTestId('create-popover-when')).toContainText(/\b0?9:00(\sAM)? – 10:00/)
  await page.keyboard.press('Escape')
  await first.close()

  // Another browser, in Tokyo: the same settings, and the question once.
  const second = await browser.newContext({ timezoneId: 'Asia/Tokyo', viewport: { width: 1400, height: 1000 } })
  await signIn(second, person)
  page = await calendarIn(second, '/?date=2026-12-03')
  await expect(page.getByTestId('calendar-month')).toBeVisible()
  const prompt = page.getByTestId('zone-prompt')
  await expect(prompt).toBeVisible({ timeout: 60_000 })
  await expect(prompt).toContainText('Asia/Tokyo')
  const saved = page.waitForRequest((sent) => sent.method() === 'PUT' && new URL(sent.url()).pathname === '/api/v1/calendar/settings')
  await page.getByTestId('zone-prompt-update').click()
  expect(JSON.parse((await saved).postData() ?? '{}')).toMatchObject({ zone: 'Asia/Tokyo' })
  await expect(prompt).toBeHidden()
  await page.reload()
  await expect(page.getByTestId('calendar-month')).toBeVisible({ timeout: 60_000 })
  await expect(page.getByTestId('zone-prompt')).toHaveCount(0)
  await second.close()
})
