import { expect, test } from '../fixtures/test'
import { appUrl, newAccount, registerAccount } from '../fixtures/apps'

// Guests' busy times on the grid while an event is planned (Proton's busy
// slots): "Show busy times" on a participant draws their busy blocks on
// the days behind the editor, in that guest's colour; removing the guest
// or closing the editor takes them away. The busy-times route's answer is
// fixed here (who may read whose busy times is spec 206's and the live
// tests'); this is about the drawing.

const PASSWORD = 'Deneme123*CalendarBusyGridPassword'

test("a guest's busy times are drawn on the grid while the event is planned", async ({ browser }) => {
  test.slow()
  const context = await browser.newContext({ timezoneId: 'UTC', locale: 'en-GB', viewport: { width: 1400, height: 1000 } })
  await context.addInitScript(() => {
    localStorage.setItem('kutup.calendar.prefs', JSON.stringify({ zone: 'UTC', weekStart: 1, hour12: false }))
    localStorage.setItem('kutup.calendar.notificationBannerDismissed', '1')
  })
  await registerAccount(context, newAccount('calbusygrid', PASSWORD))
  const page = await context.newPage()
  // The guest is busy 13:00–14:30 on Wednesday and all of Thursday.
  await page.route('**/api/v1/calendar/busy?**', (route) =>
    route.fulfill({
      json: {
        accessible: true,
        busy: [
          { startUtc: '2031-05-07T13:00:00Z', endUtc: '2031-05-07T14:30:00Z', fullDay: false },
          { startUtc: '2031-05-08T00:00:00Z', endUtc: '2031-05-09T00:00:00Z', fullDay: true },
        ],
      },
    }),
  )
  await page.goto(appUrl('calendar', '/?view=week&date=2031-05-06'))
  await expect(page.getByTestId('calendar-list-item').first()).toBeVisible({ timeout: 120_000 })

  await page.getByTestId('calendar-scroller').evaluate((el) => {
    el.scrollTop = 12 * 48
  })
  await page.getByTestId('calendar-slot-2031-05-07-26').click()
  await page.getByTestId('create-popover-more').click()
  const editor = page.getByRole('dialog', { name: 'New event' })
  await editor.getByTestId('event-participant-input').fill('guest@outside.test')
  await editor.getByTestId('event-participant-add').click()
  await expect(page.getByTestId('calendar-busy-block')).toHaveCount(0)

  await editor.getByTestId('event-participant-busy-toggle').click()
  const block = page.getByTestId('calendar-column-2031-05-07').getByTestId('calendar-busy-block')
  await expect(block).toHaveCount(1, { timeout: 30_000 })
  await expect(block).toHaveAttribute('data-busy-email', 'guest@outside.test')
  // 13:00 to 14:30: 1.5 hours of 48 px.
  const box = await block.boundingBox()
  expect(Math.round(box!.height)).toBe(72)
  await expect(page.getByTestId('calendar-busy-day')).toHaveCount(1)
  await expect(editor.getByTestId('event-participant-busy-color')).toBeVisible()

  // The guest removed: gone from the grid.
  await editor.getByTestId('event-participant-remove').click()
  await expect(page.getByTestId('calendar-busy-block')).toHaveCount(0)

  // Shown again, then the editor closed: gone too.
  await editor.getByTestId('event-participant-input').fill('guest@outside.test')
  await editor.getByTestId('event-participant-add').click()
  await editor.getByTestId('event-participant-busy-toggle').click()
  await expect(page.getByTestId('calendar-busy-block')).toHaveCount(1, { timeout: 30_000 })
  await page.keyboard.press('Escape')
  await expect(editor).toBeHidden()
  await expect(page.getByTestId('calendar-busy-block')).toHaveCount(0)
  await context.close()
})
