import { expect, test } from '../fixtures/test'
import { appUrl, newAccount, registerAccount } from '../fixtures/apps'

// Calendar search (docs/plans/calendar.md, "Search"; Proton's): off until
// the person turns it on, then an encrypted index in this browser that finds
// events by their words (here a place), current with what was just saved,
// and a result opens its event. Nothing searched reaches the server, and
// Settings removes the index.

const PASSWORD = 'Deneme123*CalendarSearchPassword'

test('calendar search finds events by their words and opens them', async ({ browser }) => {
  test.slow()
  const context = await browser.newContext({ viewport: { width: 1400, height: 1000 } })
  await context.addInitScript(() => {
    localStorage.setItem('kutup.calendar.prefs', JSON.stringify({ zone: 'UTC', weekStart: 1, hour12: false }))
    localStorage.setItem('kutup.calendar.notificationBannerDismissed', '1')
  })
  await registerAccount(context, newAccount('calsearch', PASSWORD))
  const page = await context.newPage()
  const sent: string[] = []
  page.on('request', (request) => sent.push(`${request.url()} ${request.postData() ?? ''}`))
  await page.goto(appUrl('calendar', '/?view=week&date=2031-05-06'))
  await expect(page.getByTestId('calendar-list-item').filter({ hasText: 'My calendar' })).toBeVisible({ timeout: 120_000 })

  const addEvent = async (slot: string, title: string, place: string) => {
    await page.getByTestId('calendar-scroller').evaluate((el) => {
      el.scrollTop = 12 * 48
    })
    await page.getByTestId(`calendar-slot-${slot}`).click()
    await page.getByTestId('create-popover-more').click()
    const editor = page.getByRole('dialog', { name: 'New event' })
    await editor.getByTestId('event-title').fill(title)
    await editor.locator('#event-location').fill(place)
    await editor.getByTestId('event-save').click()
    await expect(editor).toBeHidden({ timeout: 30_000 })
  }
  await addEvent('2031-05-06-28', 'Budget review', 'Kadıköy office')

  // Off at first: the box offers to turn it on.
  const box = page.getByTestId('calendar-search')
  await page.keyboard.press('/')
  await expect(box).toBeFocused()
  await box.fill('kadıköy')
  await box.press('Enter')
  const results = page.getByTestId('calendar-search-results')
  await results.getByTestId('calendar-search-enable').click()
  await expect(results.getByTestId('calendar-search-hit')).toHaveCount(1, { timeout: 60_000 })
  await expect(results.getByTestId('calendar-search-hit')).toContainText('Budget review')

  // An event saved after the index was built is found at the next search.
  await page.keyboard.press('Escape')
  await addEvent('2031-05-07-30', 'Planning', 'Kadıköy office, room 2')
  await box.fill('kadıköy')
  await box.press('Enter')
  await expect(results.getByTestId('calendar-search-hit')).toHaveCount(2, { timeout: 60_000 })
  await box.fill('planning')
  await box.press('Enter')
  await expect(results.getByTestId('calendar-search-hit')).toHaveCount(1, { timeout: 60_000 })

  // A result opens its event in its day.
  await results.getByTestId('calendar-search-hit').click()
  const editor = page.getByRole('dialog', { name: 'Event', exact: true })
  await expect(editor.getByTestId('event-title')).toHaveValue('Planning', { timeout: 30_000 })
  await expect.poll(() => new URL(page.url()).searchParams.get('date')).toBe('2031-05-07')
  await page.keyboard.press('Escape')

  // What was searched never left the browser.
  expect(sent.some((line) => /kad[ıi]k[öo]y|planning/i.test(line.replace(/\/events\/sync.*/, '')))).toBe(false)

  // Settings: the index's size, and deleting it turns search off.
  await page.getByRole('button', { name: 'Settings' }).first().click()
  const settings = page.getByTestId('settings-search')
  await expect(settings.getByTestId('settings-search-progress')).toContainText('2 events indexed')
  await settings.getByTestId('settings-search-delete').click()
  await expect(settings.getByTestId('settings-search-enable')).not.toBeChecked()
  await context.close()
})
