import { useEffect } from 'react'
import { useCalendarPrefs } from './prefs'
import { useToday } from './today'

/**
 * Today's date in the tab's icon (Proton's `useCalendarFavicon`): a page of
 * a calendar with the day of the month, in the calendar's zone, changing at
 * midnight. Drawn here rather than 31 files; the CSP allows `data:` images.
 */
export function faviconSvg(day: number): string {
  return (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
    '<rect x="2" y="3" width="28" height="27" rx="5" fill="#ffffff" stroke="#0369a1" stroke-width="2"/>' +
    '<path d="M2 8a5 5 0 0 1 5-5h18a5 5 0 0 1 5 5v4H2z" fill="#0369a1"/>' +
    `<text x="16" y="26.5" text-anchor="middle" font-family="system-ui, sans-serif" font-size="${day > 9 ? 15 : 16}" font-weight="700" fill="#0c4a6e">${day}</text>` +
    '</svg>'
  )
}

export function useDateFavicon(): void {
  const prefs = useCalendarPrefs()
  const today = useToday(prefs.zone)
  useEffect(() => {
    if (!today) return
    const link = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
    if (!link) return
    const before = { href: link.href, type: link.type }
    link.type = 'image/svg+xml'
    link.href = `data:image/svg+xml,${encodeURIComponent(faviconSvg(Number(today.slice(8, 10))))}`
    return () => {
      link.href = before.href
      link.type = before.type
    }
  }, [today])
}
