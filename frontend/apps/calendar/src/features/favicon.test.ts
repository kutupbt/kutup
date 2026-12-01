import { describe, expect, it } from 'vitest'
import { faviconSvg } from './favicon'

describe("today's date in the tab's icon", () => {
  it('draws the day of the month', () => {
    expect(faviconSvg(7)).toContain('>7</text>')
    expect(faviconSvg(28)).toContain('>28</text>')
    expect(faviconSvg(28)).toMatch(/^<svg xmlns="http:\/\/www.w3.org\/2000\/svg"/)
  })
})
