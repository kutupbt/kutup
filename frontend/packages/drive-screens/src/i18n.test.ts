import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { mergeMessages } from '@kutup/i18n'
import { checkLocales } from '@kutup/i18n/testing'
import sharedEn from '@kutup/i18n/locales/en.json'
import sharedTr from '@kutup/i18n/locales/tr.json'
import en from './locales/en.json'
import tr from './locales/tr.json'

// The screens' own strings (docs/plans/drive-source.md, PR 2): every key they
// ask for is in this package or in the shared messages, whatever app loads them.
describe('the Drive screens\' locales', () => {
  it('define every key the screens use, identically in en and tr, none empty', () => {
    const report = checkLocales({
      en: mergeMessages(sharedEn, en),
      tr: mergeMessages(sharedTr, tr),
      sourceDirs: [join(__dirname)],
    })
    expect(report).toEqual({ onlyInEn: [], onlyInTr: [], empty: [], missing: [] })
  })
})
