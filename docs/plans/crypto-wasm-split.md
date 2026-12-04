# Split the crypto WASM: OpenPGP out of the base runtime (proposal)

Status: **approved 2026-12-04** (both questions: beside it, on first use), **built** (see "As built"). The roadmap's "Split the crypto
WASM" (due since the wipe; both crypto runtimes reached their budgets again
on 2026-12-04, raised by 50000 as a stopgap).

## What takes the space

The `crypto` runtime's code by crate, from the function bodies of the
`wasm-release` build (names read from its name section before
`wasm-bindgen` strips it; 6,982,723 code bytes in all):

| Crate | Code bytes | Share |
|---|---|---|
| `pgp` (rPGP: Mail's OpenPGP) | 2,429,450 | 34.8% |
| `kutup_crypto` | 917,912 | 13.1% |
| `core` | 553,619 | 7.9% |
| `kutup_crypto_wasm` | 450,708 | 6.5% |
| `p384`, `p521`, `k256`, `primeorder`, `elliptic_curve` (rPGP's curves) | 423,754 | 6.1% |
| `num_bigint_dig` (rPGP's RSA) | 112,143 | 1.6% |
| `cx448`, `cfb_mode`, `zlib_rs` (rPGP's X448, CFB, compression) | 207,659 | 3.0% |
| everything else | … | … |

rPGP and what only it brings are about **45%** of the runtime. The roadmap
guessed the split would be Drive blocks, account work and Chat; the
measurement says it is Mail's OpenPGP.

## Who uses OpenPGP

Every call goes through `@kutup/crypto/mailKey` (30 WASM exports:
address and group keys, encrypt, decrypt, sign, verify, key lists,
forwarding). Its callers:

- **Mail** (`mail-core`, the composer)
- **Account** (Encryption keys: generate, import, export address keys)
- **Contacts** (a contact's external key: `describeExternalMailKeyDetails`,
  `contacts-core`)
- **Calendar**, through `crypto-calendar`, which already includes mail.

Drive, Photos, Pass, Maps, Office and the launcher never call it, yet each
loads it on every page.

## Proposal

Three runtimes from the one crate, as `crypto-calendar` already is:

| Runtime | Features | Loaded by |
|---|---|---|
| `crypto` | core only (no `mail`) | Drive, Photos, Pass, Maps, Office, the launcher |
| `crypto-mail` (new) | core + `mail` | Mail, Account, Contacts, instead of `crypto` |
| `crypto-calendar` | core + `mail` + calendars | Calendar (and Mail beside its own, for invitations) |

- **The crate:** `kutup-crypto-wasm` gains a `mail` feature
  (`kutup-crypto/mail`); `calendar` implies it. The 30 OpenPGP exports and
  their helpers sit behind `#[cfg(feature = "mail")]`. The base build stops
  enabling `mail` on `kutup-crypto`.
- **The apps:** each app's `vite.config.ts` names its runtime, as Calendar
  names `crypto-calendar`; Mail, Account and Contacts name `crypto-mail`.
  `getCryptoWasm()` returns the app's runtime, so nothing else changes in
  their code.
- **A call where it can't work:** `mailKey.ts` checks the export exists and
  throws "OpenPGP is not in this app's runtime" rather than a `TypeError`,
  and a unit test pins which apps load which runtime.
- **Vectors:** `test-crypto-wasm.mjs` runs the OpenPGP vectors against
  `crypto-mail` and checks `crypto` has none of the 30 exports.
- **Budgets:** `crypto` set at about 105% of its new size; `crypto-mail` at
  about 105% of its size (close to today's `crypto`).

No stored format changes. Expected saving for Drive, Photos, Pass, Maps and
Office: roughly 40% of the crypto runtime they download (measured after the
build, before the budgets are set).

## Not in this step

The rest of the roadmap's split (Drive blocks, account and identity work
loaded on demand) can follow if the base runtime is still large after this;
the numbers above suggest OpenPGP alone is the step worth taking now.

## Questions

1. Account loads `crypto-mail` for its Encryption keys page. Alternatively
   Account loads `crypto` and `crypto-mail` beside it on first use of that
   page (as Mail loads `crypto-calendar`), so signing in and the other
   settings stay light. Proposed: beside it, on first use.
2. Contacts uses one export (describing a pasted key). Same choice; proposed:
   beside it, on first use.

## Decisions (the user, 2026-12-04)

1. Account loads `crypto` and `crypto-mail` beside it on first use.
2. Contacts the same.

## As built

| Runtime | Gzipped | Budget |
|---|---|---|
| `crypto` | 820,280 bytes (was 1,899,311) | 862,000 |
| `crypto-mail` | 1,872,181 bytes | 1,966,000 |
| `crypto-calendar` | 2,217,748 bytes (unchanged) | 2,245,000 |

- **Every app lists `crypto-mail`** beside its own runtime, not only Account
  and Contacts: `contacts-core` reads a contact's keys with OpenPGP
  (`describeExternalMailKey`) whenever it loads a contact that has any, and
  Chat, Drive, Photos, Pass, Maps and Office load contacts (suggestions,
  "Save contact", the share dialogs through `drive-ui`). The runtime is
  fetched only when a contact with keys is read, so an app without such
  contacts never downloads it. Without it, those contacts would read as
  keyless and, saved back, lose their keys: `withFingerprints` now lets a
  missing runtime (`MailRuntimeMissingError`) through instead of dropping
  the key, and `packages/config/src/wasmRuntimes.test.ts` fails for an app
  whose own runtime lacks OpenPGP and does not list `crypto-mail`.
- **The loader:** `getMailCryptoWasm()` returns the app's own runtime where it
  carries OpenPGP (`crypto-mail` in Mail, `crypto-calendar` in Calendar),
  else loads `crypto-mail` from `__KUTUP_CRYPTO_MAIL_WASM__` beside it, as
  `getCalendarCryptoWasm()` does. `@kutup/crypto/mailKey` uses it for every
  call.
- **The crate:** `kutup-crypto-wasm` gains a `mail` feature; the OpenPGP
  exports and their helpers moved to `src/mail.rs` behind it; `calendar`
  implies it.
- **Serving:** the frontend container's WASM routes include
  `crypto-mail-wasm` (`frontend/docker/40-kutup-hosts.sh`).
- **Tests:** `test-crypto-wasm.mjs` runs on all three builds: OpenPGP vectors
  on `crypto-mail` and `crypto-calendar`, and `crypto` must carry none of the
  30 OpenPGP exports.
