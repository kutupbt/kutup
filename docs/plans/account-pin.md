# One PIN for the account: Pass's lock and Photos' Hidden (proposal)

Status: **approved 2026-12-01**, all three slices built on `feat/account-pin`.

## Why

- **Pass:** Pass has a six-digit PIN (docs/plans/pass.md, "The PIN"; #152). It is Pass's own: `/api/v1/pass/pin`, the tables `pass_pins` and `pass_pin_failures`, set in Pass → Settings.
- **Photos:** Photos needs a lock for Hidden (docs/plans/photos-parity.md, gap 10). Ente asks for the account password before showing hidden photos, and remembers the answer for five minutes (`gallery.tsx`, `lastAuthenticationForHiddenTimestamp`). Its desktop app can use the device's lock instead.
- **The user's model:** one account PIN, used by each app that locks something (memory: Pass unlock model, 2026-11-01; Proton's PIN lock is likewise one per account).

So the PIN moves from Pass to the account, keeps everything Pass relies on, and Photos uses it for Hidden.

## What stays as it is

- **What it guards:** it is a lock on an app's screen, not on a key. The tab already holds what it shows, so the PIN guards against someone at an unattended device, not against code running in the tab. This is pass.md's statement, unchanged.
- **Server-checked:** the server keeps only a bcrypt hash and checks each try, so the PIN cannot be guessed offline.
- **Three wrong tries:** three wrong PINs in a row end the sign-in that tried them, every session of it. The count is per sign-in, each try is reserved before the check, and only that sign-in's right PIN clears it. It is never reset by a lockout.
- **Changes need the password:** setting, changing or removing the PIN takes the account password, through a reauth grant under the sign-in lockout.

## The changes

### 1. Server: the PIN on the account

- **Routes:**
  - `GET /api/v1/account/pin` returns `{ set }`.
  - `PUT` sets or changes it, with `{ grant, pin }`.
  - `DELETE` removes it, with `{ grant }`.
  - `POST /api/v1/account/pin/verify` checks a try, with `{ pin, app }`. `app` is `pass` or `photos` and is used only for the security log.
- **Grant:** setting and removing take a grant of a new purpose, `pin`, in place of Pass's `pass` grant.
  - A grant is one-use and bound to its purpose.
  - The new purpose name goes into `Purpose`, `for_reauth` and the client's `GrantPurpose`.
  - As built: two CHECK lists name the purpose, `auth_grants_purpose_check` and `opaque_login_states_grant_for_check` (the password check started for a grant). The migration replaces `pass` with `pin` in both; missing the second gave a 500 on every `pin` reauth.
- **Tables:** `pass_pins` → `account_pins` and `pass_pin_failures` → `account_pin_failures`, renamed by a migration (`ALTER TABLE … RENAME`). Rows and hashes are kept, so nobody sets their PIN again.
  - This is additive after the wipe, not a restructure.
  - The migration number is one above master and open PRs when it is built.
- **One count across apps:** misses count against the sign-in whichever app they came from. Three wrong tries across Pass and Photos together still end the sign-in, so an attacker gains nothing by switching apps.
- **Security log:**
  - A wrong PIN and the sign-in it ends are recorded as today, now with the app.
  - The security-event kind list is a CHECK on enum text, so the migration extends it if the kind names change (memory: CHECK lists on enum text).
- **Old routes:** `/api/v1/pass/pin*` go away in the same release. The apps ship with the server, and no CLI or native client calls them.
- **Tests:** `pass_live`'s PIN cases stay in that file, on the new routes, plus:
  - one count shared by two apps;
  - a `pass` grant refused for the PIN.

### 2. Where the PIN is set

- **Account app:** Settings → Security gets a "PIN" section: set, change, remove, each asking for the password. It is the same dialog as Pass's, moved to the shared UI kit (`@kutup/ui/components/pin-dialog`). Like the kit's feedback form it knows no server: the change comes in as a prop.
- **Pass:** its settings keep their PIN buttons, on the same shared dialog.
- **Pass's lock modes are unchanged:** the password, the PIN, or one click. The default is still the PIN when the account has one, else one click.

### 3. Photos: Hidden behind the PIN (Ente's gate)

- **What asks:** opening Hidden (the page, or a hidden photo's link) asks for:
  - the account's PIN, when it has one;
  - else the account password, through a reauth with the new `photos` purpose (a check only, no grant kept).

  These are Ente's web behaviour, with the PIN in place of the desktop app lock.
- **How long:** a yes holds in that tab for the site setting `photos.hidden_unlock_seconds` (default 300, Ente's five minutes), which `/auth/settings` gives the signed-in account as `photos.hiddenUnlockSeconds`. Another visit after that asks again.
  - Leaving Hidden does not end it early. Signing out does.
  - There is no toggle: Ente has none, and anyone who uses Hidden wants it.
- **Elsewhere:** Hidden photos already stay out of the timeline, places, search and albums (`marks.hidden`). The gate covers the only place they show.
- **Three wrong tries:** they end the sign-in as in Pass, and Photos signs out.
- **Spec:** Hidden asks for the PIN; a wrong PIN is refused; the right one opens it; within five minutes it doesn't ask again; with no PIN, the password is asked.

### 4. Later, not in this note

- Pass's per-vault quick open and vault PINs (the unlock model from 2026-11-01) build on this PIN; that gets its own note.
- A right PIN releasing a server-held wrapping secret, so the lock guards key material too (pass.md, "Later"), applies to both apps when it comes.

## Slices

1. **Server move and Pass:** rename migration, `/account/pin*`, the `pin` grant purpose. Pass's client switches routes; live tests and spec 151 move with it.
2. **The Account app's PIN section,** and Pass's link to it.
3. **Photos' Hidden gate.**

Each slice ships with its tests; Pass's specs must pass after slice 1.

## Decisions (the user, 2026-12-01)

1. **How long Hidden stays open:** an administrators' site setting, built as `photos.hidden_unlock_seconds` (default 300, Ente's 5 minutes; 0 asks every time) because the settings registry counts time in seconds. It is in Server settings' Drive section and can be set per account, as every limit is.
2. **No PIN:** Hidden asks for the account password (Ente's behaviour).
