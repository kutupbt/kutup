# Production-readiness roadmap

Kutup is **pre-production**: there is no public release yet (until the first
`v*` git tag). This document is the canonical list of everything
between today and "ready to tag v1".

It is the bridge between `docs/` (current state, authoritative) and
`docs/research/` (forward-looking design notes that may never ship). The blocker
and follow-up sections are remaining work; the Chat phase table is retained as a
gate record and explicitly labels completed slices.

**When a feature lands**, move it out of this file and update the appropriate `docs/*.md`. The roadmap should always describe the gap to v1, not the past.

---

## What "production-ready" means for kutup

The bar for the first `v*` tag:

1. **No silent stubs in admin-facing UI.** Every clickable action that exists in the UI must work end-to-end. No "wire-up pending" toasts in shipped builds.
2. **Deletion is recoverable.** ✅ Shipped: owner-scoped trash with restore + permanent delete, and an hourly retention sweeper (site setting `drive.trash_retention_days`, default 30). See `docs/api.md` → Trash.
3. **Self-hosters can recover broken users without SSH.** ✅ Shipped: force-disable 2FA (lost authenticator), re-enable account (accidental disable), rotate temp password (first-login accounts), and the destructive wipe for users who lost both password and recovery phrase — all from the responsive web admin UI. `docs/research/10-admin-password-reset.md` records why "reset password" is two actions under E2EE.
4. **Builds are signed.** Unsigned binaries trigger macOS Gatekeeper and Windows SmartScreen warnings that look like malware to non-technical users.
5. **Admin actions leave an audit trail.** ✅ Shipped: every mutating admin endpoint writes an `admin_audit_log` row; `GET /admin/activity` serves the feed and the Recent-activity cards render it in both responsive web layouts. See `docs/api.md` → Admin.
6. **Basic abuse protection.** ✅ Shipped: per-IP limits on login/preflight/register/recovery/federation/admin (env-overridable `RATE_LIMIT_*`), per-account login lockout (`LOGIN_LOCKOUT_*`), per-token TOTP blocking, and proxy-aware client-IP resolution (X-Real-IP). See `docs/self-hosting.md`.
7. **Documentation tracks reality.** ✅ Shipped: full docs sweep against the shipped code (stale Go-stack references scrubbed, env vars + endpoints verified), and every HTTP operation is annotated with `#[utoipa::path]` so `GET /api/v1/openapi.json` lists the complete API (a coverage test in `openapi.rs` keeps it honest). Interactive Swagger UI remains deferred (see below).

Items below are organized by **whether they block v1** vs. whether they can ship in a subsequent release.

## Standing rules

- **Copy the references.** Where a reference project already does it right,
  Kutup follows its design: Signal for Chat and identity, Proton for Mail and
  accounts, Ente for self-hosting. A deviation needs a stated reason; effort
  alone is not one.
- **Changeable attributes are never identifiers.** Usernames, addresses and
  passwords are attributes of a permanent random account id (as Signal's
  ACI); they are never keys and never bound into cryptography. The one
  exception is OpenPGP, whose keys are per address by the standard.

---

## Blockers for v1 (must-have)

### Order of the next work

1. Pairwise groups (Signal-style), replacing MLS (below).
2. Dependency supply-chain checks: what is left after `cargo deny`.
3. Security log: sign-ins and 2FA events.
4. System emails through Kutup's Stalwart (reset, welcome, share notices).
5. Account-level device linking (QR).
6. Key transparency.
7. Native apps: mobile first, then desktop.
8. Signed builds.
9. The admin app at `admin.<domain>`.
10. A strict Content-Security-Policy for every app. The enforced policy (set
    by `frontend/docker/40-kutup-hosts.sh`) still allows `'unsafe-inline'` and
    `'unsafe-eval'` scripts and WebSockets to any host (`connect-src … wss:`).
    In an end-to-end encrypted app any injected script could read keys and
    send them anywhere (the edge review, 2026-10-22). **Report-only shipped**
    ([`content-security-policy.md`](content-security-policy.md)): every app
    sends a strict policy (no inline or eval'd script, `connect-src` its own
    host plus Chat's SFU and listed map origins, no remote images in Mail)
    as `Content-Security-Policy-Report-Only`, reported to
    `POST /api/csp-report`. Left: read the reports from real use and the
    e2e suites under `E2E_CSP_STRICT=1`, fix what they show (Excalidraw's
    font subsetting first), then enforce (`KUTUP_CSP_ENFORCE=1`, later the
    default) and drop the old policy.

### Shipped in the clean-slate release (2d26c64eb60d, live 2026-10-17)

The release wiped kutup.dev (database and bucket) and shipped:

- OPAQUE sign-in ([`plans/opaque.md`](plans/opaque.md));
- permanent random account ids, as Signal's ACI, under every username and
  address ([`plans/account-ids.md`](plans/account-ids.md));
- account-signed manifests and key bindings, and identity pins v2 keyed by
  account id;
- safety numbers v3, copied from Signal;
- rollback protection ([`plans/rollback-protection.md`](plans/rollback-protection.md));
- device limits: Chat installations 1–10 per account
  (the site setting `chatMaxActiveDevices`, default 10, the protocol's hard cap; a new
  installation past it is refused) and at most `devicesPerAccount` devices
  of every kind per account (default 32, an admin setting;
  [`plans/one-device-list.md`](plans/one-device-list.md));
- username renames: names folded (dots, `_` and `-` ignored), freed after an
  administrator-set hold, the old address receive-only during the hold,
  carried across federation ([`plans/username-renames.md`](plans/username-renames.md));
- groups off for the beta (`CHAT_GROUPS`, default false);
- a tidied `.env.example` (a required block, settings by area) and
  `kutup-server check-config`;
- the migrations squashed into one baseline, `20261013000000_baseline`; new
  migrations go above it, and an applied one is never edited;
- no global transparency log, checkpoints or monitor: each account signs its
  own manifest.

### V1 cryptographic and identity cutover: what is left

Kutup is still preproduction, so the first stable tag must freeze the clean
format rather than preserve development-only ciphertexts or trust machinery.
This destructive-change permission expires at the first stable `v*` tag;
afterward `docs/crypto-agility.md` requires versioned readers, authenticated
migrations, peer capability windows and no silent downgrade. No second wipe of
kutup.dev was planned; the user has since allowed one for the block format
(2026-10-22, [`plans/drive-block-format.md`](plans/drive-block-format.md)),
with the items bundled there.

State against the normative checklist,
[`docs/draft/v1/security-review-follow-ups.md`](draft/v1/security-review-follow-ups.md).
Done:

- account protection: OPAQUE sign-in with an Argon2id KSF, the export-key KEK
  bound to the account's key binding, a derived recovery proof (the server
  receives only the proof) and suite-2 account envelopes;
- typed, context-bound XChaCha envelopes for Drive, collaboration and
  profile keys;
- signed X25519-HPKE named shares: HPKE Base mode plus an Ed25519 sender
  signature, not HPKE Auth mode;
- owner-authenticated collection epochs;
- durable, synced TOFU/QR pins (v2, by account id), a wipe being a new
  incarnation. Pins warn rather than block where the checklist said
  quarantine: Chat quarantines; Drive and Mail warn and stop sealing;
- Chat installation review, labels and revocation, the always-on Chat
  backup and its history-loss warning.

Left before the tag:

- **Pairwise groups (Signal-style), replacing MLS.** Each member's devices
  are reached one to one, as Signal's groups before MLS, keyed by account ids
  (design: `docs/plans/pairwise-groups.md`). The MLS code, routes and
  `chat_mls_*` tables are removed (slice 5, plan §9). The checklist's
  group-limit split and authority-quorum UI went with them.
  Slice 1 (state engine, sender keys, sealed batches, basic UI) is built,
  and a new device of a member keeps their groups (the account's
  `chatGroups` group list, `specs/38-chat-group-device-replaced.spec.ts`).
  Slice 3 (links, requests, settings, bans, ending a group, removal notices,
  timeline lines; `specs/165-chat-group-link.spec.ts` and the second test of
  `specs/161-chat-groups-two-server.spec.ts`) is built, with request status,
  withdrawal and the avatar on the server's #285 and #288. Slice 2 (sending
  once) and slice 5 (MLS out) are built; slice 4 (calls) follows, and the
  kinds groups don't take yet (reactions, edits, media, receipts, typing,
  timers). Groups stay off until all are done.
- **Master-key rotation.** Every device holds the account master key, so a
  lost or stolen device keeps it: removing the device and resetting the Chat
  identity (docs/plans/account-identity-key.md) leaves it able to sign
  manifests and re-register, visibly. Full revocation is a new master key that
  re-wraps the account's data and derives a new authority, which contacts
  verify as an authority change. Its own plan comes first; until then the
  removal screen and the CLI's password change say so.
- **libsignal ≥ 0.99 with hpke-rs 0.7**, now that MLS is removed.
  hpke-rs 0.6.1 is pinned by libsignal v0.97.2 and kutup-crypto, and its
  optional libcrux backend (never compiled) keeps `libcrux-chacha20poly1305`
  0.0.7 in the chat-core and client-ffi lockfiles (GHSA-hc3c-63hc-2r9f,
  dismissed as not used on 2026-10-22).
- **An independent security review** of the V1 formats and protocols, with a
  review bundle prepared for it.
- **The remaining libsodium primitives.** Formats are sealed in WASM, but the
  browser still uses libsodium for collaboration Ed25519 device keys and frame signatures (`sign.ts`,
  `account_devices.ts`, `cryptoFrame.ts`), random bytes, and SHA-256 in Chat's
  `backup.ts` and `media.ts`. Each gets a written 10× justification in
  [`docs/cryptographic-dependencies.md`](cryptographic-dependencies.md) or
  moves to WASM. The Android Worker benchmark is still open; with OPAQUE's
  KSF it may be moot.
- **Block format for large objects, so films and long recordings stream with
  seeking** ([`plans/drive-block-format.md`](plans/drive-block-format.md),
  approved 2026-10-22; slices 1–7 built: the crypto core, the server, the
  clients, Chat, and the removal of the streaming suite 1, shipping with the
  clean-slate wipe). It follows Proton Drive's block format:
  - 4 MiB blocks, each AEAD-sealed on its own and bound to its index and
    the file's revision;
  - a sealed manifest of block hashes signed by the uploader;
  - a service worker that answers the `<video>`/`<audio>` element's Range
    requests while the page decrypts only the blocks needed.

  One framing serves Drive files, snapshots, Chat attachments and Chat
  backup media; secretstream and the browser's libsodium stream code are
  gone. The same change binds the sealed metadata and thumbnails to the
  current revision, so the server cannot serve an older version as the
  current one. The plan recommends shipping it with a wipe of kutup.dev,
  together with the Chat identity change, rather than converting files in
  the background.
- **Remove the leftover Argon2id KEK/login root** in `kutup-crypto`'s
  `kdf.rs` and its WASM export: OPAQUE replaced it and the frontend no longer
  calls it (small).

The format inventory and threat model are
[`docs/v1-format-inventory.md`](v1-format-inventory.md) and
[`docs/drive-security-threat-model.md`](drive-security-threat-model.md). The
exact third-party ownership boundary is
[`docs/cryptographic-dependencies.md`](cryptographic-dependencies.md).

### Signed builds

Release builds are currently unsigned. The CLI archives carry checksums only,
and a future desktop app will need macOS notarization and Windows
Authenticode, or Gatekeeper and SmartScreen will warn non-technical users.

| What's needed | Where |
|---|---|
| Apple Developer ID for macOS signing + notarization | external — requires Apple Developer Program ($99/yr) |
| Microsoft Authenticode certificate for Windows | external — DigiCert / Sectigo (~$300/yr) |
| Native iOS signing, TestFlight/App Store Connect, entitlements, and opaque production icons | external + each native app's repository (iOS) |
| Native Android upload key, Play App Signing/Console, and release metadata | external + each native app's repository (Android) |
| Documentation: `docs/release-signing.md` covering how to rotate keys | new doc |

### Dependency supply-chain checks

`cargo deny` runs in the static gate over every Cargo root (`deny.toml`,
`scripts/gate.sh deny`), and weekly on master for advisories alone, so an
advisory published in a quiet week still shows. Left: `cargo vet` audits for
the crypto crates (`opaque-ke`, `voprf`, `hpke-rs`, `pgp`, `dryoc`,
`ed25519-dalek`). Raised in the OPAQUE review (2026-10-13).

Also from that review: the crypto WASM module carries `OpaqueServer` (the
server half of OPAQUE) for the vector tests. A second build with a test
feature would keep it out of the production bundle.

Before the native apps ship: `kutup-chat-core`'s SQLite store (rusqlite with
the bundled SQLCipher) must move to a release bundling SQLite 3.54 or newer
(RUSTSEC-2026-0459, ignored in `deny.toml` until then), and libsignal to one
pinning `libcrux-secrets` 0.0.6 or newer (RUSTSEC-2026-0212).

---

### Account-level device linking (QR)

A new browser or CLI profile signing in with only the password trusts the
first account head it reads (docs/plans/rollback-protection.md). Linking it
from an existing device by QR, as Chat links its devices, would carry the
current head across and anchor it from the start. Until then a device that
has Chat's link uses it.

## Important (should-have, can ship after v1)

These aren't blockers — kutup can release without them — but they're real production gaps and should land in v1.1 or shortly after.

### Operations · runbook and alerting

An operator runbook (backups and restore, key and setup-key rotation, a
wipe, an incident) and alerting on the failures that need a person, from the
checklist's operator items.

### Key transparency (after the wipe)

Copy libsignal keytrans: a per-server append-only, verifiable log of
address-hash → account id and account id → authority/key binding, plus rename
chains. Clients verify inclusion and consistency on lookup and monitor their
own entries, so a server showing different users different mappings is
detectable. Federation: each server runs its own log; peers verify a peer's
log for remote lookups. Needs no format change: it logs the already-signed
account ids, key bindings and `AccountRenameV1` chains
(docs/plans/account-ids.md).

### Split the crypto WASM (due: the wipe is done)

The crypto runtime is one module every app loads, and it is close to its size
budget (`frontend/wasm-budgets.json`, raised 2026-11-16 for the identity root,
the block format and the master-key rotation). Split it so each app loads only
what it uses: a core (account records, master keys, roots, the account head)
plus parts loaded on demand for Drive blocks, account and identity work, and
Chat. It changes no stored format, so it waited until after the wipe; each
part then gets its own budget. The wipe is done (2026-11-23) and both crypto
runtimes reached their budgets again with the album record (2026-12-04,
raised by 50000 as a stopgap): this is next for the crypto runtime.

### Chat restore: a restored message not shown (intermittent, CI only)

Master CI on d17bd3864 (2026-12-04, job "Clean-browser Chat backup
recovery") failed spec 169 at its last step: Alice's cleared browser
restores her history and Bob's reply after the identity reset is not shown.
The spec's own diagnostic says the restore was complete, not late:
`protectedCursor=7 state=Protected cursor=7 pendingLines=0 messagesShown=6
arrivedWithin60sMore=0`. Every record was backed up and restored, and one
was still not displayed after another minute. Earlier spec 169 fixes (#339,
2026-10-22) were for a backup that had not finished; this is a different
failure. Five local runs on the same commit passed (2026-12-04), so it is
rare and has only shown on CI so far.

Next time it fails: the record the restore produced for the missing message
(present in the reduced backup, absent from the list), and whether it is the
first message after the reset (sealed to the new identity), are what to
look at. Until then it is a known flake of the recovery job, not a reason to
hold a merge whose own suites pass.

### Chat backup: the reducer and content schema in Rust (after the wipe)

The format already carries what this needs (docs/plans/format-evolution.md,
"Chat backup records"): every record has a `type` (skip class: a type a
client doesn't know is kept and carried through reduction and compaction),
a newer version is "newer than me", and the tie-break compares UTF-8 bytes.
Still open: the reducer (`applyRecords`, `preferBackupRecord` in
`frontend/packages/chat-core/src/backup.ts`) and the display records'
content schema move into `kutup-chat-proto` with checked-in vectors, so the
browser, the CLI and the native apps reduce a backup identically.

### Chat backup: a chunked base as the next version (after the wipe)

The base is one object of up to 128 MiB. A chunked base comes as the next
version of the backup object: its suite (u16) and purpose (u8) sit right
after the magic in the authenticated header (`kutup_crypto::chat_backup`),
and a reader refuses a suite or purpose it doesn't know as "newer than me"
before it looks at the header's length, so today's readers ask for an
update instead of reporting a corrupt backup. Needs: the chunk layout (the
block format's, as Drive and Chat media), a server route for a chunked
base and its manifest field, and the client upload and restore.

### Chat groups: gate new actions by capability (after the wipe)

The account manifest carries each device's capabilities
(docs/plans/format-evolution.md, rule 8; `kutup_chat_proto::Capability`),
every group action names the one its readers need
(`GroupActionV1::capability`, all `GroupChangesV1` at the wipe), and
`kutup_chat_proto::group::missing_capabilities` checks a change against the
member accounts' manifests. Nothing calls the check yet, since every action
of the wipe's release is readable by every device that takes Chat. With the
first new action (its own capability code, added to the registry), the Chat
core checks the members' verified manifests before submitting a change that
carries it and refuses it (or offers the old way) while a member's device
doesn't list the code. The same applies to Drive: a share of a format newer
than `DriveBlocksV2` checks the recipient's editing devices
(`AccountManifestV3::editing_devices_list`).

### Rotate document keys when a device is removed (after W5)

Signal's practice: new sender keys after a member or device leaves. When a
device leaves an account that edits a file, the file's next document key
excludes it, and frames under an older document key count only up to the
rotation's log position. This closes the one case W5 slice 3 leaves open:
someone who holds a removed device's key, together with a dishonest home,
adding frames that claim an earlier manifest sequence
(docs/plans/one-device-list.md §8, slice 3). It needs no format change:
every V3 frame already signs its document key id and key generation, and
the log keeps each frame's document key.
Saved versions are not sender-verified (an editor opening a file loads the
newest version as it is, `catchUp`), so the rotation must cover versions
too: a version saved under an older document key after the rotation's
position doesn't count.

### Keyboard shortcuts in every app (Proton parity)

Asked by the user (2026-11-25): every app gets Proton's shortcuts, as Mail
has them now. Rules for all of them, as Proton's:
- **One account setting turns them all off** ("Keyboard shortcuts", as
  Proton's General setting, kept with the other UI preferences so it
  follows the account), on by default.
- **Never while typing:** no shortcut fires in a field, an editor or an
  open dialog (Escape aside).
- **`?` shows the app's list** (Proton's shortcuts modal), with the
  setting's switch in it.
- **Each app copies Proton's own set** (`MailShortcutsModal`,
  `CalendarShortcutsModal`, Drive's and Pass's); where Proton has none,
  only the list and Escape.

Today:
- **The setting** is built (2026-11-26): `account_ui_preferences.shortcuts`
  (null: on), `@kutup/session/shortcuts` (`isShortcutKey`, the switch), and
  `@kutup/ui`'s `ShortcutsDialog` / `ShortcutsSwitch`.
- **Mail:** Proton's set and the overlay, with the switch; off stops them.
- **Calendar:** Proton's set (`N`, `T`, `1` `2` `3`, arrows) plus `D` `W`
  `M`, and `?` (also from Settings). Still to add: `/` with encrypted search.
- **Drive:** Proton Drive has no set, so `?` lists the keys the file list
  takes; the switch turns off `/` (search) and `?`, list keys always work.
  The switch is also in Drive's Settings.
- **Photos:** the viewer's keys (moving between photos, Escape) only:
  navigation, which stays on; a `?` list comes with its first shortcut.
- **Contacts, Pass:** none yet; the same when they gain one.

### Security log: sign-ins and 2FA events (Proton parity)

`account_security_events` (`GET /api/v1/account/security-events`) records what
changes an account's sign-in: password changes, recoveries, setup rotations
and admin resets. Proton's security log also lists sign-ins (successful and
failed) and two-step changes. Next kinds: `signIn`, `totpOn`, `totpOff`,
`deviceRevoked`. IP addresses only behind an opt-in "advanced logs" setting,
as Proton keeps them, if at all.

### System emails through Kutup's Stalwart

Kutup cannot yet send its own emails: welcome mail for a new account,
password-reset or recovery notices, and share notices ("Alice shared a folder
with you"); the admin's create-user dialog has no "send welcome email" for
that reason, and admins hand over temporary passwords out of band. They go
out through the server's own Stalwart (Kutup Mail), signed with its DKIM
keys, from a system address; no separate SMTP relay or `SMTP_*` settings.
Templates in HTML and plain text, in each account's language.

### Admin · System status endpoint

The desktop Admin Overview's System card is hidden today because the backend doesn't expose uptime, TLS expiry, or the public URL. Useful for self-hosters at a glance.

| What's needed | Where |
|---|---|
| Backend: `GET /admin/system` returning `{ uptime, tlsExpiry, publicURL, version }` | new handler |
| Backend: track process start time, parse cert expiry from TLS config | service-level |
| Frontend: unhide the System card on `AdminOverviewTab` | `frontend/src/components/admin/AdminOverviewTab.tsx` |

### Admin · Required-2FA + Drive-default-quota + trash-retention settings

`/admin/settings` now exposes registration, the default storage quota for
new accounts (10 GiB until changed) and mailbox/temporary-media retention in
desktop-width and mobile-width web layouts. Server-driven required 2FA and
runtime trash retention remain unimplemented; their cards stay hidden.

| What's needed | Where |
|---|---|
| Backend: extend `admin_settings` JSON with `require_2fa_users`, `require_2fa_admins`, `default_storage_quota_bytes`, and `trash_retention_days` | `crates/kutup-server/src/handlers/admin.rs` |
| Backend: enforce `require_2fa_users` on next sign-in (force-set TOTP within N days or block) | `crates/kutup-server/src/handlers/auth.rs` |
| Backend: apply `default_storage_quota_bytes` when creating new users | `crates/kutup-server/src/handlers/admin.rs` |
| Frontend: add the remaining controls without disturbing the shipped Chat-storage controls | `frontend/src/components/admin/AdminSettingsTab.tsx`, mobile equivalent |

### Admin · Danger-zone actions

The design has "Re-index search" and "Purge soft-deleted files now" in a Settings → Danger zone card. Both hidden today.

| What's needed | Where |
|---|---|
| Backend: `POST /admin/actions/reindex-search` (kicks off the encrypted-search reindex) | new |
| Backend: `POST /admin/actions/purge-trash` (forces the trash retention sweeper — `jobs::trash_sweep_once` — to run now) | new |
| Frontend: unhide the danger zone card | both admin Settings tabs |

### Admin · its own app at `admin.<domain>`

Administration lives in the Account app today, on the same origin as every
user's account pages. Moving it to its own app and hostname (like Proton's or
Google Workspace's separate admin consoles) would:

- keep a script injected into a user-facing app (Drive, Mail, Maps…) away
  from the admin interface: a separate origin with its own session;
- let an operator restrict `admin.<domain>` to known addresses or a VPN
  (Tailscale, WireGuard) in nginx, without touching `account.<domain>`;
- allow stricter sign-in for administrators only (a required second factor or
  WebAuthn, short sessions);
- shrink the Account app.

| What's needed | Where |
|---|---|
| Frontend: an `admin` app (the current Admin pages move there), its hostname in the host list, certificate and `KUTUP_ADMIN_URL` | `frontend/apps`, `40-kutup-hosts.sh`, `acme.sh` |
| Backend: admin endpoints accept only sessions issued to the admin origin, and enforce an optional `ADMIN_ALLOWED_IPS` themselves (an nginx rule alone leaves the API reachable through the other hostnames) | `handlers/admin*`, auth |
| Docs: self-hosting (IP allow-list, VPN), threat model | `docs/` |

### Native iOS and Android apps

Not started, and deferred until the web apps are done. Each product is its
own app, one repository per app covering iOS and Android: Kutup Drive, Chat
and Mail first, Photos later, and maybe more such as a password vault
(decided 2026-10-11; the empty `kutup-ios` and `kutup-android` repositories
are retired). The implemented `kutup-client-ffi` boundary is only one
dependency of those products; native UI integration,
platform lifecycle, secure storage, complete Direct/MLS/media/backup parity,
packaging, signing, store metadata, and real-device acceptance remain gated in
their own plans. See [`mobile-build.md`](mobile-build.md) and
[`chat-native-bindings.md`](chat-native-bindings.md).

**The account head in native clients** (docs/plans/rollback-protection.md):
`kutup-client-ffi`'s HTTP transport stores Chat's identity pin list (the
`pins` record of the account-records store, docs/plans/account-records.md)
without the account head today, and reads it unverified. On an account that
keeps one, the server refuses the write (409 `headRequired`), and Chat's pin
sync, which is best effort, keeps to its own pins. Before a native app ships,
its transport reads the records with every page's head verified and writes
them with the next head, through Rust `account_head` and
`kutup_crypto::account_records` (the CLI's `CliHead::records` and
`records_write`), the way the web Chat transport goes through the web head
client:
- a `LocalHeadStateV1` kept in its SQLite store, one device per app;
- the verified index checked on reads;
- the chain started on the index basis;
- a blocked state shown in the app.

`start_client` also does not check the account head yet. The web and the
CLI check it at sign-in (docs/plans/identity-root.md, "After review"), and
`start_client` must do the same before a native app ships: read the head
fresh, check it with the roots' generations before anything signs or seals
with them, start the chain when there is none, and give a typed blocked
error plus a "continue with the server's data" call. The intended way is to
move the IO-free core of the CLI's `CliHead` (verify with segments, too-old
re-anchoring, continuing) into `kutup-crypto` and share it, rather than
write a third copy. The head format is already fixed, so this needs no
format change.

### Native desktop apps

Not started, and planned after the native mobile apps (decided 2026-11-06).
Follow Discord, which announced in November 2026 that it is rebuilding its
client in Rust with [GPUI](https://www.gpui.rs/) on the desktop instead of
Electron (early builds use about 290 MB of RAM against up to 4 GB), while
embedded content such as video and Activities stays web:
- Chat first, as a native GPUI app on the shared Rust core
  (`kutup-chat-core`, `kutup-client-ffi`, `kutup-crypto`), where native
  speed and memory matter most.
- The other apps start inside an embedded web view and get native screens
  one app at a time, where that pays off.
- Office (OnlyOffice) and the whiteboards stay web, since they only run in a
  browser engine.
- Re-check GPUI's maturity and Discord's published approach (a UI layer that
  renders to HTML or GPUI) when this work starts; Iced is the fallback.
- Desktop builds need macOS notarization and Windows Authenticode (see
  [Signed builds](#signed-builds)).

### Responsive web · mobile selection mode

Per the design + user direction: long-press / "Select" button on mobile turns the page into Google-Drive-style full-screen takeover with checkboxes, top "Cancel · N selected · Select all" bar, bottom action bar (Share / Move / Delete / More).

Desktop selection is **explicitly carved out** — kutup keeps its existing no-layout-shift selection pattern there.

| What's needed | Where |
|---|---|
| Frontend: selection state in MobileShell or a context | `frontend/src/components/mobile/` |
| Frontend: row checkboxes on FolderTile + FileListRow when selection mode is on | mobile components |
| Frontend: replace MobileBottomNav with a selection action bar while active | shell |
| Frontend: replace MobilePageHeader with the selection top bar while active | shell |

### Responsive web · optional file filters, view modes, and gestures

The current Files page intentionally removed the old non-functional category
chips and list/grid toggle. Add them only with complete filtering, persistence,
keyboard, and touch behavior.

| What's needed | Where |
|---|---|
| Frontend: wire chip filters to filter the rendered items | `frontend/src/pages/mobile/MobileFilesPage.tsx` |
| Frontend: List vs Grid toggle with localStorage persistence | same |
| Frontend: iOS-style swipe-to-share / swipe-to-delete on file rows | new |

### Responsive web · page transitions

Sub-pages currently appear / disappear instantly. iOS users notice the missing slide-in / slide-out.

| What's needed | Where |
|---|---|
| Frontend: a thin `<RouteTransition />` wrapper that animates push (left → right) and pop (right → left) | `frontend/src/components/mobile/` |

### Responsive web · recently shared by me

The Shared tab has an empty hero for this section. Data is derivable from the shares table; just needs wiring.

### Responsive web · viewer touch tweaks

Excalidraw / photo / PDF viewers work on mobile but some tap targets are desktop-sized + the top status bar overlaps content in places. **Carve-out**: the viewers themselves are NOT redesigned (user said they're "clean and useful"). Just touch + safe-area tweaks.

### Native mobile · push notifications

Native iOS/Android notifications for shared-file and Chat events. Not v1.

| What's needed | Where |
|---|---|
| Apple Push Notification Service setup | external |
| Backend: APNS sender + per-user device-token registry | new |
| Native clients: APNS/FCM registration, permission, and presentation | each native app's repository |

### Responsive/native mobile · recovery-phrase management

The mobile Encryption Keys page explains the recovery boundary and links to
account recovery; it does not claim that an authenticated session can display
or rotate the stored phrase. A future phrase-rotation product needs a separate
security design, backend contract, and word-by-word confirmation flow.

### CI · browser specs on the server's own database role

CI's single-server browser jobs (Mail, and Drive, Office and Chat) start the
stack without `POSTGRES_APP_USER`, so they run with one database role. The
app role, which makes the security and admin logs append-only for the
server (self-hosting.md, "Database roles"), is exercised only by the backup
gate (`tests/chat-backup/compose.yml`) and the isolated e2e stack, and by
the full test before a release (docs/plans/wipe-final-test.md). Setting it
in those jobs' env covers it on every master run.

### Mail · bounces of shared-mailbox sends

A bounce is matched to the message it answers by the Message-ID's keyed hash
under the sender's own mailbox key (docs/plans/server-personal-data.md, As
built L7). A message sent as a shared mailbox is sealed under the group's
key, so a bounce of it matches nothing and is filed as ordinary mail.
Matching it needs the bounce check to hash under the keys of the groups the
account sends for as well.

### Mail · Sieve run by the server

Kutup's server runs filters as its own conditions (docs/plans/mail-filters.md),
so the Sieve editor and import take only what those can hold
(docs/plans/mail-sieve-editor.md): tests on the sender, recipients, subject and
attachments; move, label, read and star. Proton runs the script itself, so
any Sieve its server supports works there. Running Sieve on Kutup's server
(Stalwart has an engine) would need a design for what a script may do with
Kutup's own folders, labels and encryption. Sieve's `vacation` and `redirect`
are already features of their own here (Auto-reply, Forwarding).

### Backup / restore CLI

The database half exists: `scripts/backup-postgres.sh` and `scripts/backup-stalwart.sh` store age-encrypted backups (to an offline key) in a bucket of their own and restore them after checking them (`docs/self-hosting.md`, "Backups"). Deleted blobs stay in the store for `storageDeletedBlobRetentionSeconds` (two days at first), so a dump younger than that restores with every blob it names, and `GET /api/health/ready` reports the newest backup's age. Still open: the blob bucket's second copy is the provider's versioning or replica (not set up by Kutup), the restore drill ran before the wipe on staging (E1, 2026-11-20, "Restore, as last run") and runs again on production after it, a blob that a restored dump names but the store lacks is answered with a 500 (`storage::get_object` turns `NoSuchKey` into a storage error) and shown as "can't be opened … check your connection" instead of a "missing" state (a 404-class answer with its own message), the watcher that alerts on readiness (docs/plans/restore-drill-and-alerting.md, Part 2 B) is deferred, and `kutup backup` / `kutup restore` subcommands in the Rust CLI (`crates/kutup-cli`) to wrap both.

### Edge · Koru instead of nginx (opt-in)

`docker-compose.koru.yml` runs Koru, a web application firewall and reverse proxy, on the edge ports in place of nginx (`docs/self-hosting.md`, "Koru edge (optional)"); nginx stays the default. Koru has no licence yet, so Kutup ships no image or source of it: the image `kutup-koru:<commit>` is built from a checkout on the deploying machine (`scripts/build-koru-image.sh`) and copied to the server by `scripts/deploy.sh` (`docker save | ssh … docker load`, pinned by image id; no registry). Tried on a test stack in block mode (2026-11-24) with the Chat and Drive suites, meetings through the SFU, and TURN over TLS on port 443. Open before it could become the default or ship to self-hosters: a licence and a published, signed image in place of the copy; HTTP/3; TLS ending for passed-through streams (so the relays need no certificate of their own and could get the client's address through a PROXY header to coturn's `--tcp-proxy-port`); compression per route (API answers); rate-limit counters shared across routes, as nginx's zones; route paths with a wildcard inside (Drive's collaboration sockets apart from its other routes); a health command for the distroless image; Mail's certificate with Koru's own ACME. Until then it runs in `detect` mode first, and each event it would have blocked is read before `block`.

**On kutup.dev since 2026-11-24** (detect mode, the existing certificate files; [`research/21-kutup-dev-edge-and-mail-switch.md`](research/21-kutup-dev-edge-and-mail-switch.md)). Next, in order:
- **By 2026-12-15: certificate renewal.** It ran through `docker-compose.acme.yml` and nginx's ACME webroot, both gone with the switch; the certificate is valid until 2027-01-20. Built: `KORU_TLS=acme` has Koru order one certificate for every name and export it into `nginx/certs/`, where the sites, the relays and Stalwart read it, and a systemd path unit reloads Koru and restarts the relays on a new one (`docs/self-hosting.md`, "Certificate renewal"); certbot behind Koru (`docker-compose.koru-certbot.yml`) is the alternative. Left: switching kutup.dev to it (production Let's Encrypt directly: a failed order leaves the files as they are, while staging would replace them with an untrusted certificate).
- **Block mode,** after some days of detect events read (`/api/csp-report` first).
- **Koru serves the app files,** so the frontend container's nginx goes: Koru now has the per-response `{nonce}`, body substitution and precompressed files; Kutup's browser suites run against it first.
- **The deploy's mail check** stops on a redeploy of an unchanged release (Stalwart's setup is not recreated, so it reports nothing new); it should only wait when that container was recreated.

---

## V1 major track · Federated E2EE chat ("ileti")

The shipped web track provides libsignal Direct Chat/Note to Self (and
pairwise groups, off until every slice is done) with encrypted media over the same application edge and
authenticated federation stack as Drive. Chat objects use the same SeaweedFS
infrastructure but separate formats, references, and keys, and count against
the same account storage pool; they are not Drive files. The current UI is part of the main responsive web app,
not a required second domain. Voice/video calls remain a later phase.

The full architecture is captured in `docs/research/11-federated-chat.md` (libsignal v0.97.2 study, Matrix take-vs-leave, single-443 topology, risks), the wire-contract fixes in `docs/research/12-chat-improvements-for-clients.md`, and — decisively — the adversarially-verified comparative study `docs/research/13-chat-architecture-comparative-research.md` (Signal/Matrix/XMPP + local libsignal/Prosody/ejabberd/Monal code). Direction is committed and validated. **Locked decisions:** libsignal-protocol as a pinned wrapped dependency (AGPL-compatible, never reimplement the ratchet); transport-only federation (signed s2s over 443 + `.well-known`, no Matrix-style replicated room state — the DAG is CVE-confirmed as the mistake); PQ (PQXDH + SPQR) always-on with a versioned suite registry, algorithm agility as a protocol mechanism **not** a user downgrade toggle.

The normative wire contract the three clients freeze against is **`docs/chat-protocol.md`** (v1) — it consolidates the wire-affecting decisions from `11-`/`12-`/`13-` into one spec, tagging every field **[IMPL]** (phase-2 server, frozen), **[ADD]** (additive, phase-2b), or **[RSV]** (reserved now, implemented later so it's not a breaking migration). Implement against that.

**Current group decision:** groups are off for the beta (`CHAT_GROUPS`
false) and come back as pairwise groups (Signal-style, each member's devices
reached one to one), replacing the MLS groups of earlier builds, now removed (§9 of the plan). The design is
[`plans/pairwise-groups.md`](plans/pairwise-groups.md) (decided 2026-10-17):
- sender keys over one-to-one sessions;
- Groups v2 state on the server where the group was created;
- members hidden from servers as per-group pseudonyms
  ([`research/20-federated-group-credentials.md`](research/20-federated-group-credentials.md));
- all at once, at most 256 members.

Direct Chat and Note to Self remain on pinned libsignal. **Account/device
authenticity** is a V1 requirement.
Sealed sender remains all-or-nothing with no identified fallback, and all
federation continues to use the common authenticated transport rather than a
room DAG.

Phases (each lands as its own PR-series; the table order is the current delivery
priority, while the stable phase labels keep existing specifications and test
names unambiguous):

| # | Slice | Gate |
|---|---|---|
| 1 | **Spike**: `libsignal-protocol` + `spqr` on wasm32 | ✅ **GO** (2026-07-12, `spikes/libsignal-wasm/`) — compiles for the browser target on stable, full PQXDH+Triple-Ratchet round-trip executes in wasm; web client shares `kutup-chat-core` |
| 2 | Server slice: `kutup-chat-proto` + prekey directory, per-device mailboxes, WSS drain | ✅ landed — `crates/kutup-chat-proto`, migration 021, `handlers/chat.rs`, `chat_hub.rs`, nginx `/api/v1/chat/ws`; full REST + WS contract smoke-verified against the live stack (incl. one-time-prekey consumption, last-resort fallback, the 409 missing/stale/extra device contract, live envelope push). Playwright chat spec lands with phase 2b |
| 2b | Shared core + minimal 1:1 reference web UI | **Implemented and live-stack verified.** Includes durable typed inbound journal/quarantine, SQLCipher/IndexedDB stores, crash-safe registration/prekeys, signed manifests, WASM transport, Web Locks, REST+WS reconciliation, history, Note to Self, and ordinary linked-device sent transcripts. Web remains the product client until the messaging milestone is complete; native packaging/integration is not a gate. |
| 3 | Web federation foundation | **Implemented and two-server live verified:** canonical `username@server`, typed conversations, one persistent v2 server identity, signed `.well-known` endpoint/capability discovery, immutable identity history and authenticated rotation, strict RFC 9421/9530 request/response authentication, replay reservation, DNS-rebinding/SSRF-safe resolution, durable per-destination in-order Chat delivery, device-mismatch recovery, terminal rejection, and sequence-gap replay. Drive now uses that same stack for signed account lookup, domain-bound fragment capabilities, invite acceptance, file lists, idempotent upload/delete, persisted ciphertext digests, and verify-before-release streaming downloads. The isolated harness proves the Drive round trip, that Chat reuses a Drive-established pin, and that Chat retry survives an origin restart while the destination is offline. The generic responsive admin control plane provides a global stop, feature-scoped `disabled`/`allowlist`/`blocklist`/`open` admission and trust floors, directional domain rules, shared Chat/Drive diagnostics, peer search/trust filters, retry-one/retry-visible workflows, TOFU verification, exact immutable quarantine/history evidence, break-glass re-pin, and filtered audit presentation/CSV export. A disabled feature is omitted from discovery while the other remains available. Both old feature-specific federation stacks and raw remote URL routes were removed; there is no v1 downgrade. No alias namespace. See `docs/federation-protocol.md`. |
| 4 | Web contact privacy and trust | **Implemented and two-server verified.** Account-signed complete manifest history, durable gray-TOFU/green-QR/red-quarantine state, explicit account-incarnation replacement, message requests/blocking, contacts-only libsignal sealed sender, offline-root/online-certificate policy, database-backed abuse limits, anonymous local/federated delivery, capability rotation on block, no identified fallback, and the shared typed XChaCha profile envelope are restart- and two-server-browser verified. |
| 5 | MLS private groups | **Removed.** OpenMLS groups with multi-server ordering authorities proved fragile when devices changed on the first live server, and were never on in the beta. Pairwise groups (Signal-style) replace them; the MLS code, routes and `chat_mls_*` tables are gone (pairwise-groups.md §9). |
| 6 | Web messaging and media | **The currently scoped Phase 6 messaging/media slices are implemented: Chat-media is advertised and clean two-server verified; encrypted replies, reactions, author-only edits/deletions, delivery/read receipts, ephemeral typing indicators, disappearing messages, private local search, platform photo/video capture and voice-note recording are present.** Direct, Note-to-Self and MLS attachments use one immutable Rust/WASM-secretstream object, resumable tus upload, sender-free durable federation copies, the account's one administrator-controlled storage pool, manual streaming download, clearable encrypted per-conversation accounting and continuous E2EE history/media backup. Browser camera capture uses the browser/OS permission UI and feeds the resulting file into that same encrypted path without a second format, endpoint or plaintext fallback. Voice recording is browser-permission-owned, bounded to 10 minutes and 64 MiB (or the lower server limit), stops every microphone track on all terminal paths, authenticates its duration in the E2EE descriptor and uses the same immutable media path. Replies bind a canonical logical message UUID only inside the shared E2EE content and survive server-hosted backup restore. Reactions are bounded encrypted set/remove operations reduced as one deterministic latest reaction per account without server-visible metadata. Edits use deterministic author-authenticated replacement operations; irreversible deletion tombstones prevent stale-device resurrection. Batched receipt targets and state remain E2EE; read receipts are browser-local opt-in and MLS views aggregate accounts. Typing controls are E2EE, accepted only for established conversations, excluded from product history/transcripts, locally expiring and burst-throttled to limit MLS one-time KeyPackage pressure. Disappearing timers are hidden E2EE controls; every affected text/attachment authenticates its own 30-second-to-30-day duration, senders count from durable creation, and recipients count from first actual view with the earliest absolute start synchronized privately across their linked devices. Durable plaintext and derived controls are atomically purged, unsaved media references are released, and backup restore or browser replacement cannot restart expiry. Local search uses an index kept only on the device and sealed with the chat store, applies edits/deletes/expiry before showing a hit, and never emits a query or plaintext index to a server. Chat shares the account storage pool (10 GiB by default) with Drive and the other apps; administrators can change it per account. See `docs/chat-media.md` and `docs/chat-protocol.md`. |
| 5b | Confidential broadcast | **No longer a V1 blocker.** The LKH plus small-MLS-control-group design (`docs/broadcast-security-threat-model.md`) depended on MLS; broadcast is reconsidered after pairwise groups. |
| 7 | Web PWA completion | Generic content-free Web Push, offline/restart recovery, responsive/accessibility/browser matrix, security/load tests, and protocol freeze. |
| 8 | Calls | 1:1 WebRTC → SFU group calls; TURN + SNI demux on 443. Separate from the messaging-complete web milestone. |
| 9 | Native clients | **Not started; deferred.** One app per product (Drive, Chat, Mail; later Photos), each in its own repository. Stabilize the UniFFI APIs, package XCFramework/AAR artifacts, complete Keychain/Keystore and lifecycle integration, reach Direct/MLS/media/backup parity, and pass real-device release gates in each app's repository. |

Device-list authenticity (the signed per-account device manifest) is **not** in phase 7 — it is a phase-2b/2 wire-contract requirement per the comparative study.

Device continuity is also a **V1 blocker**, not generic PWA polish. Browser
installations are volatile: site-data eviction, private windows, profile
replacement and manual storage clearing all create new cryptographic devices.
V1 exposes active Chat installations and last activity, supports immediate
revocation, and continuously protects display history in an account-local E2EE
server backup. After unified recovery, a replacement browser restores the
verified encrypted base and event tail, then establishes fresh Direct Chat
and group protocol state for new messages. The UI reports missing, invalid, offline, or
quota-blocked backup state explicitly. Automated manual-fixture setup must not
publish disposable headless devices unless it retains or revokes them.

**Contact states after total device loss: closed.** Who the account
accepted, asked, rejected or blocked is kept in the account's sealed Chat
contact list (`docs/plans/chat-contacts-sync.md`), as Signal's storage
service keeps `ContactRecord`s: a browser restored after every device was
lost reads it before taking any message, so blocks hold and contacts need no
second accept (specs 34 and 164). Left: the native apps' transport has no
contact list routes yet (the list is enabled on the web only; native apps
are not started), and they take Signal's storage-sync timing for blocks
(`BlockTiming::Debounced`).

#### Phase 6 attachment storage and download decision

The normative protocol and threat model are
[`chat-media.md`](chat-media.md) and
[`chat-media-security-threat-model.md`](chat-media-security-threat-model.md).

Chat attachments reuse Kutup's encrypted Drive/TUS and federation machinery;
they do not introduce a second object-storage stack. The sender uploads an
immutable encrypted attachment and retains a retry/outbox copy until every
destination homeserver has durably accepted it. Each destination homeserver
stores one opaque ciphertext copy, reference-counted for all of its local group
members and devices, so a received attachment remains available if the sender
or sender's server later goes offline. Its logical bytes are reported as Chat
media and count against the recipient's account storage pool.

V1 charges Chat to the account's one storage pool, shared with Drive, Photos,
Office and Maps (10 GiB by default, administrator-configured per account). The
Chat storage view splits Chat's part into message history, ordinary delivery
media, and protected history media, shows "Drive and other apps", and links to
the Account app's Settings → Storage page; a future
Photos product receives its own namespace rather than classifying encrypted
MIME data. The same view also shows Chat-media usage per conversation (for
example, `Family group — 842 MiB`) and let the user review or clear that
conversation's stored media. Clearing a recipient's copy releases its quota
and affects that account's linked devices, but never deletes another
participant's copy. The storage pool is administrator-controlled; there is no
user-adjustable media sub-budget in V1.

Per-conversation accounting must not weaken sealed-sender metadata privacy.
The homeserver stores only the recipient, opaque attachment/reference IDs,
storage namespace and bounded ciphertext byte counts; it does not persist a
sender identity or sender-recipient/chat correlation. The client joins those
opaque IDs to its E2EE message index and computes the named per-chat totals
locally.

The attachment-reference index follows the client-derived encrypted-entity
pattern used by Ente for private user entities and derived file data. Kutup
defines a typed `ChatAttachmentLedgerV1` payload and purpose-specific key, while
reusing the common Rust/WASM envelope, canonical encoding and parser machinery.
The homeserver persists only a suite-bearing encrypted entity, random opaque
entity ID, exact ciphertext size, monotonic account cursor/revision and
tombstone state. It cannot read the conversation ID, message ID, media kind or
display name. Clients fetch bounded cursor pages, decrypt and validate them,
then maintain a disposable local IndexedDB/SQLCipher projection for instant
per-chat totals. A recovered or newly linked device can rebuild that projection
from the encrypted remote ledger without trusting another device to remain
online.

Unlike an unauthenticated last-write-wins blob, ledger updates require exact
previous revision/digest continuity and idempotent operation IDs so concurrent
linked devices cannot silently overwrite one another. The server's separate
opaque byte-accounting rows remain authoritative for quota enforcement; the
encrypted client index is authoritative only for private presentation and
cleanup selection. This shares machinery with other future encrypted account
state without sharing its key or typed payload.

V1 device download is always manual: receiving a message may persist its
encrypted attachment at the homeserver, but no photo, audio, video or file is
downloaded to a recipient device until the user taps **Download**. A message
request carries only the encrypted attachment descriptor; its destination
homeserver must not fetch or allocate storage for the blob before the recipient
accepts the request. This prevents an unauthenticated sender from consuming the
recipient's storage quota.

The V1 protocol ceiling is a 2 GiB plaintext-class attachment plus the exact
bounded overhead of its typed ciphertext framing. Every server defaults to that
ceiling and may advertise a lower local limit, but cannot advertise a larger V1
limit. Admission reserves the exact ciphertext bytes before transfer and
rejects an oversized object before object-storage mutation. The server applies
one media-object limit because MIME type remains encrypted; client recording
and preview code may use smaller type-specific limits.

**Save to Drive** decrypts and re-encrypts the attachment into a visible,
recipient-owned Drive collection; that copy is charged to the same pool
separately. Clearing the Chat copy releases its Chat charge. Names, captions, thumbnails, MIME details, capabilities and keys
remain inside the E2EE message; servers handle only bounded opaque ciphertext
and public size/accounting fields.

Post-V1 clients may add WhatsApp-style per-user automatic-download policy,
separately for mobile data, Wi-Fi and roaming and separately for photos, audio,
videos and files, with optional size limits. The settings synchronize between
the user's devices through encrypted Note-to-Self state. They control only
device downloads and never weaken the homeserver's durable-storage rule after
an accepted delivery.

### Platform · Advanced traffic-inspection protection [TODO, after v1]

Add an optional traffic-obfuscation layer for every connection to a Kutup
server and every Kutup server-to-server connection. A shared protected
transport should multiplex Chat, Drive, collaboration, authentication, policy,
identity-manifest, and federation streams instead of creating feature-specific
cover channels. Chat cells carry opaque MLS/anonymous-delivery envelopes;
Drive and collaboration cells carry their existing encrypted requests,
responses, and blob chunks.

This is distinct from sender-metadata minimization and zero-knowledge storage:
fixed-size traffic alone does not hide operation counts, timing, origin
domains, the local authenticated user from their own server, or the recipient
known to its own server. Large Drive transfers also reveal approximate total
size and duration unless bucket padding or correspondingly expensive cover
traffic is enabled.

- Define authenticated, versioned traffic profiles. A required profile never
  silently falls back: unavailable protection queues the message and warns the
  user or pauses the protected operation; weaker transport requires an explicit
  user action.
- Keep **Save mobile data** enabled by default. In this mode use size-bucket
  padding, immediate delivery, opportunistic batching, normal foreground
  connections, and no dummy or constant-rate traffic.
- With **Save mobile data** disabled, use 1,024-byte application cells,
  encrypted bounded fragmentation/reassembly, persistent connections where the
  platform permits, multiplexed batches, dummy cells, and padded
  acknowledgements, errors, authentication exchanges, API responses,
  KeyPackages, MLS control traffic, Drive operations, collaboration updates,
  receipts, and typing events.
- Keep **Hide message timing** disabled by default. When enabled, replace
  scheduled dummy cells with real cells, use a controlled-rate scheduler and
  bounded delay presets, and batch, delay, or disable typing indicators and
  receipts. Urgent security control such as block/device removal may bypass
  artificial delay but must remain padded.
- Allow separate user choices for mobile data and Wi-Fi/Ethernet, synchronize
  them through the MLS Note-to-Self group, and show estimated data use.
- A user may unilaterally send with a stronger profile. Requiring a minimum
  profile needs both users for a direct chat and owner approval plus the group
  ordering quorum for a group.
- Servers advertise supported profiles. Administrators configure global and
  per-feature cell rates, cover-traffic bandwidth budgets, maximum artificial
  delay, padding buckets, large-transfer padding limits, and whether protection
  is offered before login. Server-to-server cover traffic must share one
  authenticated peer channel across features so its cost is amortized.
  Browser/OS background throttling must be surfaced as protection unavailable,
  never treated as permission to downgrade.
- Add strict fragment count, total-size, timeout, replay, deduplication, and
  reassembly-memory bounds. Dummy and real cells must be indistinguishable to
  the passive observer covered by the selected profile.
- Verify packet-size distributions, timing leakage, downgrade behavior, data
  budgets, login/bootstrap behavior, small and large Drive transfers,
  reconnects, background throttling, cross-feature federation batching, and
  adversarial fragment streams before advertising any profile.

---

### Renames · small follow-ups (low)

- `mail::group_keys::wkd_keys` folds each group's address per row: add a folded
  index (or a generated `folded` column) on `mail_groups.address`.
- WKD serves an address's keys under the user ID they were made with (the stored
  spelling); a variant spelling's WKD lookup gets that user ID, which OpenPGP
  clients may not match to the address they asked for.

## New apps (after v1)

Two more apps join Drive and Chat, each built the same way (product owner,
2026-09-26):
- its own origin (`photos.<domain>`, `maps.<domain>`);
- a place in the app switcher;
- one sign-in through session forking, with client types `web-photos` and
  `web-maps`, and `<platform>-photos` / `<platform>-maps` for the native
  apps later;
- the account's one end-to-end encrypted profile;
- federation over the same signed stack.

Each gets a plan in `docs/plans/` before any code. Upstream checkouts for
reference are in `kutup-references/` (`ente`, `comaps`).

### Mail, Calendar and Contacts (like Proton)

Designed in [`research/17-mail-calendar-contacts.md`](research/17-mail-calendar-contacts.md)
(decided 2026-10-09): Proton's split of readable and encrypted fields, one
account and one address (`name@kutup.dev` for Mail, Chat and Drive), one
address book shared by every app, Stalwart beside Kutup with encryption on
arrival, and direct sending. Phases, each with its own plan before code:

- **A. Address keys** (done): OpenPGP (rPGP in `kutup-crypto`), one key per
  address in a master-key envelope, in a signed key list bound to the account
  authority, published by WKD; created after sign-in and shown in Account →
  Settings → Encryption keys
  ([`plans/mail-address-keys.md`](plans/mail-address-keys.md)). Key import,
  export, rotation and marking keys obsolete or compromised came with C3e.
- **B. Contacts** (done): the encrypted address book and its app at
  `contacts.` ([`plans/contacts.md`](plans/contacts.md)): names and emails
  readable and signed by the account, everything else sealed; groups, vCard
  import and export, storage-pool accounting; suggestions in Drive, Photos
  pickers, "Add to contacts" after a Drive share, and Save to contacts in
  Chat (banner, details, group members) and Mail, saved in place.
- **C. Mail** ([`plans/mail.md`](plans/mail.md)): C1 infrastructure,
  done: Stalwart 0.16 beside Kutup (`docker-compose.mail.yml`, its settings
  applied by `stalwart-setup`), the RCPT hook, the LMTP receiver, encryption
  on arrival, storage in the one pool, the self-hosting DNS guide and the
  `scripts/test-mail-inbound.sh` gate. C2, the app at `mail.<domain>`:
  end-to-end mail between Kutup users (encrypted once, a key packet per
  recipient), sending outside through Stalwart (DKIM, sending limits),
  drafts, folders, search on readable fields, safe HTML. Since then: your
  own folders and labels (names sealed), filters, block and allow lists,
  Delete all and auto-delete of Trash and Spam, Mail → Settings. Later:
  body search in the browser, web push. The goal is Proton Mail parity: the gap list and
  its order are in [`plans/mail-parity.md`](plans/mail-parity.md); folders,
  labels and filters come first ([`plans/mail-filters.md`](plans/mail-filters.md)). C3, PGP with outside users (in progress): the
  server finds their keys (WKD, Proton, keys.openpgp.org) and accepts
  ready-made PGP/MIME messages; Mail encrypts to found or pinned keys,
  opens and verifies PGP mail, sends an Autocrypt header and offers to
  trust keys that come with mail; Contacts keeps pinned keys; the mail gate
  runs against a GnuPG correspondent; address keys can be rotated,
  imported, exported and retired. Left: the operator's MX switch from
  Cloudflare (checklist in `self-hosting.md`; for kutup.dev the website
  Worker must also pass WKD through) and the manual Proton check
  (`test/mail-proton.md`).
- **Mail post-quantum (blocked on rPGP).** PQ by default with Proton's v6
  key shape is decided ([`plans/mail-pq-openpgp.md`](plans/mail-pq-openpgp.md)),
  but rPGP 0.21's `pqc` pins `ml-kem` 0.2.1 (doesn't build beside our `kem` 0.3)
  and `ml-dsa` 0.0.4 (RUSTSEC-2025-0144). Decided 2026-10-19: wait for an rPGP
  release on `ml-kem` 0.3 and `ml-dsa` 0.1.x with `cargo deny` clean; no
  upstream PR or fork from us. End-to-end forwarding is built on v4
  independently ([`plans/mail-forwarding.md`](plans/mail-forwarding.md),
  in progress).
- **Mail: DKIM2 for outside forwards.** Stalwart 0.16 can't ARC-seal (removed
  in 0.16.0; ARC is moving to Historic), so outside forwards rely on the
  sender's own DKIM signature surviving. Stalwart's DKIM2 (0.16.12+) is the
  successor; turn it on once a major receiver verifies DKIM2
  ([`plans/mail-forwarding.md`](plans/mail-forwarding.md), "ARC").
- **D. Calendar** ([`plans/calendar.md`](plans/calendar.md)): E1 is built,
  personal calendars at `calendar.<domain>` (keys, encrypted names and
  events, day, week and month views, the editor with time zones). Next:
  E2 recurrence, reminders (web push and email) and `.ics` import and
  export; E3 sharing, links and busy/free; E4 invitations over Mail; E5
  feeds from a URL (E5a built), Chat meetings (E5c built); Google import
  parked (needs Google's verification per server; plans/calendar.md, E5b). The view settings (zone,
  week start, clock) are kept per device until E2 moves them to the account.
  No CalDAV (as Proton). Replaces Chat meetings' `.ics` download (E5).
  E3 (sharing, links, busy/free, [`plans/calendar-e3.md`](plans/calendar-e3.md))
  is built on `post-wipe/calendar-e3`. Left out of it, on purpose: the
  limited (busy-only) member's grid (no preset gives `AVAILABILITY` alone),
  seeing other people's busy times beside an event's participants (E4,
  Q-4), a default for "show others when I'm busy" on new calendars, and
  calendars shared with accounts on other servers (after E5, Q-2).
  The goal is Proton Calendar parity: the gap list and its order are in
  [`plans/calendar-parity.md`](plans/calendar-parity.md).
  E4 (invitations over Mail, [`plans/calendar-e4.md`](plans/calendar-e4.md),
  "As built") is built on `feat/calendar-e4`. Left out of it: busy blocks
  drawn on the grid while planning (a line under each participant instead),
  changing one occurrence of an invitation on its own (its series changes
  as a whole), counter-proposals (shown, as at Proton), a party crasher
  adding themselves from Mail, inviting from a shared mailbox's address, and
  a browser spec of an outside round trip (no stack has both a browser and
  inbound SMTP).
- **Groups** ([`plans/mail-groups.md`](plans/mail-groups.md), agreed
  2026-10-10; G1 done): distribution lists and shared mailboxes with
  their own storage quota, owner/manager/member roles and post policies;
  the role addresses become system groups. G2 moderation, G3 assigning and
  tags. Members see their groups under Group membership in Account
  settings (as Proton's); leaving a group from there is not built (only
  owners and managers change members today, and a shared mailbox needs its
  key rotated when someone leaves).
- **Aliases ("hide my email"), next after groups G1**, modelled on Proton's
  (SimpleLogin, now Proton Pass aliases; `WebClients/packages/pass`, alias
  types and settings), with Apple's Hide My Email and Firefox Relay as the
  simpler cases:
  - an alias is a prefix the person picks plus a suffix the server offers
    and signs (`netflix.x7f2@<alias domain>`), so nobody can claim another's
    suffix; random aliases too; on a separate alias domain, decided
    2026-10-20: `relay.<domain>` (`relay.kutup.dev` on kutup.dev), with its
    own MX, SPF and DKIM, so aliases cannot be guessed from usernames and
    their sending reputation stays apart; later the person's custom domains;
  - each alias has a display name, a note, the site it was made for, an
    on/off switch (off refuses at RCPT) and counts of forwarded, replied and
    blocked mail;
  - it delivers to the owner's mailbox (Proton: one or more verified
    mailboxes, outside ones included; Kutup: the account's own, encrypted on
    arrival, labelled with the alias; outside mailboxes later);
  - alias contacts: each address that writes to an alias becomes a contact
    of it, which can be blocked; replying, or starting a conversation
    ("reverse alias"), sends From the alias so the other side never learns
    the real address;
  - per-account limits; a browser extension or password manager offering an
    alias inside sign-up forms comes later.
  Built on the address records groups introduce (an address owned by an
  account or a group). Its own plan before code.
- **Custom domains** (moved up, decided 2026-10-20): your own domain for
  Mail addresses, following Proton: add the domain, verify ownership and its
  MX, SPF, DKIM and DMARC records, addresses on it with their own keys,
  catch-all. Runs beside Chat groups and Calendar. Plan:
  `plans/mail-custom-domains.md`; the server is built (the web UI is the
  third session's). Open: a signed zone in the mail gate, so DNSSEC
  validation itself is tested end to end (CoreDNS's `dnssec` plugin, a
  test-only trust anchor for hickory, and a backend validating beside the
  one that reads the unsigned test zones).
- **E.** IMAP/SMTP and CalDAV/CardDAV bridge, organisations (which then own
  groups' storage, see the groups plan).

Sending is over IPv4 only (`95.217.238.230`, PTR `mail.kutup.dev`);
outbound port 25 is open on the host (checked 2026-10-09).

### Photos (like Ente Photos)

An end-to-end encrypted photo and video library on `photos.<domain>`.
Plan: docs/plans/photos.md (2026-09-26); slices 1 (the app, the timeline,
the viewer, details read on the device), 2 (favourites, archive, hidden,
Places, editing, trash), 3 (HEIC, RAW, live photos), 4 (private albums) and
5 (albums shared with people here, who may add photos; with people on other
servers, who view them; and public album links) are done. Open: people on
other servers adding their own photos to an album (their photos would live
on their server), and slice 6, tagging on the device.
Reference mostly Ente (`kutup-references/ente`: on-device face grouping,
the Places map, the timeline); Proton's Photos section in its Drive web app
(`kutup-references/WebClients/applications/drive/src/app/photos`, with
albums) is the second reference.
- **Library:** a timeline, albums, favourites, archive and hidden items, and
  trash.
- **Photos are Drive files (decided 2026-09-26):** ordinary files in
  folders you choose, as in Nextcloud Photos and Synology Photos, with
  Drive's encryption (every photo, thumbnail and piece of
  metadata — EXIF, dates, location, captions — under the photo's file key),
  quota, versions, trash and sharing. Uploads and phone backup go to one
  folder you choose (default a normal "Photos" folder in My files); the
  timeline shows that folder plus any other folders you add. The Photos app
  organises them by when and where, not by folder; a photo is one file
  wherever it is and counts once.
- **Albums are views:** an album lists photos without copying them, so one
  photo can be in several albums and still count once.
- **Photo handling:** dates and locations kept per photo (encrypted),
  thumbnails at several sizes, video streaming. Streaming with seeking
  needs the block format in
  [`plans/drive-block-format.md`](plans/drive-block-format.md) (Proton
  Drive's model); until then videos play once downloaded, up to 1 GiB.
- **Sharing:** one photo with single-file sharing
  (docs/plans/drive-file-sharing.md); albums shared with people here and on
  other servers, collaborative albums, and public album links with the key
  in the URL fragment.
- **Tagging on the device:** faces and people, objects and text found by ML
  models that run in the client (Ente's approach), since the server holds
  only ciphertext; the tags are sealed under each photo's file key and
  synced, and search runs over them on the device. Models run in the
  browser and in the native apps; deferred until after the native iOS and
  Android apps (decided 2026-09-27).
- **Uploads:** from the web; automatic backup from the native apps (with
  mobile, see "Native iOS and Android apps"), into your upload folder.
- **Places:** a map of where your photos were taken, like Ente's, inside the
  Photos app, drawn with the shared map component. Photos cluster by area, and opening a spot shows
  what was taken there. The locations come from the encrypted metadata and
  are placed on the map in the browser, so the server learns nothing.
- **Storage (decided 2026-09-26):** one storage quota per account, shared
  by Drive and Photos, the way one Google One plan covers Google Drive and
  Google Photos; as Drive files, photos use it without anything extra.
  Storage pages in both apps show the shared total. **Done (2026-10-09):**
  Chat joined the same pool; there is no separate Chat quota any more
  (migration `081_one_storage_pool` folded Chat usage into it). The Account
  app's Settings → Storage page (`GET /api/v1/account/storage`) shows the pool as a
  ring, largest category first (file kinds worked out in the browser from
  decrypted names, then trash, earlier versions, previews, Chat attachments,
  Chat history, uploads in progress). "Free up space" empties the trash,
  lists large files (10 MB and up) to move to trash, deletes earlier versions
  older than a chosen age (a slider, kept-forever ones only when included),
  and points to Chat's per-conversation clearing. Drive's version history
  deletes a single earlier version, as Proton's does; each file's newest
  version always stays. The sidebar meter in Drive, Photos and Office opens a
  summary pop-up linking to it. **Open:** duplicate photos are not suggested
  yet.
- **Open questions for the plan:** how are live photos, RAW files and
  videos handled (thumbnails and streaming)? How are duplicates found
  without the server learning which files match (a hash kept inside the
  encrypted metadata)? How does the browser keep the timeline of many
  folders fast (a local encrypted index of dates and places), and how do
  albums of photos shared with you work?

### Maps (like CoMaps)

A private map for Chat and Photos, plus lists of pinned places: no tracking,
and your places are yours. It is not a navigation app. Where each part lives
(product owner, 2026-09-26):
1. **Places map, in the Photos app (`photos.`):** where each photo was
   taken. It is part of Photos, not a view in the Maps app.
2. **Pinned place lists, in the Maps app (`maps.`):** end-to-end encrypted lists
   (trips, restaurants, meeting points) that several people edit together,
   shared with people here and on other servers like Drive folders. Your own
   saved pins sync across devices; lists import and export as KML/GPX.
3. **Location, in the Chat app (`chat.`):** sending a place once, and live
   location for a set time, like WhatsApp. Sent, shown and followed inside
   Chat. Both travel end-to-end encrypted inside the chat; a
   live location is a stream of encrypted updates that stops when the time
   runs out or the sender stops it.

Navigation, routing and turn-by-turn directions are not goals. A place can
still be opened in the device's own maps app.

A place is chosen by dropping a pin on the map or taking the device's
current location. City search runs on the device from a downloaded cities
list, as in Ente; searching places by name through a geocoder may come
later.

- **One map component:** a shared package (e.g. `@kutup/map`) that Photos,
  Maps and Chat all use, the way `@kutup/ui` is shared. Each app shows the
  map inside its own pages; none of them sends you to another app to see a
  location.
- **Map data (decided 2026-09-26, docs/plans/maps.md):** no map data on the
  server for now. Tiles come from providers that need no API key
  (OpenFreeMap, OpenStreetMap) or the server's own tile server. The admin
  chooses which are offered and whether traffic goes through a caching proxy
  on the server (off, available or enforced), or turns maps off. Each user
  turns maps on (off by default, with a notice like Ente's) and chooses from
  the admin's list; users cannot add tile servers. Self-hosted map data (the
  CoMaps way) is future work.
- **Privacy:** places, live locations and photo locations stay end-to-end
  encrypted and are drawn in the browser. Loading tiles still reveals the
  area being viewed: directly to the provider, or through the proxy to the
  Kutup server only. With maps off, nothing is requested.
- **Open questions:** in docs/plans/maps.md.

### Settings model

The rule (per account: what leaves the device or protects the account; per
device: ergonomics; the account sets the security floor) is in
[`settings-model.md`](settings-model.md). Not following it yet:

- Chat privacy options (read receipts, typing indicators, link previews,
  always relay calls, default disappearing timer) move into the account,
  sealed; notification content stays a stricter-only device override.
  Owner: third session.
- Pass auto-lock delay and unlock mode move into `pass_settings` as the floor.
  Owner: third session.
- Showing the account when joining a meeting link moves into the account, off
  by default. Owner: third session.
- The account lists which devices keep a Mail search index. Owner: second
  session.

### Pass (KeePass vaults in Drive)

A password manager at `pass.<domain>` whose vaults are standard KeePass
(KDBX 4.1) files in Drive, edited offline everywhere, with KeePassXC and the
other KeePass apps still working and a Kutup three-way merge that never loses
an edit. Plan: [`plans/pass.md`](plans/pass.md); research and decisions:
[`research/19-password-manager.md`](research/19-password-manager.md).

- **New vault: gaps found after the wipe (user, 2026-11-23)** ✅: the
  location picker names folders by their path and makes a new folder or
  subfolder under the chosen one (Drive's New folder); a key file can be
  generated at creation (KeePassXC's XML v2, downloaded and said saved
  before the vault is made, wiped when the dialog closes). Spec 207.
- **K0** ✅: `crates/kutup-pass`, KDBX through the `keepass` crate and the
  three-way merge, with corpus and property tests.
- **K1** ✅: conditional version saves (`basedOn`, `parentVersionId`,
  `X-Kutup-Version`) in Drive; `kutup sync` saves `.kdbx` files as versions
  of the same file and merges them instead of making conflict copies
  (`scripts/verify-pass-sync.sh`).
- **K2a** ✅: vault secrets sealed under the account key
  (`kutup_crypto::pass_vault`; since W3 the account-records scope `passSecrets`); `kutup sync`
  opens vaults with the sign-in, `kutup pass keep|ls|forget`; entries from
  the CLI with `kutup pass ls|search|show|clip|add|edit|rm|generate`
  (docs/plans/pass-gaps-3.md, B2).
- **K2b** ✅: vault editing in `kutup-pass` (KeePass semantics: history,
  recycle bin, deletions recorded) and `kutup-pass-wasm`.
- **K2c** ✅: the website at `pass.<domain>`: vaults from Drive, unlock with
  the sign-in, entries with TOTP, attachments and history, the offline
  outbox, merges with review marks (specs 76–79).
- **Pass next:** sharing single entries. The security report (weak,
  reused, expired), the account-password and PIN locks, CSV import from
  other password managers, website icons (through Kutup or off, per account,
  as Proton) and custom icons (the vault's own pictures) are built.
- **K3** ✅: divergence is prevented by serialized conditional saves; the
  website works at phone width. **K3b** ✅: `kutup ssh-agent` and
  `kutup ssh-add` (`scripts/verify-pass-ssh.sh`).
- **SSH keys shown as SSH keys on the website.** Today an entry with a
  key shows only its raw attachments (`id_ed25519`, `KeeAgent.settings`).
  Show it as Proton Pass and Bitwarden show their SSH key items:
  - the key type, the fingerprint and the comment;
  - the public key, with a copy button;
  - the private key hidden, with reveal and copy;
  - whether `kutup ssh-agent` offers it (the KeeAgent settings), as a
    switch;
  - no `KeeAgent.settings` file in the attachment list.

  Also: generate a new Ed25519 key, and import a key file. It is still
  stored the KeeAgent way (`kutup-pass/src/ssh.rs`), so KeePassXC keeps
  working.
- **SSH agent next:** Windows (named pipe), a native macOS approval
  prompt checked on a Mac (the osascript dialog is built but not yet run on
  macOS). `kutup ssh-agent install` (systemd / launchd), desktop approval
  and `status` (noticing another agent in the shell) are built.
- **Pass WASM size.** The search fold (`kutup_search::fold`, NFKD tables)
  added about 86 KB gzipped and the JSON/ZIP importers about 46 KB; the
  budget was raised to 830000 (2026-11-17). Done (2026-11-19): the WASM
  build folds through the browser's own `String.prototype.normalize('NFKD')`
  (`kutup-search`'s `browser` feature, through `js_sys`), native and the CLI
  keep the Rust tables, and `crates/kutup-search/tests/vectors/fold.json`
  holds both to the same results (a Rust test and `scripts/test-pass-wasm.mjs`).
  Pass went from 826,605 to 761,665 bytes gzipped, and Mail's body search
  (its index stays in one browser too) from 204,432 to 139,592. Only such
  indexes may use it: `scripts/check-browser-fold.py` (the static gate) lists
  the crates allowed; the server's keyed search tokens keep the Rust tables. Next lever: `url` pulls
  `idna` and ICU's normalizer data into the Pass WASM (the vendored `keepass`
  crate and `kutup-pass` parse URLs); a host-only parser there would save
  more.
- **Later**: native apps, per [`mobile-build.md`](mobile-build.md); sharing
  single items between users (research 19 §5).

---

## Polish / smaller items (future)

- **A licences page per app (third-party credits).** Each app lists what it
  ships from others and their licences, e.g. Kutup Pass's EFF word list
  (CC BY 3.0), credited today in the generator's passphrase panel.
- **Rate limits across backends (2026-10-21):** every rate limit is an
  administrators' setting (Administration → Rate limits, per account where it
  counts per account), but the windows are counted in each backend's memory.
  Before running several backends behind a balancer, move the
  security-relevant ones (sign-in, registration, recovery) to database
  counters like the sealed-sender budgets (docs/plans/admin-rate-limits.md §5).

### Chat app (web) follow-ups

- **Live tests for sealed federation edge cases (owner: second session).**
  The backlog case is covered (the backup gate runs
  `live_sealed_backlog_does_not_starve_other_destinations`: 150 rows for one
  server, a parked head). Still wanted, on the two-server harness: a sealed
  send to a peer without `chat.v2` that then gains it, and a refused send
  followed by the next sequence.
- **Groups are to be rebuilt.** Group chats (MLS with a federated ordering
  service) proved fragile on the first live server when devices changed, and
  the plan is to rebuild them on an architecture that heals by itself in a
  federation of browsers (see the research report "Self healing encrypted
  group chat"). The beta launches with groups off (`CHAT_GROUPS` defaults to
  false: direct chats only, no group calls; meeting links stay), and direct
  chats get the self-healing first: pushed device-list changes, healing on
  send, undecryptable messages as placeholders that fill in, automatic
  session repair.
- **Pairwise groups replace MLS.** Groups come back on the pairwise,
  self-healing design (each member's devices reached one to one, as Signal's
  groups before MLS), keyed by account ids from the start. The MLS code,
  tables and routes are removed (migration `20261023120000_remove_mls`),
  `chat_mls_pending_requests` among them. MLS anonymous
  delivery deduplicated a reused send id without comparing content, so a
  different copy was dropped silently; the pairwise sends must compare a
  stored digest and refuse it.
- **Networks that block WebSockets: what is left.** Calls get out over TLS
  on port 443 (`turn.` and `sfu-turn.`), Chat reads its mailbox every few
  seconds when its socket cannot open, and a document opens read-only with
  the reason. Not done: live editing over plain HTTPS (a streaming fallback
  for the collaboration hub, for all three editors), and meetings, whose
  signalling (LiveKit) has no transport but WebSockets. Worth building only
  if people are seen behind such gateways.
- **Browser storage and search** ([decision](research/16-browser-storage-architecture.md),
  [earlier research](research/15-client-side-search-index.md)). On the web,
  Proton's model: IndexedDB holding encrypted records under a key wrapped by
  the account master key; no SQLite in the browser. Native keeps SQLCipher.
  - Done (Phase 1): the chat store encrypted at rest (record keys hashed,
    values sealed; a database without the wrapped key starts empty); the backup
    mirror's records, drafts and read positions sealed too. Left as they
    are, on purpose: the hand-off list a meeting page leaves for the
    signed-in app (the page has no account key; the app moves each stay into
    the account's encrypted list and deletes it), and active live shares in
    `sessionStorage`, which ends with the tab.
  - Done (Phase 2): history is read once per change and not at all when
    nothing was written; a per-conversation timeline index in the core,
    written with each commit, gives the list, unread counts and the open
    conversation without reading the whole history (older pages load as the
    view scrolls up, and are let go again back at the newest messages); the
    browser skips laying out and painting rows off screen; the attachment
    ledger and the backup's collection step read only the conversations the
    change journal names.
  - Done (Phase 3): a search index in the chat core, sealed shards written
    with each commit, Turkish folding (İ, I, ı, i → i, accents removed) and
    word-start matching; search no longer reads the whole history.
  - Later (Phase 4): the Office home catalog and name search, one record per
    document in the same encrypted store in its own origin, kept current
    from a server change feed (an account change log with a cursor, or
    per-folder revisions as a first step); today a folder can only be listed
    whole.
- **Office home: what is left.** `office.<domain>` lists the notes, office
  documents and whiteboards an account can open and starts new ones in My
  files; they are Drive files and open on the Office site, where Drive
  sends them too (one address per file). Still open:
  "recent" means last changed, since nothing records when a file was last
  opened; there is no template gallery, only blank documents; a new
  document always goes to My files; files in folders on other servers are
  left out until the editors can open them; a document shows its preview
  only after the editor has saved one.
  The home reads and decrypts every file in every readable folder to find
  the documents among them (as Maps does for its lists), with no limit on
  parallel requests: slow for an account with a very large photo library.
  A server-side query by kind (file kinds are not visible to the server, so
  this needs a sealed index) is the real fix.

- **Direct chats: self-healing.** Worked through in the order of the
  research report "Self healing encrypted group chat" and an audit of the
  direct-chat code against it.
  - Done: a queued message the server will not take no longer keeps the
    mailbox from being read or Chat from opening (it is reported, retried on
    every pass, and holds back only its own conversation); a failed decrypt
    no longer commits a ratchet step without its message; background sync
    failures are caught; a browser whose device was removed elsewhere says
    so and can be set up again instead of "reconnecting" for ever; the
    browser is asked to keep Chat's storage; a send takes no keys from the
    server while it has sessions with the devices it last verified; a
    message that cannot be read repairs its session by itself (reset at most
    once an hour per device, a hidden message hands the sender a fresh
    session) and leaves a notice in the conversation; the server tells an
    account's connected devices when its device list changes
    (`docs/chat-protocol.md`, "Unreadable messages and session repair").
    The message itself is asked for again by id and takes its place when
    it arrives; a contact drops the device list it holds for you when a
    message of yours says your signed list has moved on.
  - Done: the signed and last-resort prekeys rotate every two days, a
    replaced pair is kept as long as the mailbox can still hold a message
    for it, and used one-time ML-KEM prekeys are deleted after the same
    14-day grace as EC ones (`docs/chat-protocol.md`, "Prekeys").
  - Done: the once-an-hour limits on session resets and re-sends are kept
    in the device's store, so a reload or a second tab does not start them
    over; a restore no longer fails when another device writes or compacts
    the history backup meanwhile.
  - Done: writes commit with strict durability; a tab that freezes holding
    the engine lock is taken over after 30 s of silence, and a writer
    generation checked in every write transaction refuses its late writes
    (`docs/chat-protocol.md`, "Browser storage"; browser spec 46).
  - Later: detection of a restored older snapshot of the browser store (the
    server deletes acknowledged mailbox rows, so it holds nothing to compare
    a rolled-back device with; needs its own design); more fault-injection
    tests (killed mid-write, stale snapshot).
- **Group device repair: what is left.** A group now recovers when a
  member's only device is replaced (the account's group list and the
  pairwise copy naming the member, pairwise-groups.md §2).
  Still open: it takes up to two minutes (the device check's period), plus
  three per turn if the first member in line is away, during which the
  replaced device sees the group read-only; a non-administrator cannot
  repair a member who lives on another server; messages sent to the account
  before its new device was admitted are lost to that device and linger in
  its mailbox until they expire.
  The server rule and the engine's cross-account path are covered by browser
  tests (38) and TypeScript unit tests, not yet by Rust unit tests.
- **Direct-chat media: what is left.** Attachments, stickers, view-once
  media and voice notes to another person travel by sealed delivery, which
  needs their profile key (it arrives when they accept the message request)
  and a server that offers sealed sender. Where either is missing the attach
  button stays and says why. A server with no offline root provisions
  sealed sender itself, with roots it generates, uses once and drops
  (`docs/self-hosting.md`, "Contacts-only sealed sender").
- **Meetings: decisions (2026-10-03).** Recorded here so the next round
  starts from them (`docs/chat-calls.md`, "Meetings", has the design):
  - Conversation calls and meetings stay separate. A one-to-one or group
    call cannot be joined by link, because its key comes from the
    conversation's own encryption; inviting an outsider is done by starting
    a meeting from the conversation, which sends the link there.
  - A meeting's chat is its own and temporary: seen by everyone in the
    meeting, kept nowhere, gone on leaving, not shown to late joiners.
    Keeping it would mean a server-held history, which was not wanted for
    this round.
  - A meeting's time is information, not a lock: the server cannot read
    it, and the link works before and after.
  - Calendar integration is a downloadable `.ics` file and nothing more.
    Mail, Calendar and Contacts are planned as later pieces of Kutup;
    recurring meetings, invitations by email and reminders belong to that
    work and are deliberately not built into Chat.
  - The list of meetings an account joined belongs to the account: sealed
    under its key and stored on its server, so every device shows it. (It
    began as a per-browser list, which was poor to use.) It is its own
    small store rather than hidden Note to Self records, because the
    meeting page that records a stay has no Chat session to send from.
  - The waiting room is optional and off by default, because it needs its
    host present: the owner admits people from inside the meeting, in a
    browser where they are signed in to Chat.
  - Hosts remove and mute people, stop a screen share, lock the meeting
    and let everyone waiting in; the owner names co-hosts and ends the
    meeting for everyone (`docs/chat-calls.md`, "Hosts").
  - Removing someone turns the waiting room on rather than changing the
    meeting's keys: they still hold the link, so the door is what keeps
    them out. Excluding someone for good is a new link for the meeting.
  - A removed person's SFU token cannot be withdrawn, so the server
    remembers removed seats and removes one again when it is back in the
    room. A modified client is in the room for the few seconds that takes
    (the SFU tells the others of a newcomer within about three). Closing
    that entirely would mean moving everyone to a new SFU room on every
    removal, interrupting the meeting each time: not done.
  - Ending a meeting starts a new sitting with its own SFU room, so the
    tokens of the ended one open nothing anyone is in.
  - Each browser's identity in a meeting is bound to a secret it holds (a
    seat), so nobody can take another participant's identity, and a
    co-host is still one after reloading.
  - A meeting left without a host gets one: after 20 seconds the
    longest-present participant becomes a co-host (not the owner).
  - The owner is the host only in a browser where they are signed in to
    Chat; elsewhere they are a guest. Accepted.
  - A signed-in person can show their account in a meeting, vouched for by
    the server; a name alone stays what was typed. Guests have only names.
  - Moderation is for meetings only. Group calls wait for the group work;
    one-to-one calls need none.
  - Admitting people without being in the meeting (from the Meetings page
    or a notification) is deliberately not built: a host lets people in
    from inside the meeting.
  - The meeting routes are rate-limited per network address, so some 25
    people waiting behind one address reach the limit. Accepted for now.
- **Meetings: what is left.** The SFU's webhook for "participant joined",
  to remove a returning removed participant as their media connects rather
  than a few seconds later; an expiry for a meeting; unmuting on request
  ("ask to unmute"); a meeting-wide "only hosts share their screen"; a
  link from another server opening inside the person's own Chat; the
  joined-meetings list pushed to other devices as it changes (it is asked
  for again on focus and every half minute).
- **Meetings with Calendar (after Mail, Calendar and Contacts).** Recurring
  meetings, invitations sent by email, reminders, and picking invitees from
  contacts.

### Files workspace follow-up

The Polar Workspace redesign now provides the responsive Files header,
folder-scoped search, creation menus, folder colors, sorting, selection,
upload progress, drag/drop, contextual empty states, and right-side details
inspector. Future work here is performance measurement for very large folders
and optional filtering/view modes backed by real behavior.

### Drive · resumable uploads into folders on other servers

Uploads from the browser go on after a lost connection or a reload
(architecture.md, "Storage layer"), but only into folders on the account's
own server. A folder on another server takes the older multipart path
through this server (`uploadRemote` in
`frontend/apps/drive/src/features/uploads/useUploadActions.ts`): one
request, with neither the waiting nor the resuming. Making it resumable
needs tus (or a chunked equivalent) on the federated upload route, so each
part is acknowledged by the folder's server and an upload can go on from
its offset there.

### Drive · resumable new versions (Replace above 2 GiB)

Done (October 2026): a version goes over tus (`POST /api/v1/drive/uploads` with
`versionOf`, docs/api.md), resumable and of any size, as Proton Drive's
revisions; its metadata and content hash land with it. Still by multipart
(2 GiB): versions into folders on other servers.

### Drive · resuming a whole folder upload

Done (October 2026) by names unique in a folder
(docs/plans/drive-unique-names.md): a folder dropped again goes into the
folder already there, files already there with the same content are not
sent, and the file a reload interrupted is offered to go on (browser specs
49 and 50). What is still not remembered across a reload is the folder
upload as one job: the person drops the folder again to finish it.

### Drive · names unique in a folder: what is left

Done (October 2026): docs/plans/drive-unique-names.md, browser spec 50,
`unique_names_live`, `scripts/verify-cli.sh`. Still open:
- Content hashes for files in folders on other servers: their listings and
  uploads carry no content hash yet, so a clash there always asks.
- A moved file loses its content hash (it is keyed to the folder it left,
  and the plaintext's SHA-256 is not kept): it is asked about, not skipped,
  until uploaded again.
- The CLI has no Replace for a taken name (it skips the same file, and
  `--keep-both` keeps both).

### Drive · identity pins: what is left

Drive, Chat, Contacts and the CLI share one list of trusted identities and
one safety number (docs/plans/drive-identity-pins.md). Nothing is left on
the web.

- Deferred: the native apps' screens for the shield and the verification
  dialog. The native apps are not started; each product will be its own app
  in its own repository (docs/mobile-build.md), and these screens come with
  them. Their shared Chat engine already keeps to the list.

### Drive · share dialogs: what is left

Done (October 2026): each person in the file and folder share dialogs has a
role menu on their row (file: Can view, Can edit; folder: Can view, Can add
and edit, Can delete files they added) with Remove in the same menu. A
change re-seals that person's access at the current key and the server
updates their permission in place (`POST /api/v1/drive/files/:id/share`,
`POST /api/v1/drive/collections/:id/share`); nobody is re-added and no key rotates.
Lowering someone stops their writes; they keep the key they already had, as
a viewer does. The file dialog takes the role beside the address. Browser
spec 47 covers both.

Still open:
- People on other servers keep the permissions their invite gave; changing
  them means removing them and sharing again (the dialog says so). In-place
  changes need a federated update of the outgoing share.
- The rest of the layout pass: links and the "editors can share" switch
  grouped apart from the people, the folder dialog's add form in the same
  one-row shape as the file dialog's, and a clear in-progress state on a
  row while its change or a key rotation runs.

### Drive · office documents and whiteboards across servers

Notes and place lists are edited together live across servers
(docs/plans/collab-federation.md). Office documents and whiteboards from
another server open for viewing and download only, until their editors use
the routed endpoints that notes and lists already use. Deferred (product owner,
2026-09-26) until OnlyOffice is brought into the repo as source we can change.
What it needs, found while starting it:
- **Peer lists across servers.** OnlyOffice drops changes from participants it
  was not told about, and each server's room lists only its own peers. The
  bridge must send its roster home and home must push the merged roster back.
  Entries need a `server` so device ids, which are per server, cannot collide
  (the office bridge keys peers and `indexUser` by device id).
- **Whiteboard images:** `/files/:id/assets/:assetId` relayed like versions.
- Socket, versions, restore and thumbnails taking the remote base, as notes
  do. Also still to come:
shared files in Drive search.

### Office · LaTeX documents (Overleaf-like)

Recorded 2026-10-07. Collaborative LaTeX editing with a live PDF preview,
end-to-end encrypted. Overleaf compiles on its server; Kutup's server cannot
read documents, so compilation happens in the browser, as local-first editors
such as TeXlyre do.

- **Step 1, editing (small, no new dependencies):** open `.tex` (and `.bib`,
  `.sty`, `.cls`) in the existing collaborative text editor (Yjs over the E2EE
  collab layer, CodeMirror). Add the extensions to `TEXT_EXT` and LaTeX
  highlighting (`@codemirror/legacy-modes` `stex`) to `text/lang.ts`. Shared
  cursors, versions and offline edits come with the editor.
- **Step 2, compiling in the browser:** a WebAssembly TeX engine in a worker,
  output shown with pdf.js beside the source. Candidates: SwiftLaTeX's pdfTeX
  and XeTeX engines (AGPL-3.0, like Kutup; TeXlyre maintains a fork) or
  BusyTeX (TeX Live 2026 in WASM). Engines are large (tens of MB) and are
  loaded only when a LaTeX document is opened.
- **TeX Live packages:** fetched on demand. Serve them from the Kutup server
  (or a CDN under its domain), never from a third party: the package list a
  document asks for says something about it. The files are public, so they
  need no encryption, and the browser caches them.
- **Projects:** a document with figures, `.bib` and included files is a
  Drive folder; the compiler reads the folder's files, decrypted in the
  browser, through a virtual file system.
- **Later:** BibTeX/biber, SyncTeX (click in the PDF to jump to the source),
  LuaLaTeX, a template gallery in Office's "New" menu, and Typst (a much
  smaller WASM compiler) as a lighter alternative.
- **Open questions:** engine choice and size budget; the license of whatever
  TeX Live subset is served; how far package coverage reaches without
  LuaLaTeX.

### Office · editor start-up race on reload

On roughly one warm reload in four, ONLYOFFICE's own editor frame loads its
scripts but never reports `onAppReady`, so `api.js` never sends it its
configuration and the loading skeleton stays. The bridge
(`frontend/apps/editor/public/onlyoffice/inner.html`) recovers by mounting the
editor again after 7 seconds, at most twice, so the document opens, but
late. The cause is inside the vendored editor build
(`kutup-project/onlyoffice-editor`); fix it there and drop the watchdog. The office
editing spec (`tests/e2e/specs/03-office-editing.spec.ts`) exercises reloads.

### Chat · two-server browser gate: sanitized output hides start-up failures

On 2026-10-03 the two-server browser gate failed twice on GitHub's runners
with Chat never showing its navigation after a reload. The cause was the
backup validator refusing a correct record (a device continuing a record
another of the account's devices had moved on; fixed, `docs/chat-backup.md`),
which stops Chat from opening. It took a local reproduction with traces to
see, because the sanitized CI output reports only the test line that timed
out. A start-up outcome in that output (opened, or the failure's class) would
make the next such failure diagnosable from CI alone.

One failure of that day is not explained by the fix: in
`34-chat-backup-two-server-recovery`, a group attachment did not appear in a
restored clean browser within 45 seconds, once in three runs.

### Security · Drive key binding epochs are not pinned yet

Suite-2 Drive key bindings carry an epoch (docs/plans/pq-shares.md) so a
client can refuse an older binding a server still holds. Today only epoch 1
exists (registration and the suite upgrade, which the server requires to be
1), so nothing can roll back, and pins (`identity_pins`, the Rust pin format)
don't record it. **Before any epoch 2 is signed** (a suite-2 key change), pins
must store the highest (suite, epoch) per account and refuse a lower one, and
the pin should record the suite rather than infer it from the key's length.

### Security · TLS 1.2 still accepted by the bundled Nginx

`nginx/nginx.conf` allows `TLSv1.2 TLSv1.3` on the web and TURN listeners.
Kept for now (decided 2026-10-18, post-quantum audit) for older clients; the
server's outbound TLS is rustls with aws-lc-rs and prefers X25519MLKEM768.
Revisit together with the inbound key-exchange groups (Nginx's OpenSSL decides
whether browsers get X25519MLKEM768 from it).

### Security · dependency advisories left open

`deny.toml` ignores these, each with its reason; remove an entry as soon as
its fix is in the lockfile. Recorded 2026-10-17.

- **`libcrux-secrets` 0.0.5** (RUSTSEC-2026-0212: constant-time swap and
  select may be wrong on aarch64). Inside libsignal 0.97.2's ML-KEM, which
  pins it exactly. The browser runs it as WASM and the server uses libsignal
  only for sealed-sender certificates, but native aarch64 clients would be
  affected. **Before the native apps:** bump libsignal to a release that pins
  `libcrux-secrets` 0.0.6 or later (chat-core).
- **`libcrux-sha3` 0.0.8** (RUSTSEC-2026-0207 and -0208, SHAKE): neither
  touches ML-KEM, and `hpke-rs` 0.6.1 uses it only in `derive_key_pair` for
  X-Wing and ML-KEM, which Kutup never calls (the groups' X-Wing keys are their
  seeds; X-Wing itself runs on RustCrypto). Goes with the same libsignal bump
  and a newer `hpke-rs`.
- **`hpke-rs` 0.8 waits on the same libsignal bump.** Every `hpke-rs` 0.8
  backend needs `hax-lib` 0.3.7 or later through `libcrux-sha3` 0.0.11, and
  libsignal 0.97.2 pins `hax-lib` 0.3.6 through `libcrux-ml-kem` 0.0.8. Until
  then, the groups' X-Wing suite uses `hpke-rs-rust-crypto` 0.6.1's
  post-quantum KEMs over the released `x-wing` 0.1.1 and `ml-kem` 0.3.3 (pinned
  exactly). `hpke-rs-libcrux` 0.6.1 was not taken: its libcrux 0.0.7 crates
  carry RUSTSEC-2026-0124 (in its ChaCha20-Poly1305), -0209/-0210/-0211 and
  -0330/-0331.
- **`rsa` 0.9.10** (RUSTSEC-2023-0071, Marvin; no fixed release): Kutup never
  decrypts or signs with an RSA private key.
- **Unmaintained**, no replacement in their parents yet: `number_prefix`
  (indicatif, CLI), `proc-macro-error2` (hax-lib, under libsignal's ML-KEM),
  `smallstr` (yrs) and `basic-toml`
  (RUSTSEC-2026-0374, 2026-10-20: askama's compile-time config under uniffi's
  bindings generator, only with `kutup-client-ffi`'s `bindgen` feature; no
  shipped binary links it; uniffi 0.32.2 still uses askama 0.16, so revisit
  at the next uniffi release).
- **`chrono`** (RUSTSEC-2026-0543, 2026-11: unmaintained, not a
  vulnerability, no fixed release): it reaches Pass's vendored `keepass`
  0.15.2 (`kutup-pass`, `kutup-pass-wasm`, `kutup-cli`) and `kutup-cli`
  directly. **To do:** move the vendored `keepass` and the CLI from `chrono`
  to `time` (as the server already uses), then drop the ignore.
- **`libcrux-chacha20poly1305` 0.0.7** (fixed in 0.0.8; a panic on an
  overlong ciphertext buffer, a crash rather than a disclosure). Not in RustSec,
  so `cargo deny` doesn't see it. It reached `kutup-chat-core` and
  `kutup-client-ffi` through OpenMLS's `hpke-rs`, and left with MLS.
- **`braces` 3.0.3** (no fixed release): build time only, through
  Excalidraw's `sass` → `chokidar`.
- **`postcss-selector-parser` 6.0.10** (fixed in 7.1.6, a major release):
  build time only, through `@tailwindcss/typography`, which only parses
  Kutup's own CSS.

### Federation polish

Cross-server presence indicators in collab, outgoing Drive-share revocation,
and federation discovery UX. The common Chat/Drive trust and transport stack is
implemented; these are product-lifecycle improvements above it.

### Test coverage gaps

- Browser-level Drive federation UI coverage (the isolated two-server server
  harness already covers the complete Drive and Chat transport lifecycle)
- Responsive web has an automated phone/desktop axe and state-transition gate;
  physical-device browser coverage and dedicated native-app flows remain open

### Responsive web · skeleton loading everywhere

Make loading feel fast: show the page's shape at once, then fill it in.
The shared `Skeleton` (`frontend/packages/ui/src/components/skeleton.tsx`)
exists, but only Account uses it widely (Drive, Chat, Contacts one place
each; Mail three; Pass, Photos and Office none). Wanted (user, 2026-10-20):
- an app-shell skeleton in each app's `index.html` (sidebar, header, list
  rows), painted before the JavaScript and WebAssembly load, so the first
  paint is the layout, not a blank page or a spinner;
- list and detail skeletons in every app while data loads (Drive's file
  list, Chat's conversation list and thread, Mail's list and reading pane,
  Pass's vault list and entries, Photos' grid, Office's home), matching the
  real layout so nothing jumps when content arrives (the component's rule:
  a skeleton that guesses wrong is worse than none);
- skeletons only for waits; errors and empty states keep their own words;
  respect reduced motion (no shimmer then); en/tr labels for screen readers.
Measure with the performance baselines below (first contentful paint, layout
shift) before and after.

### Performance baselines

`docs/research/perf-baseline-2026-05-06.md` is a single point. Continuous benchmarking (or even a manual quarterly pass) would catch regressions.

### Desktop app

There is no desktop app for now. The Tauri shell, its desktop release
workflow and the `desktop-v*` tags were removed with the multi-app web
rewrite (it expected the old single app). Desktop returns after the Android
and iOS apps, built against the per-app origins.

### Responsive web · federation share-with from sheet

The mobile share sheet doesn't yet expose federated share flows (cross-server) — only public link sharing.

### CLI follow-ups (from the CLI improvements batch)

The `.excalidraw` whiteboard asset extraction/hydration deferral is **done**
(`crates/kutup-cli/src/whiteboard.rs` — upload extracts + re-snapshots,
download re-inlines; Go-CLI parity reached). What remains around the CLI:

- **Share lifecycle management — done** (docs/plans/drive-share-revocation.md):
  owners list who has access and remove members, federated recipients and
  public links in the web app and with `kutup share access` / `kutup share
  remove`; every removal rotates the folder key. Federated uploads stream
  (signed content digest, spooled and checked before parsing).
- **Link password and expiry in the CLI** (docs/plans/drive-link-password.md):
  the web dialogs set both; the CLI's folder re-key already names each
  link's key revision. Still open: `kutup share link --password/--expires`
  (and changing them on an existing link), and `kutup pubshare` opening a
  password-protected link (it gets `401 linkPassword` today: it needs the
  password prompt, the `X-Kutup-Link-Proof` header and the purpose-14 link
  key).
- **Server improvements that unlock better CLI behavior** (noted per the
  "do when we touch the server" decision):
  - `latestVersionId` on the `GET /collections/:id/files` rows (one
    `LEFT JOIN LATERAL`) — kills the sync engine's per-file `list_versions`
    polling (its remote-change signal; `drive_files.updated_at` is never bumped).
  - `trashRetentionDays` in `GET /api/v1/auth/settings` — lets `kutup trash ls`
    show an accurate EXPIRES column on any server config (currently omitted
    rather than hardcoding 30).
- **Web: seeding after a lost claim.** An editor that loses `claim-seed`
  waits for the winner's seed; if the winner never sends it, the document
  opens empty. The seed is the same Yjs item wherever it is made, so the
  editor could send it whenever the log is empty and no version exists, as
  the CLI does (docs/plans/cli-yjs-sync.md, *As built*).
- **Place lists: shared JSON vector.** The CLI writes `.kutupmap` files in the
  web's layout (`encodeListJson`), but no checked-in vector pins the bytes
  between the two. Places added in the same millisecond are ordered by
  locale on the web and by code point in Rust.
- **Sync engine: whiteboard assets.** `kutup sync` pushes/pulls `.excalidraw`
  files as opaque bytes; the extract/hydrate steps only run in
  `upload`/`download`. Wire `crate::whiteboard` into the engine's
  push/pull paths.
- **Streaming multipart uploads** for remote `share upload` — still
  buffers the whole encrypted file in memory (`Part::bytes`); switch to
  `Part::reader` with an encrypting reader for large-file parity with tus.
- **`kutup versions restore` vs collab snapshots.** CLI restore re-encrypts
  with the file key in the block format, while web collab snapshots are
  AEAD envelopes under a derived content key — CLI restore round-trips
  CLI/sync-created files, not live-collab documents. Needs the collab
  content-key path if full parity is wanted.
- **`kutup admin` command group.** The full `/api/v1/admin/*` surface (users,
  quotas, stats, activity, settings, 2FA reset, wipe) has no CLI coverage;
  useful for self-hosters. Deliberately deferred from the improvements batch.

### Go→Rust server rewrite · interactive Swagger UI

The Rust `kutup-server` (`crates/kutup-server`)
generates its OpenAPI spec with `utoipa` and serves the machine-readable document at
`GET /api/v1/openapi.json`. The Go server served an **interactive Swagger UI** at
`/swagger/*` (`swaggo/fiber-swagger`). That route is not yet restored in Rust: the
`utoipa-swagger-ui` crate downloads the Swagger UI bundle from GitHub in its build
script, which breaks offline/sandboxed builds (and the rule that the server compiles
offline). Restore it by vendoring the UI bundle (`SWAGGER_UI_OVERWRITE_FOLDER` or a
`file://` `SWAGGER_UI_DOWNLOAD_URL`) so the build stays network-free, then mount it at
`/swagger`. The OpenAPI JSON is unaffected.

---

## Research / open questions

These live in `docs/research/` because the design hasn't been chosen yet:

- **WebAuthn / passkey support** — not yet captured in `docs/research/`. Would supplement TOTP for second-factor. Useful research before adding.
- **Chat open questions** — advanced traffic-obfuscation profiles, and how
  confidential broadcast is built once pairwise groups replace MLS. Direct
  retention and continuous recovery are specified and implemented; follow the
  current Chat documents rather than the July research baselines.

Collaborative text/Office/whiteboard editing and Drive-style version history
are shipped. Research notes `01`–`08` are retained as the design and debugging
record; they are not open implementation tracks.

---

## Working with this file

- **When something lands**, delete its entry and update the appropriate `docs/*.md` to describe the now-shipped behavior.
- **When you discover a new gap**, add it here. Be specific: file paths, what endpoint, what the user-visible change is.
- **Don't add items that are pure ideas.** Those belong in `docs/research/` as exploratory notes. This file is for committed, scoped work.
- **The `Blockers for v1` section is the gate to the first `v*` tag.** If you're tempted to ship before everything there is done, push back — the user has explicitly asked for production-grade, not fast.
