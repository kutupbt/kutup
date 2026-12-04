<div align="center">

<img src="docs/screenshots/01-drive.png" alt="Kutup Drive" width="900" />

# Kutup

**End-to-end encrypted, self-hosted Drive and federated Chat — with real-time collaboration.**

![Rust](https://img.shields.io/badge/Rust-1.91.1-000000?logo=rust)
![TypeScript](https://img.shields.io/badge/TypeScript-5.4-3178C6?logo=typescript)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker)
![License](https://img.shields.io/badge/License-AGPL--3.0--only-green)

</div>

---

## What is Kutup?

Kutup is a privacy-first file storage, collaboration, and messaging platform you run on your own hardware. File content and metadata, document edits, Chat messages, attachment metadata, and protected Chat history are encrypted on the client before they leave it. The server retains the routing, account, timing, size, quota, and other operational metadata needed to provide the service, but not the protected plaintext or its keys. A random account master key is wrapped for password login and for the separate 24-word recovery path; unwrapped keys live only on the client.

What makes it different from "encrypted Dropbox" clones is the second word in that sentence: **collaboration**. Notes, code, spreadsheets, slides, and whiteboards all sync in real time between peers without giving up the E2EE invariant. The relay sees a stream of opaque AEAD-encrypted, Ed25519-signed frames — it can route them, persist them, and deliver them to other tabs, but it can't read a single byte of content.

Self-hosted by design. One authenticated federation stack carries encrypted Drive shares and Chat between Kutup servers without giving either backend the protected plaintext.

> **Release status:** Kutup is pre-production and has not published its first
> stable `v*` release. The implementation and test gates are
> production-oriented, but operators should review the remaining release
> blockers in [`docs/roadmap.md`](docs/roadmap.md) before serving real users.

---

## Highlights

### One responsive workspace, designed for light and dark

The web client presents Files and Messages as peer workspaces in one responsive
navigation model rather than separate desktop and mobile products. Shared with
me and Trash remain Files views; Settings stays in the workspace shell; and the
role-gated Admin area uses a dedicated shell so administrative navigation never
stacks beside the Files/Messages sidebar. Light, Dark, and System are explicit
preferences applied from authentication through editors and public shares.

### Files & folders that the server can't read

<img src="docs/screenshots/01-drive.png" alt="Drive view" width="800" />

Nested collections, drag-and-drop upload, public share links, per-user folder shares with read/upload/delete permissions, and a hard-baked encryption boundary. Filenames, MIME types, and folder structure are encrypted client-side. Uploads are sealed in 4 MiB blocks with a signed manifest (the block format), so large files stay out of memory and video and audio stream with seeking. Deletes are recoverable: items land in a trash with restore + permanent delete and a configurable retention sweep (30 days by default). Storage backs onto SeaweedFS (S3-compatible).

### Live notes & code

<img src="docs/screenshots/02-notes-editor.png" alt="Notes editor" width="800" />

CodeMirror 6 + Yjs CRDT for `.md`, `.txt`, and 20+ code formats (Go, TS, Rust, Python, C/C++, Java, Shell, …). Multi-user cursors, selection presence, awareness color picked by the user. Every edit is a Yjs binary update wrapped in an AEAD envelope — the server gets opaque ciphertext.

Markdown notes have Edit, Split and Read views with GFM, KaTeX math, Mermaid diagrams, Obsidian's `==highlights==` and callouts (`> [!tip] Title`). In Edit mode a Markdown note reads like the note, as in Obsidian's live preview: away from the cursor the marks hide, bullets become dots, tasks clickable checkboxes, quotes a bar, rules a line, pictures show and Kutup links become chips; the line being edited shows its Markdown (source mode, from the command palette, shows plain Markdown throughout). Notes wrap at a reading width with no line numbers; lists, task lists and quotes continue on Enter (and end on an empty item); Ctrl/⌘+B, I, K and Shift+C format bold, italic, links and inline code; an Outline panel lists the headings and jumps to them; Ctrl/⌘+P opens a command palette of everything a note can do and Ctrl/⌘+O a quick switcher to any file or folder; sections, lists and code blocks fold; focus mode (Ctrl/⌘+Shift+F) hides everything but the note; a right-click menu (after Obsidian's) adds links, formats, turns lines into headings, lists, tasks or quotes, inserts tables, code and math blocks, rules and pictures, and cuts, copies and pastes (as plain text too). Pasting from a web page, Google Docs or Word brings Markdown (headings, lists, tables, links, emphasis) rather than flat text, and pasting a URL over selected text makes it a link (Ctrl/⌘+Shift+V pastes plain text). Pictures pasted or dropped into a note are stored inside it, encrypted under the note's key, and shown in the preview (notes on other servers too, relayed); copies carry them, sealed anew, and a download bundles them (a note as a ZIP with an assets/ folder, a whiteboard as Excalidraw's own format). Typing `[[` links any file or folder in your Drive (`![[` shows a picture): the link is `kutup:file/<id>` or `kutup:folder/<id>`, so renames and moves keep it; the preview shows it as a chip with the item's icon and current name that opens it where it belongs, and a reader who cannot see the item gets a No access chip (a link grants nothing). Code is highlighted as you type, fenced blocks included, and in the preview. Preview code blocks have a copy button and take the fence options docs sites use (GitHub ignores them): ```` ```python title="greet.py" showLineNumbers {2,4-6} ```` gives a file-name bar, numbered lines and highlighted lines.

### Office docs — fully client-side

<img src="docs/screenshots/03-xlsx.png" alt="Spreadsheet editor" width="800" />

`.docx`, `.xlsx`, `.pptx` via [OnlyOffice](https://github.com/ONLYOFFICE), running entirely in the browser using the [CryptPad pattern](docs/onlyoffice.md). Document state is never decrypted server-side. Live cell-selection presence (peer ranges shown as translucent colored rectangles), per-user color, multi-tab differentiation, full conditional formatting, formulas, and charts.

### Whiteboards (Excalidraw)

<img src="docs/screenshots/04-whiteboard.png" alt="Whiteboard" width="800" />

`.excalidraw` files open in [Excalidraw](https://excalidraw.com/) with cross-tab sync. Last-write-wins per element via `versionNonce` + `reconcileElements`. Same E2EE envelope as everything else.

### Version history on every file

<img src="docs/screenshots/05-version-history.png" alt="Version history sidebar" width="800" />

Every Save creates a versioned snapshot. Open the History sidebar in any editor, scroll back, restore. Named "Save version" entries are kept forever; anonymous saves age out (30 days OR 50 versions, whichever yields more). The endpoint is file-type-agnostic — notes, office, whiteboards all use the same plumbing.

### You own your keys

<img src="docs/screenshots/06-settings.png" alt="Settings — devices and presence color" width="800" />

Multi-device with per-device Ed25519 keypairs (revocable individually). Each
Chat installation has an editable account-private name for recognition and a
small immutable numeric device ID used only for protocol routing; renaming an
installation does not rotate keys, replace sessions, or move history. A 24-word
BIP39 recovery phrase doubles as the second factor for account recovery.
Optional TOTP 2FA. A picked presence color follows you across notes and office
editors, on every tab.

### Federated E2EE Chat with continuous recovery

Chat is part of the responsive web app and is available at `/chat` after
sign-in:

- Direct conversations and Note to Self use pinned libsignal PQXDH, Triple
  Ratchet, and SPQR state; groups (off until every slice is done) use Signal's
  sender keys with group state on the group's home server.
- `username@server` addressing, message requests, blocking, account/device
  manifests, safety QR comparison, and contacts-only sealed delivery work
  across Kutup homeservers.
- Replies, reactions, author-authenticated edits and deletions, delivery/read
  state, typing, disappearing messages, expiry tombstones, and private local
  search are supported.
- Photos, files, camera capture, bounded voice notes, encrypted previews,
  manual lazy download, and in-app viewing count against the account's one
  storage pool, shared with Drive and the other apps.

Every durable display-history mutation enters an IndexedDB-backed encrypted
backup outbox. After account recovery, a genuinely empty browser automatically
verifies and restores the latest server-acknowledged base plus event tail, then
creates fresh Direct Chat and group protocol state for new messages. Eligible protected
media restores lazily. This account-local backup is always on, counts against
the same storage pool (10 GiB by default), and does not restore device
keys, ratchets, sender keys, mailbox cursors, receipts, or pending sends.
Device-to-device history transfer is not supported.

---

## Quick Start

```sh
git clone https://github.com/kutup-project/kutup.git
cd kutup
cp .env.example .env
# Edit .env — set strong values for POSTGRES_PASSWORD, JWT_SECRET,
# OPAQUE_SETUP_KEYS, S3_SECRET_KEY, ADMIN_ACCOUNT.
mkdir -p nginx/certs
openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout nginx/certs/privkey.pem -out nginx/certs/fullchain.pem \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1
docker compose up -d --build --wait
```

Open `https://localhost:38443`, accept the local self-signed certificate, log in with the credentials from `ADMIN_ACCOUNT`, save your generated recovery phrase, and you're in. HTTP on port `38080` redirects to HTTPS. The bootstrap account is the protected **break-glass admin** — it can't be demoted, disabled, or deleted; promote any further admins from inside the app. Use a publicly trusted certificate and normal ports for production; see the self-hosting guide.

Office editing works in the default Compose build. The build pulls an
immutable, verified client-side asset image from
[`kutup-project/kutup-office-assets`](https://github.com/kutup-project/kutup-office-assets);
no OnlyOffice DocumentServer or manual installer is required. The
`./install-onlyoffice.sh` script remains available for non-Docker frontend
development and air-gapped image preparation.

---

## CLI

`kutup` is a Rust CLI for the same E2EE primitives as the web — register, login, account recovery, ls, upload (resumable), download, sync, trash, share, versions, devices, 2fa, public-link consumption, file/folder rename. All operations are end-to-end encrypted in your shell; the server only ever sees ciphertext.

Scripting-friendly: every command honors a global `--json` flag (stdout is exactly one JSON document; prompts/progress/status go to stderr, and with `--json` even errors are emitted as JSON on stderr), and exit codes are differentiated — `0` ok, `1` generic, `2` usage, `3` auth/session, `4` not found, `5` network/server, `6` the account's history on the server was rolled back or forked (see `kutup account state`; `kutup account reanchor` goes on with the server's data). Destructive commands prompt `[y/N]` and take `--yes` for non-interactive use.

### Install the CLI

On Linux or macOS (x86-64 or ARM64), into `~/.local/bin`:

```sh
curl -fsSL https://raw.githubusercontent.com/kutup-project/kutup/master/scripts/install-cli.sh | sh
```

On Windows, in PowerShell, into `%LOCALAPPDATA%\Programs\kutup` (added to your user `PATH`):

```powershell
irm https://raw.githubusercontent.com/kutup-project/kutup/master/scripts/install-cli.ps1 | iex
```

Both install the newest CLI release from GitHub Releases and check the
archive's SHA-256 against the release's checksums before installing; a
mismatch or a missing entry stops the install. Neither needs root or
administrator rights. To pick a release or a directory:

```sh
curl -fsSL https://raw.githubusercontent.com/kutup-project/kutup/master/scripts/install-cli.sh | sh -s -- --version v0.0.1 --dir ~/bin
# or KUTUP_VERSION=v0.0.1 KUTUP_INSTALL_DIR=~/bin, also for install-cli.ps1
```

Read the scripts first if you like: [`scripts/install-cli.sh`](scripts/install-cli.sh)
and [`scripts/install-cli.ps1`](scripts/install-cli.ps1). Release binaries are
built for Linux x86-64/ARM64 (glibc), macOS Intel/Apple Silicon, and Windows
x86-64 by [`.github/workflows/release.yml`](.github/workflows/release.yml).

**From source** with Cargo (Rust ≥ 1.91.1):

```sh
cargo install --git https://github.com/kutup-project/kutup --locked kutup-cli   # → ~/.cargo/bin/kutup
```

Or from a checkout:

```sh
git clone https://github.com/kutup-project/kutup.git
cd kutup
cargo build --release -p kutup-cli   # → target/release/kutup
install -m755 target/release/kutup ~/.local/bin/kutup
```

### Common workflows

```sh
# Create an account (client-side crypto; prints a 24-word recovery phrase once).
# When the server takes sign-ups only with a referral code, it is asked for
# (hidden); KUTUP_REGISTRATION_CODE gives it non-interactively.
kutup register --server https://your.kutup.host --username you

# Login (interactive password prompt; password can also come from KUTUP_PASSWORD).
kutup login --server https://your.kutup.host --username you

# Against the local Compose stack and its self-signed certificate (which is
# its own CA, so the CLI's TLS stack refuses it as a server certificate):
# KUTUP_INSECURE_TLS=1 skips certificate checks. Development only.
KUTUP_INSECURE_TLS=1 kutup login --server https://localhost:38443 --username you

# Opt-in SSH agent for the SSH keys kept in your vaults (KeeAgent entries, as
# in KeePassXC), from a folder `kutup sync` keeps; asks before each use.
kutup ssh-agent ./local-folder <folder-id>   # in its own terminal; approvals are asked there
export SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/kutup/ssh-agent.sock   # the line it prints, in your shell
kutup ssh-add ./local-folder <folder-id> "Server key" --lifetime 3600
# Or start it at every login (systemd user unit / launchd agent), asking in a
# desktop dialog; vaults open with the keys your account keeps.
kutup ssh-agent install ./local-folder <folder-id>
kutup ssh-agent status
kutup ssh-agent uninstall

# List your folders + files at the Drive root.
kutup ls
kutup ls <folder-id>           # contents of a sub-folder

# Forgot the password? Reset it with the 24-word recovery phrase
# (KUTUP_RECOVERY_PHRASE + KUTUP_PASSWORD for non-interactive use).
kutup recover --server https://your.kutup.host --username you

# Upload a file. Sealed in 4 MiB blocks (the block format), so file size
# is bounded by disk, not RAM.
# Interrupted uploads RESUME from where the server stopped when you rerun
# the same command (--no-resume restarts from zero). Names are unique
# in a folder: the same file already there is skipped, a different one
# under its name stops the upload unless --keep-both uploads it as
# "name (2)". A directory uploaded again goes into the folder already
# there and sends only what is new.
kutup upload ./big-dataset.tar.gz <folder-id>
kutup upload ./local-dir <folder-id> --recursive

# Download a file. For collab-edited files (notes / office /
# whiteboards) returns the latest snapshot — same content the web
# shows, not the cold-start initial. Whiteboard image assets are
# re-inlined so the .excalidraw is self-contained.
kutup download <file-id>
kutup download <file-id> ./local/path/

# Bidirectional sync: recursive (sub-folders ↔ sub-collections), with
# real change detection — local edits re-upload, remote changes
# re-download, and concurrent edits produce a name.sync-conflict-<ts>
# copy instead of silently overwriting. KeePass vaults (.kdbx) are saved
# as versions of the same file and concurrent edits are merged entry by
# entry (Kutup Pass); the vault key comes from the account (kutup pass
# keep <file-id>), KUTUP_VAULT_PASSWORD / KUTUP_VAULT_KEY_FILE or a prompt.
# A vault made in Kutup Pass with a random key: `kutup pass show-key
# <file-id>` prints it, to open the vault in KeePassXC.
# Deletions propagate only with
# --delete; --dry-run previews without touching anything.
kutup sync ./local-folder <folder-id>
kutup sync ./local-folder <folder-id> --watch          # live fsnotify sync
kutup sync ./local-folder <folder-id> --watch --poll 60 # + poll remote every 60s
kutup sync ./local-folder <folder-id> --delete --dry-run

# Trash: deleted items are recoverable until the retention window ends.
kutup trash ls
kutup trash restore <id>
kutup trash empty --yes

# Rename or move a file or a folder (names are E2EE metadata; content is
# never re-uploaded). Moving a file re-seals only its key for the destination
# (a file whose folder removed someone gets a new key first); moving a folder
# changes nothing encrypted. Moves stay among one owner's folders on this
# server — across owners or servers, download and upload instead.
kutup mv <file-id> "new name.txt"
kutup mv <file-id> --to <folder-id>
kutup mv <folder-id> "New folder name" --folder
kutup mv <folder-id> --folder --to <parent-folder-id>
kutup mv <folder-id> --folder --root

# List versions. Restore is currently safe for CLI/sync-created files;
# live-collaboration snapshots need the web client's derived content-key path.
kutup versions list <file-id>
kutup versions restore <file-id> <version-id>

# Public-link consumption — no kutup login required for the URL itself.
kutup pub get https://your.kutup.host/s/<token>#key=<base64>
kutup pub download <url> <file-id>

# Who the people you share with are: the identities this account trusts
# (shared with Drive and Chat) and comparing a safety number in person.
# Sharing to someone whose identity changed stops unless --share-anyway.
kutup identity list
kutup identity show bob@example.org
kutup identity verify bob@example.org            # compare the digits, then confirm
kutup identity verify bob@example.org --payload 'kutup://verify/chat/v1/…'
kutup identity trust bob@example.org             # after their account was reset

# Discover the rest.
kutup --help
kutup version
```

Large files go either way: the browser encrypts 5 MB at a time as each part is sent (memory stays at about two parts, and an upload goes on after a lost connection or a reload), and the CLI seals the same 4 MiB blocks (XChaCha20-Poly1305, a signed manifest of block hashes) over a Rust reader with a few blocks in memory, resumes an interrupted upload from wherever the server stopped, and reads files back block by block with ranged requests, which suits scripts, servers and very large datasets.

---

## Architecture in 30 seconds

This file-collaboration example shows the common client-encryption boundary. Chat uses its own libsignal protocols and an account-local encrypted backup rather than this document relay:

```mermaid
sequenceDiagram
    autonumber
    participant A as Browser A
    participant R as server relay<br/>(ciphertext only)
    participant B as Browser B

    A->>A: AEAD encrypt + sign
    A->>R: WS frame (header + ciphertext + sig)
    R->>R: verify sig, route by fileId
    R->>B: broadcast (bytes unchanged)
    B->>B: verify sig, decrypt, apply
```

The relay can persist frames (`yjs_update`, `oo_op`, version blobs) but cannot decrypt them. Each file has a random key wrapped by its collection epoch; purpose-separated collaboration and blob keys are derived from that file/collection state, with no plaintext on the wire.

For the full picture (key hierarchy, login flow, federation model, storage layer, wire envelope spec): [docs/architecture.md](docs/architecture.md).

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Rust, [Axum 0.7](https://github.com/tokio-rs/axum) (HTTP + WebSocket), [sqlx](https://github.com/launchbadge/sqlx) (Postgres), [aws-sdk-s3](https://crates.io/crates/aws-sdk-s3), PostgreSQL 16 |
| CLI / crypto | Rust — `dryoc` + RustCrypto (Argon2id, XChaCha20-Poly1305 AEAD and blocks, X25519 HPKE, Ed25519); `clap` CLI |
| Frontend | React 18, TypeScript 5.4, Vite 8, [Redux Toolkit 2](https://redux-toolkit.js.org/), [TailwindCSS](https://tailwindcss.com/) + [Radix UI](https://www.radix-ui.com/) |
| Frontend crypto | Canonical Rust via `kutup-crypto-wasm`; a narrow [libsodium-wrappers-sumo](https://github.com/jedisct1/libsodium.js) adapter supplies browser CSPRNG bytes and a few remaining primitives (`docs/roadmap.md`) |
| Realtime collab | Yjs 13 + `y-codemirror.next` (notes); OnlyOffice + `x2t` WASM (office); `@excalidraw/excalidraw` (whiteboards); a server relay with per-frame AEAD envelopes |
| Chat | libsignal Direct/Note to Self, pairwise groups (sender keys), IndexedDB state, continuous E2EE history/media backup |
| Storage | [SeaweedFS](https://github.com/seaweedfs/seaweedfs) (S3-compatible) |
| Infrastructure | Docker Compose, Nginx (TLS termination + static asset serving) |
| Testing | Playwright (e2e), `cargo test` (Rust unit + crypto vectors), Vitest (frontend unit), actionlint and repository documentation checks |

---

## Documentation

| | |
|---|---|
| Self-hosting (TLS, backups, reverse proxies, env vars) | [docs/self-hosting.md](docs/self-hosting.md) |
| System architecture (key hierarchy, federation, collab wire) | [docs/architecture.md](docs/architecture.md) |
| Chat protocol, encrypted media, and continuous backup | [docs/chat-protocol.md](docs/chat-protocol.md), [docs/chat-media.md](docs/chat-media.md), [docs/chat-backup.md](docs/chat-backup.md) |
| Chat threat models | [docs/chat-security-threat-model.md](docs/chat-security-threat-model.md), [docs/chat-media-security-threat-model.md](docs/chat-media-security-threat-model.md), [docs/chat-backup-security-threat-model.md](docs/chat-backup-security-threat-model.md) |
| OnlyOffice integration & CryptPad-pinned bundle | [docs/onlyoffice.md](docs/onlyoffice.md) |
| REST API reference | [docs/api.md](docs/api.md) |
| Local dev setup, code conventions, project structure | [docs/contributing.md](docs/contributing.md) |
| Local-first testing and CI workflow routing | [docs/contributing.md](docs/contributing.md), [tests/e2e/README.md](tests/e2e/README.md) |
| Web UI architecture, theme system, and responsive rules | [docs/frontend.md](docs/frontend.md) |
| Documentation map and document-status conventions | [docs/README.md](docs/README.md) |
| Machine-readable OpenAPI document | `/api/v1/openapi.json` on a running stack (interactive Swagger UI is not bundled) |

---

## Acknowledgements

Kutup's design and several of its core technical choices are directly inspired by — and in places adapted from — these projects:

- **[OnlyOffice](https://github.com/ONLYOFFICE)** — AGPL `documenteditor` / `spreadsheeteditor` / `presentationeditor` builds power kutup's collaborative office editing. The bridged iframe + `x2t` WASM converter approach is taken straight from upstream.
- **[CryptPad](https://github.com/cryptpad/cryptpad)** — the pattern of running OnlyOffice client-only with all document state encrypted in the browser is theirs. kutup's office collab follows their playbook (see [docs/onlyoffice.md](docs/onlyoffice.md)).
- **[Ente](https://github.com/ente-io/ente)** — the E2EE primitives (libsodium, the master/collection/file-key hierarchy, Argon2id-derived login keys, streaming chunk format) are modeled on Ente's open-source clients.
- **[Excalidraw](https://github.com/excalidraw/excalidraw)** — kutup's whiteboard editor embeds the upstream `@excalidraw/excalidraw` React component. The status-driven asset flow (`pending` → upload → `saved` → peer fetch on reconcile) and the `versionNonce`-based last-write-wins reconciliation come straight from upstream's collab model.

Where code, schemas, or protocol details were copied or closely adapted, the relevant files carry the upstream license headers.

---

## License & brand

**AGPL-3.0-only** — Copyright (c) 2026 Alperen Albayrak. See [LICENSE](LICENSE).

The OnlyOffice subtree under `frontend/apps/editor/public/onlyoffice/` and the kutup ↔ OnlyOffice bridge in `frontend/packages/editors/src/office/` are licensed AGPL-3.0-or-later (so they can link the OnlyOffice client). Full license boundary: [frontend/apps/editor/public/onlyoffice/LICENSE.md](frontend/apps/editor/public/onlyoffice/LICENSE.md).

The **kutup name, the three-diamond logo, and other brand assets** are not granted by the AGPL — see [TRADEMARK.md](TRADEMARK.md) for what's OK without asking (articles, integration references, screenshots) and what needs permission (selling merch, distributing forks under our name).
