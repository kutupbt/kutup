# Contributing

Contributions are welcome. This guide covers local development setup for both the backend and frontend.

---

## Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| Rust | 1.91.1+ (stable) | https://rustup.rs/ |
| Node.js | 22 (project and CI job runtime) | https://nodejs.org/ |
| pnpm | 10.28.2 (root package and CI) | `corepack enable` |
| Docker + Compose v2 | latest | https://docs.docker.com/get-docker/ |

---

## Local Development Setup

### 1. Clone and configure

```sh
git clone https://github.com/kutup-project/kutup.git
cd kutup
cp .env.example .env
# Fill in required values — see README for the configuration table
```

### 2. Start infrastructure (database + storage)

The easiest approach is to run the full stack and then replace only the service you're working on:

```sh
docker compose up -d --build
```

For faster iteration, you can run just the infrastructure services and run the backend/frontend natively:

```sh
docker compose up -d postgres seaweedfs-master seaweedfs-volume seaweedfs-filer seaweedfs-s3 seaweedfs-init
```

---

## Backend Development

The backend is a Rust application — `crates/kutup-server` (Axum + sqlx + aws-sdk-s3) in the
root Cargo workspace. It shares the E2EE primitives with the CLI via `crates/kutup-crypto`.

### Running natively

```sh
# Export env vars (or use a tool like direnv)
export DATABASE_URL="postgres://kutup:<POSTGRES_PASSWORD>@localhost:5432/kutup?sslmode=disable"
export JWT_SECRET="<your-jwt-secret-32+chars>"
export OPAQUE_SETUP_KEYS="1:$(openssl rand -base64 32)"   # keep it: it signs everyone in
export S3_ENDPOINT="http://localhost:8333"
export S3_ACCESS_KEY="kutup"
export S3_SECRET_KEY="<your-s3-secret>"
export S3_BUCKET="kutup-files"
export S3_REGION="us-east-1"
export APP_ENV="development"

cargo run -p kutup-server          # or: cargo build --release -p kutup-server
```

The backend starts on `http://localhost:3000`. The binary also has an `orphan-sweep`
subcommand (`cargo run -p kutup-server -- orphan-sweep [--delete]`) for GC'ing orphaned S3
blobs.

> You need to expose the SeaweedFS S3 port to the host. Add `ports: ["8333:8333"]` to the `seaweedfs-s3` service in `docker-compose.yml` temporarily for local dev.

**Full Chat locally.** Without further configuration the server makes its
own identity, group ordering key and sealed-sender root, so direct messages,
attachments to other people and groups work among local accounts. To test
everything on one machine:

- federation identity (optional; needed to talk to a second local server):
  `FEDERATION_SERVER_NAME` equal to `CHAT_SERVER_NAME`
  (e.g. `kutup.localhost`), `FEDERATION_SIGNING_KEY=$(openssl rand -base64 32)`,
  `SERVER_URL=http://kutup.localhost`, and, because the name is private,
  `FEDERATION_TEST_ALLOW_PRIVATE=true` with `APP_ENV=test`. A database whose
  server already made its own identity keeps it (see `docs/self-hosting.md`);
- sealed sender: nothing to set. To try the offline-root mode, generate a root
  and policy for that name with
  `cargo run -p kutup-server --bin kutup-sealed-sender-provision -- root-generate root.key`
  and `… server-issue --domain kutup.localhost --root-key root.key
  --online-key online.key --certificate-id 1001 --activates-at 0
  --expires-at 4102444800 > policy.json`, then set
  `CHAT_SEALED_SENDER_POLICY` to the compact JSON and
  `CHAT_SEALED_SENDER_ONLINE_PRIVATE_KEY` to the contents of `online.key`;
- groups: `CHAT_GROUPS=true`, with federation and sealed sender on.

JSON values need single quotes when the file is sourced by a shell.
`GET /api/v1/auth/settings` → `chat` shows what is advertised.

### Database migrations

Migrations live in `crates/kutup-server/migrations/` (sqlx's reversible
`.up.sql` / `.down.sql` pairs) and are **embedded into the binary at compile
time** via `sqlx::migrate!()`, then applied automatically on startup.

The chain starts at `20261112000000_baseline`: every migration up to the
wipe-2 release, squashed into one schema (docs/plans/w7-schema.md; the
clean-slate release's `20261013000000_baseline` was squashed into it). It was
proven equal to the chain at the squash commit, then edited in place by W7
before anything applied it; from the wipe-2 release on it is never edited. `scripts/check-migration-baseline.sh
<old-ref>` proves a squash equal to the chain it replaces (both applied to an
empty Postgres 16, compared by schema and rows), and `--generate` writes it.
Plans under `docs/plans/` name migrations as they were written before the
squash; what they describe is now part of the baseline.

The rules:

- **Name a new migration by its UTC time**, `YYYYMMDDHHMMSS_<name>`
  (`sqlx migrate add -r <name>` does), never by a number: two pull requests
  cannot take the same name, and landing order needs no coordination. A new
  migration must be newer than every migration on master.
- **Never edit, rename or delete a migration that has been applied
  anywhere** (sqlx checks each applied file's checksum, and refuses a
  database whose applied versions are missing). A change is a new migration.
- A migration that must not meet existing data (a breaking reset) refuses
  it: a `DO` block that `RAISE`s when the data is there, as the baseline does
  for a database from before it.
- `-- no-transaction` migrations run their statements outside sqlx's
  transaction only as one statement: keep `CREATE INDEX CONCURRENTLY` alone
  in its file.
- A development database from before the baseline cannot be upgraded: drop
  it and start empty.

`scripts/check-migrations.sh [base]` enforces the first two rules against a
base revision (default `origin/master`, which CI uses for every branch, since
what has shipped on master is what is applied anywhere; on master itself, the
commit before): every migration on the base is byte-for-byte
unchanged, and every new one is a timestamped `.up.sql`/`.down.sql` pair newer
than the base's newest. A squash, where every base migration is replaced by one
newer `_baseline` pair, is the one exception it recognizes; new migrations
after the squash are ordinary new pairs and must be newer than the baseline.
`scripts/gate.sh static` runs it.

```sh
cargo install sqlx-cli --no-default-features --features postgres   # one-time
sqlx migrate add -r <migration_name> --source crates/kutup-server/migrations
```

Write the forward migration in `.up.sql` and the rollback in `.down.sql`. Because migrations
are embedded at compile time, **rebuild** the server after adding one.

### OpenAPI

The server generates its OpenAPI document with [`utoipa`](https://github.com/juhaku/utoipa)
and serves the machine-readable JSON at `GET /api/v1/openapi.json`. Every HTTP
operation has a path annotation, and a coverage test keeps the generated route set aligned
with the Axum router. An interactive Swagger UI is deferred (see `docs/roadmap.md`).

### Running tests

**The gate.** `scripts/gate.sh` runs the same checks CI runs. Every CI job calls
one of its stages, so a stage that passes locally passes in CI:

```sh
scripts/gate.sh static              # fmt and clippy (every Cargo root), docs, Compose and lockfile checks
scripts/gate.sh rust                # workspace tests; Chat core tests; FFI and fuzz lockfiles
scripts/gate.sh web                 # install, Chat WASM clippy, WASM build, tsc, lint, vitest, WASM vectors, build
scripts/gate.sh browser mail pass   # browser specs of the named suites, against a running stack
scripts/gate.sh live mail           # live gates: mail, backup, federation
scripts/gate.sh all                 # static + rust + web
```

Two crates stay outside the Cargo workspace with their own `Cargo.lock`:
`crates/kutup-chat-core` and `crates/kutup-client-ffi`, as do the `fuzz` targets.
Root-level `cargo fmt --all` and `cargo test --workspace` never see them; the gate
does. Browser spec lists live in `tests/e2e/suites/<suite>.txt`, one path per
line. Add a new spec there, not in the workflow; CI and the gate both read
those files.

The individual commands, for running one thing at a time:

```sh
cargo test                                      # all crates
cargo test -p kutup-crypto                      # crypto byte-parity vectors
cargo clippy --all-targets -- -D warnings       # lints (gate)
cargo fmt --check                               # formatting (gate)
python3 scripts/test-check-docs.py               # checker regression tests
python3 scripts/check-docs.py                    # Markdown links and referenced paths
scripts/gate.sh deny                             # cargo deny, every Cargo root (cargo install cargo-deny --locked)
docker run --rm -v "$PWD:/repo" -w /repo \
  rhysd/actionlint@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667 \
  -no-color                                       # GitHub workflow lint
./scripts/audit-unified-federation.sh           # no feature-owned federation stack
./scripts/test-chat-backup-integration.sh        # real Postgres/SeaweedFS backup lifecycle
./scripts/test-chat-federation.sh               # full two-server API + browser security/recovery gate
./scripts/dev-chat-federation-up.sh              # leave a two-server Chat federation stack running
KUTUP_SERVER=… ./scripts/verify-cli.sh          # the kutup CLI's Drive round trip (registers its own account)
KUTUP_SERVER=… ./scripts/verify-pass-sync.sh    # two machines edit one KeePass vault offline (Kutup Pass K1)
KUTUP_SERVER=… ./scripts/verify-pass-ssh.sh     # the kutup SSH agent against OpenSSH (Kutup Pass K3b)
pnpm -C frontend run test:pass-wasm             # Kutup Pass WASM: edits, saves, merges (after build:wasm)
```

The frontend image checks the nginx sites `frontend/docker/40-kutup-hosts.sh`
writes, report-only and enforced, with `nginx -t` when it is built. To check
them without building it, write them and test them in the image's nginx
(Alpine's, with its brotli module; the `apk add` needs the network):

```sh
d=$(mktemp -d)
for e in 0 1; do
  KUTUP_NGINX_CONF=$d/kutup-$e.conf KUTUP_BASE_DOMAIN=example.test \
    CHAT_SFU_URL=wss://sfu.example.test KUTUP_MAP_DIRECT_ORIGINS=https://tile.example.test \
    KUTUP_CSP_ENFORCE=$e sh frontend/docker/40-kutup-hosts.sh
done
docker run --rm -v "$d:/sites:ro" -v "$PWD/frontend/docker/nginx.conf:/etc/nginx/nginx.conf:ro" alpine:3.23 \
  sh -c 'apk add -q --no-cache nginx nginx-mod-http-brotli && mkdir -p /run/nginx /etc/nginx/conf.d &&
    for e in 0 1; do cp /sites/kutup-$e.conf /etc/nginx/conf.d/kutup.conf && nginx -t || exit 1; done'
```

The backup integration script owns a disposable Compose project and covers the
HTTP lifecycle, fixed-cutoff mailbox/media retention, account purge, object
cleanup, and exact Chat-byte release. It ends with the `kutup` CLI end to end
against the same backend: `scripts/verify-cli.sh`, `scripts/verify-pass-sync.sh`
and `scripts/verify-pass-ssh.sh`, each on an account it registers with
`kutup register`. It tears down its Postgres and SeaweedFS state even on
failure.

The federation harness uses its own Compose project, two tmpfs Postgres
databases, and host ports 39081/39082. Despite its historical filename, it is
the unified Chat + Drive gate: Drive establishes the first peer pin, Chat must
reuse that same identity and policy, and the suite checks the shared admin
evidence/retry/audit control plane. It also covers the Drive share lifecycle,
Chat delivery and durable retry, the global emergency stop, all four admission
modes and directional domain rules independently for both features, and
disabled feature capabilities. Its Playwright phase also covers Direct
security, media, clean two-account browser-loss recovery, lazy protected-media
restore, and fresh post-restore protocol state. It tears the topology down on
exit and does not touch the ordinary development stack. Set `KUTUP_FEDERATION_SKIP_BUILD=1`
only when reusing an image already built from the current checkout.

Run these local gates before requesting or rerunning GitHub CI. CI is final
confirmation, not the first debugging environment. See
[`tests/e2e/README.md`](../tests/e2e/README.md) for the single-server recovery
command, TLS prerequisite, zero-retry policy, and sanitized failure artifacts.

Markdown-only and `docs/**`-only pull requests/pushes run the lightweight
`Documentation` workflow instead of the Rust, WASM, frontend, integration, and
browser matrix. It validates local links, referenced script/workflow/spec paths,
changed-file whitespace, and Compose parsing. A mixed documentation-and-code
change still runs the complete `CI` workflow as well as documentation checks.

Pull requests run the unit, build and backup-lifecycle jobs. The stack gates
build the whole stack, so they run on pushes to `master` and on demand
(Actions → CI → Run workflow, on any branch): clean-browser recovery, the
two-server security gate, the Mail browser specs (the Mail and Contacts
Playwright lines) and the Mail gate (`scripts/test-mail-inbound.sh`, a real
Stalwart with SMTP and GnuPG). Run them locally before opening a pull request,
with `scripts/gate.sh browser …` and `scripts/gate.sh live …`. They carry the image builds' Cargo caches between
runs. Dependabot pull requests also skip the backup-lifecycle job.

Changes confined to `.github/workflows/**` run the separate lightweight
`Workflow validation` workflow. It exercises `actions/checkout@v7`,
`pnpm/action-setup@v6`, `actions/setup-node@v7`, and
`actions/upload-artifact@v7` with the project's Node 22 and pnpm 10.28.2, then
runs the digest-pinned actionlint image. These action majors use the Node 24
GitHub Actions runtime; that implementation detail does not change the Node 22
version used to build and test Kutup. Workflow-only changes skip the complete
CI matrix, while a mixed workflow-and-application change still runs it.

For manual browser testing, use `./scripts/dev-chat-federation-up.sh` instead
of invoking `docker-compose.chat-federation.yml` directly. The helper starts
the same real two-server topology, completes the authenticated admin bootstrap,
and changes both Chat federation policies from their fail-closed allowlist
default to `open`. It is repeatable while its tmpfs databases remain running.
The script prints both URLs and the development-only admin credentials. Override
`KUTUP_FEDERATION_PROJECT`, `KUTUP_FED_A_PORT`, and `KUTUP_FED_B_PORT` to run an
additional isolated topology.

---

## Frontend Development

The frontend is a React 18 + TypeScript app in `frontend/`, built with Vite.

### Running natively

```sh
cd frontend
pnpm install
pnpm dev
```

Vite starts on `http://localhost:5173`. The `vite.config.ts` includes a proxy rule that forwards `/api` requests to the backend at `http://localhost:3000`, so you can develop against a running backend without CORS issues.

### Two local servers (federation)

Sharing across servers (Drive folders and files, Photos albums, Chat) can
be tried natively with two servers. Federation discovery connects to
`http://<server name>/.well-known/kutup/federation.json` on port 80, so a
reverse proxy on port 80 routes by host name to each server's `PORT`:

- **Servers:** for each, a database and bucket of its own, and
  `PORT=3101` (then `3102`), `FEDERATION_SERVER_NAME` and
  `CHAT_SERVER_NAME` set to the same name (`fa.localhost`, `fb.localhost`),
  `SERVER_URL=http://fa.localhost`, a `FEDERATION_SIGNING_KEY` from
  `openssl rand -base64 32`, `FEDERATION_TEST_ALLOW_PRIVATE=true` (only with
  `APP_ENV=test`), and `KUTUP_<APP>_URL` for its apps (below).
- **Proxy:** e.g. `docker run --network host` with an nginx `server` block
  per name, `proxy_pass http://127.0.0.1:3101` and so on.
- **Apps:** each server's apps run on their own origins:
  `KUTUP_DEV_DOMAIN=fa.localhost KUTUP_DEV_PORT_OFFSET=200
  KUTUP_API_TARGET=http://localhost:3101 pnpm -C apps/photos dev` serves
  `http://photos.fa.localhost:5378`.
- **Admission:** an admin of each server opens the feature to other servers
  (Account → Admin → Federation, or `PUT /api/v1/admin/federation` with
  `{"globalEnabled": true, "feature": "drive", "mode": "open", "minimumTrust": "tofu"}`).

### Building for production

```sh
pnpm build
```

Output goes to `frontend/dist/`, which is then served by the frontend Nginx container.

### TypeScript

The project uses strict TypeScript (`"strict": true` in `tsconfig.json`). All new code must type-check cleanly. Run the type checker:

```sh
pnpm tsc --noEmit
```

---

## Project Structure

```
kutup/
├── Cargo.toml               # Root Cargo workspace (backend + CLI + crypto)
├── Dockerfile.server        # Build image for the Rust kutup-server
├── crates/
│   ├── kutup-server/        # Backend API (Axum + sqlx + aws-sdk-s3)
│   │   ├── src/main.rs      # Server setup, route registration, layers, subcommands
│   │   ├── src/handlers/    # HTTP handlers (one file per domain)
│   │   ├── src/{jwt,totp,ssrf,ratelimit,middleware}.rs  # auth, rate limiting, SSRF guard
│   │   ├── src/{storage,jobs,hub}.rs  # S3 client, background jobs, collab room hub
│   │   ├── src/{models,error,config,db,openapi}.rs
│   │   └── migrations/      # SQL migrations (embedded via sqlx::migrate!())
│   ├── kutup-cli/           # The `kutup` CLI (clap)
│   │   └── src/{commands,api,session,syncengine,transfer}/  # commands, HTTP client, session store, sync
│   ├── kutup-crypto/        # Canonical Kutup-owned E2EE formats
│   │   ├── src/{kdf,account_record,drive_envelope,drive_object,named_share,stream,envelope}.rs
│   │   └── tests/vectors/   # Checked-in byte-parity vectors
│   ├── kutup-crypto-wasm/   # Browser bindings for canonical crypto (built twice: crypto, and crypto-calendar with calendars)
│   ├── kutup-chat-proto/    # Typed Chat wire DTOs and validation
│   ├── kutup-federation-proto/ # Shared authenticated federation types
│   ├── kutup-group-send/    # Group send endorsements on libsignal's zkgroup (server issues/verifies, Chat core combines)
│   ├── kutup-pass/          # Kutup Pass core: KeePass (KDBX) vaults, their edits and three-way merge
│   │   └── vendor/keepass/  # Patched copy of the `keepass` crate (see its KUTUP.md)
│   ├── kutup-pass-wasm/     # Browser bindings for Kutup Pass (frontend/wasm/pass-wasm)
│   ├── kutup-chat-core/     # Standalone libsignal engine; native + WASM
│   └── kutup-client-ffi/    # Standalone UniFFI Swift/Kotlin boundary
├── frontend/
│   ├── src/
│   │   ├── api/client.ts    # Axios instance with auth interceptors
│   │   ├── crypto/          # Thin Rust/WASM format adapters + primitive-only stream adapter
│   │   ├── collab/          # Drive editor envelope and WebSocket layer
│   │   ├── chat/            # Direct and group services, backup, media, IndexedDB state
│   │   ├── components/editors/
│   │   │   ├── TextCollabEditor.tsx       # Notes / code (CodeMirror 6 + Yjs)
│   │   │   ├── office/OfficeEditor.tsx    # .docx/.xlsx/.pptx (OnlyOffice bridge)
│   │   │   └── whiteboard/WhiteboardEditor.tsx  # .excalidraw (Excalidraw + last-write-wins)
│   │   ├── pages/           # Drive, Chat, editor, settings, admin, auth routes
│   │   ├── store/           # Redux slices (auth state)
│   │   └── workers/         # Web Worker for Rust/WASM Argon2id KDF
│   ├── public/onlyoffice/   # Bridge source; verified assets overlay during Docker builds
│   └── vite.config.ts       # Dev server proxy config
├── brand/                    # Logo sources (kutup-mark.svg/.png); see TRADEMARK.md
├── nginx/nginx.conf          # Production Nginx config
├── docs/                     # Start at docs/README.md
├── tests/e2e/                # Single- and two-server Playwright gates
├── fuzz/                     # Standalone Chat/security cargo-fuzz package
└── docker-compose.yml
```

---

## Operations

### Orphan-blob sweep

Periodic admin task that walks the bucket for Drive objects no row references any more and deletes them (after the deleted-blob wait): a crash between storing and committing (an upload, a completed tus multipart, a version), a purge or retention pass whose object delete failed, a pruned original, retired version or replaced thumbnail left behind. Drive keeps everything of a file under `files/{file}/…` — `revisions/{revisionId}` (the first upload, a peer's too, and every version), `assets/{assetId}`, `thumbnails/{variant}/{objectId}` — and the sweep derives each row's key from its ids the way the writers do, and looks only at that shape, never at anything else (Chat's and Mail's keys included).

Subcommand on the existing `kutup-server` binary — same Docker image, same env vars, same DB pool.

**Always start with a dry-run.** Default behaviour reports orphans without touching them.

```sh
# Dry-run (default). Lists orphans + summary; no deletions.
docker compose exec backend ./kutup-server orphan-sweep

# Tighter age window for testing — anything older than 1h is fair game.
docker compose exec backend ./kutup-server orphan-sweep --age-floor=1h

# After verifying the dry-run output looks right, actually delete.
docker compose exec backend ./kutup-server orphan-sweep --delete
```

**Flags:**

| Flag | Default | Notes |
|------|---------|-------|
| `--delete` | `false` | Without this, the command is a dry-run. |
| `--age-floor` | `24h` | Skip blobs younger than this. The 24h default absorbs in-flight uploads; lower it only for testing. |
| `--page-sleep` | `200ms` | Sleep between S3 LIST pages. |
| `--prefix` | *(whole bucket)* | Limit the walk to one key prefix, e.g. `files/`. |

**Reading the summary log:**

```
orphan-sweep summary: pages=N keys=N orphans=N skipped-age=N skipped-shape=N deleted=N bytes-reclaimed=N mode=dry-run|delete
```

- `skipped-age` should be > 0 on a healthy bucket (the in-flight upload window). If it's 0 every run, the age floor isn't engaging — investigate before relying on the result.
- `skipped-shape` counts keys that are not Drive's (Chat media and backups, anything foreign); the sweep never deletes these.
- `bytes-reclaimed` is the projected (dry-run) or actual (`--delete`) byte savings.

The sweep does **not** persist progress — a crash mid-run means rerunning from scratch. Acceptable at current scale; revisit if the bucket grows past ~500K objects.

---

## Code Conventions

### Backend (Rust)

- Axum handlers organized by domain (`crates/kutup-server/src/handlers/` — auth, collections, files, shares, federation, admin, …). Each file opens with a `//!` doc comment.
- Use `sqlx` runtime queries (`sqlx::query`/`query_as`) — no compile-time-checked macros (no live DB at build), no ORM.
- All cryptographic operations are the client's responsibility; the backend must never attempt to decrypt anything. Shared primitives live in `crates/kutup-crypto`.
- **Outbound requests to an address a user or a peer named go through one
  fetcher and one address list.** `crates/kutup-server/src/public_fetch.rs`
  is the only way to fetch such a URL (https on 443, or http on 80 where a
  caller opts in; every resolved address public; the connection pinned to
  the checked address; no environment proxy; redirects checked again; size
  and time limits; GET or a POST with a body). `ssrf::is_public` is the one
  address list, used by it and by the federation transport (which alone may
  reach private peers, on a test stack with `FEDERATION_TEST_ALLOW_PRIVATE`).
  Never build a `reqwest::Client` for a user-supplied URL elsewhere. Clients
  for addresses the operator configured (LiveKit, map providers, the storage
  probe) and Web Push (an allow-list of push-service hosts, https only) are
  not user-supplied URLs.
- Gate every change with `cargo clippy --all-targets -- -D warnings` + `cargo fmt` + `cargo test`.

- **A failed query is an error, never an answer.** Permission checks
  (`can_access_collection`, `can_access_file`, `can_write_file`) return
  `Result<bool, sqlx::Error>`; request handlers propagate the error (a 500),
  never read it as "no", "not found" or zero. Code that cannot fail a request
  (a background loop, a WebSocket recheck) logs and retries, and acts only on
  a definite answer: a recheck closes a socket on a definite "no" (a session
  that ended, access gone) and retries on an error; a check guarding a write
  never lets it through on an error (it refuses, or closes the socket).
- **A GET changes nothing a person owns.** A GET may fill caches of derived
  data (a ciphertext digest, map tiles, a peer's policy) or record timing,
  but never creates, changes or deletes user data; that belongs to a write
  request, registration, or the jobs loop.

### Frontend (TypeScript)

- Strict mode is enforced. No `any` types.
- Authored frontend files use `.ts` and `.tsx` only; do not add `.js` or `.jsx`.
- All cryptographic operations go in `src/crypto/`. Components and pages must not call libsodium directly.
- KDF (Argon2id) runs in `src/workers/kdf.worker.ts` to avoid blocking the main thread.
- State management uses Redux Toolkit slices. Keep slices thin — business logic goes in thunks or service functions.
- API calls go through `src/api/v1/client.ts`, which handles token injection and refresh.
- Use semantic theme roles and the responsive ownership boundaries documented
  in [`frontend.md`](frontend.md). A viewport change must not remount services
  or trigger a mutation.
- Bytes that leave the code (request bodies, Blobs, Files, `postMessage`,
  storage) are exactly the view's bytes, never `view.buffer`: a typed array
  from WASM can be a window on the whole WASM memory, and its `.buffer` is all
  of it. Use `exactBytes(view)` from `@kutup/crypto/bytes`; ESLint refuses
  `.buffer` inside those calls. The shared axios client and the default axios
  instance also turn any typed-array body into its exact bytes
  (`packages/session/src/client.ts`). Structured-clone sinks (IndexedDB,
  `postMessage` of an object) copy a contained view's whole buffer and are not
  linted, so store and post arrays that own their bytes.
- Dependency fixes that cannot wait for upstream live in `frontend/patches/`
  (`pnpm patch`, listed under `pnpm.patchedDependencies`). Each patch is a
  small, commented change with a test that fails without it. Today there is
  one: Radix `react-dismissable-layer` (1.1.19 and 1.1.20) decides which layer
  owns Escape from the live layer stack. Unpatched, an Escape pressed just after
  a menu opens inside a dialog closes the dialog
  (`packages/ui/src/components/dialog.test.tsx`). When a Radix upgrade brings
  a new version of that package, carry the patch over or drop it if upstream
  fixed it; `pnpm install` fails while a listed version is no longer in the
  lockfile.
- **Runtime singletons resolve once.** React, its renderer and every library
  that keeps state or a context the whole app shares (sonner, React Query,
  i18next, routing, zustand, Yjs) must be installed once. pnpm installs a
  second copy when the same version resolves with different peers, which a
  lockfile update can do silently (a Dependabot bump once split `sonner`, and
  no toast showed). `scripts/check-lockfile-singletons.py`, in `gate.sh
  static`, fails on it; `pnpm -C frontend dedupe` fixes it.

---

## Submitting Changes

1. Fork the repository and create a feature branch from `master`.
2. Make focused, well-described commits. Each commit should be buildable and leave tests passing.
3. Open a pull request against `master`. Describe **why** the change is needed, not just what it does.
4. For security-related changes (cryptography, authentication, federation), include a brief explanation of the security model impact.

For bug reports and feature requests, open a GitHub issue.
