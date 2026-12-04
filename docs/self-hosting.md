# Self-Hosting Guide

This guide covers a production Kutup deployment using Docker Compose.

---

## Prerequisites

- **Docker** 24+ and **Docker Compose** v2 (`docker compose` command, not `docker-compose`)
- A Linux server with at least 1 GB RAM
- A domain name (required for HTTPS and for federation to work correctly)

The checked-in single-node Compose topology is convenient for evaluation, but
its SeaweedFS filer uses the upstream embedded LevelDB store inside the filer
container. Before treating it as production, move filer metadata to a durable
mounted directory or an external supported filer store and test a complete
restore. Until then, never remove/recreate that container without the
`/filerldb2` backup described below. SeaweedFS documents the embedded-store
default in its
[`filer` command source](https://github.com/seaweedfs/seaweedfs/blob/master/weed/command/filer.go).

---

## Quick start

Five steps from a fresh server to the first sign-in. The settings follow the
layout Ente uses for its self-hosted server (a short example env with only
what must be set, every other setting documented with its default:
[`server/config/example.env`](https://github.com/ente-io/ente/blob/main/server/config/example.env)
and its [environment reference](https://ente.com/help/self-hosting/installation/env-var)).

1. **Get the code and the settings file.**

   ```sh
   git clone https://github.com/kutup-project/kutup.git
   cd kutup
   cp .env.example .env
   ```

2. **Fill in the REQUIRED block at the top of `.env`.** Each line says how to
   make its value:

   | Setting | What it is | Make it with |
   |---|---|---|
   | `KUTUP_BASE_DOMAIN` | Your domain; the apps live on `account.`, `drive.`, `chat.`, … under it | — |
   | `SERVER_URL` | This server's public HTTPS address | — |
   | `CHAT_SERVER_NAME` | The name after the `@` in every address; set once | — |
   | `POSTGRES_PASSWORD` | The database password | `openssl rand -hex 32` |
   | `JWT_SECRET` | Signs sessions | `openssl rand -hex 64` |
   | `OPAQUE_SETUP_KEYS` | The server key list: sign-in, group send keys and every account's data key are sealed under it; back it up apart from the database | `echo "1:$(openssl rand -base64 32)"` |
   | `S3_SECRET_KEY` | The bundled object store's secret | `openssl rand -hex 32` |
   | `MAIL_FORWARDING_KEYS` | Mail forwarding's keys; forwarding stays off until it's set; back it up apart from the database | `echo "1:$(openssl rand -base64 32)"` |
   | `ADMIN_ACCOUNT` | The break-glass administrator, `username:password` | — |

   Everything below that block is optional and shows its default. Check the
   file without starting anything:

   ```sh
   docker compose run --rm --no-deps backend check-config
   ```

3. **Point the names at the server.** Each app hostname (`account`, `drive`,
   `chat`, `photos`, `maps`, `office`, `contacts`, `mail`, `pass` and the
   `editor` sandbox, under `KUTUP_BASE_DOMAIN`) needs a DNS record for this
   machine.

4. **Pick the compose files for your setup** and start:

   | You want | Add | Also set in `.env` |
   |---|---|---|
   | The base: every app, the bundled database and object store | `docker-compose.yml` | — |
   | Certificates from Let's Encrypt, renewed by themselves (ports 80 and 443 open) | `docker-compose.acme.yml` | optional `KUTUP_ACME_*` |
   | Mail to and from outside | `docker-compose.mail.yml` | `MAIL_HOSTNAME`, `MAIL_INBOUND_TOKEN`, `STALWART_ADMIN_SECRET` |
   | Your own S3 store (R2, B2, Hetzner, MinIO, AWS) instead of the bundled one | `docker-compose.external-s3.yml` | `S3_ENDPOINT`, `S3_ACCESS_KEY`, `S3_BUCKET`, `S3_REGION` |
   | Images built elsewhere instead of building here | `docker-compose.images.yml` | `KUTUP_SERVER_IMAGE`, `KUTUP_WEB_IMAGE` |

   For example, the base with automatic certificates and mail:

   ```sh
   export COMPOSE_FILE=docker-compose.yml:docker-compose.acme.yml:docker-compose.mail.yml
   docker compose up -d --build --wait
   ```

   Without `docker-compose.acme.yml`, put your certificate and key at
   `nginx/certs/fullchain.pem` and `nginx/certs/privkey.pem` first ("TLS /
   HTTPS" below).

5. **Sign in** at `https://account.<KUTUP_BASE_DOMAIN>` with `ADMIN_ACCOUNT`
   and finish setup ("First login" below).

---

## Configuration reference

`.env.example` is the reference: every setting the server, the compose files
and the scripts read, each once, grouped by area (General, Automatic
certificates, Database and storage, Chat, Calls, Mail, Names and federation,
Rate limits and sign-in lockout, Monitoring, Published images, Advanced), with
its default and one line on what it does. A test
(`env_example_lists_every_setting_once` in `crates/kutup-server/src/config.rs`)
keeps it that way, and checks that the compose files pass each setting the
server reads on to it. The server checks every value at start: one it cannot
read (a number that is not one, an unknown choice, an unknown `RATE_LIMIT_*`
name) stops it with exit code 2 and the full list of problems, never a silent
default. `kutup-server check-config` runs that check alone (no database, no
migrations); run it against a new image and your `.env` before switching over.

**Content-Security-Policy.** The web apps' strict policy
([`content-security-policy.md`](content-security-policy.md)) is sent
report-only beside the older, looser one, and browsers report what it would
block to the server's log (warn level, `content security policy
violation`). Three settings reach the frontend container: `CHAT_SFU_URL`
(Chat may connect to the group-call SFU), `KUTUP_MAP_DIRECT_ORIGINS` (also
read by the server; see Maps) and `KUTUP_CSP_ENFORCE=1`, which enforces the
strict policy and drops the old one. A deployment that runs the frontend
image without the compose file must pass them itself.

**Rate limits** are administrators' settings: Administration → Rate limits
lists every limit the server keeps (sign-in, Drive, Chat, groups, Mail, calls
and maps, Pass, federation, the admin API), what it counts and per what, its
value and its first value. A `RATE_LIMIT_*` or `LOGIN_*` variable only sets
that first value. A change applies at once on the backend that saves it and
within 30 seconds on every other; each value is between 1 and 100 times its
default. On a test stack (`RATE_LIMITS_RELAXED`, test only) the
`RATE_LIMIT_*` ones may go up to 100,000, except those that guard against
guessing (sign-in, the lockout and ceilings, second factors and Pass PINs,
registration and referral codes, recovery, user lookups), which never go
above 100 times their default. The limits counted per account can also be set for one account, on
its page under Administration. The windows are counted in each backend's
memory: with several backends behind a balancer, a client spread over them
can get up to that many times a limit (Kutup runs one backend per server).
The sealed-sender, multi-recipient and Chat-media delivery budgets are
counted in the database (`rate_counters`) and shared; a job deletes the
windows that are over every 15 minutes.

**Chat groups are off by default** (`CHAT_GROUPS=false`): Chat offers direct
chats, calls and meeting links, but no group chats or group calls; the
server reports none and refuses the group routes. Groups return with the
pairwise group design that replaces them (docs/roadmap.md). `CHAT_GROUPS=true`
switches the current groups on, for testing only. Groups need federation
configured: a group's home answers only through the anonymous route, under
a weekly HPKE key derived from the federation identity. A home stores each
group's state and change log with members as per-group pseudonyms, never an
account; `CHAT_GROUP_MAX_MEMBERS` (1 to 256, default 256) seeds the cap on a
group's members and open invitations, which administrators then set under
Server settings, and `CHAT_GROUP_MAX_GROUPS` (default 100000)
the groups it hosts (new groups are also limited per relaying server). A
group's change log keeps only the changes a current member may still read:
those from the earliest revision any member joined at, plus the latest.

Keep `CHAT_SERVER_NAME`, `FEDERATION_SERVER_NAME`, and the public host in
`SERVER_URL` aligned before creating accounts; changing an established account
address or federation identity is a protocol migration, not a DNS-only edit.

`CHAT_MAILBOX_RETENTION_DAYS` and `CHAT_MEDIA_DELIVERY_RETENTION_DAYS` are startup
fallbacks. An administrator can change both at runtime under **Admin → Settings →
Chat storage**; persisted values take precedence without a server restart.
Mailbox retention covers unread Chat delivery ciphertext. Media retention
covers only temporary delivery copies and never deletes protected history-media
copies.

Each account has one storage pool. Drive, Photos, Office, Maps and Chat
(message-history ciphertext, ordinary delivery media, and protected history
media) all count against it. Every account gets the **Default storage quota
(GiB)** set under **Admin → Server settings** (10 GiB until changed), and a
change applies to all of them at once, except an account given its own
**Storage quota (GiB)** under **Admin → Users** (or a quota other than the
default when it was created there), which keeps that one. Lowering
a quota below current use preserves reads and blocks new charged work rather
than evicting files or history.

Users see their pool under **Account → Settings → Storage**: a ring of what
fills it, largest first (file types, trash, earlier versions, previews, Chat
attachments and history, uploads in progress), and **Free up space**, which
empties the trash, lists large files to move to trash, deletes earlier file
versions older than a chosen age and points to Chat's media clearing. The Drive, Photos and Office storage meters open a summary
that links there, as does Chat's storage screen. Only an administrator changes
a quota.

### OpenTelemetry

The backend can export security-path traces and metrics to an OTLP/gRPC
collector. Set `OTEL_EXPORTER_OTLP_ENDPOINT` for a shared collector endpoint,
or set both `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` and
`OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`. If no endpoint is set, the server keeps
normal structured logs without installing an exporter. Once export is
configured, an incomplete or invalid exporter setup is a startup error rather
than a silent fallback.

The Chat security instruments cover authenticated policy lifecycle, monitor
freshness, proof sizes and outcomes, certificate issuance, sealed-send
outcomes, and limiter rejection. Their
attributes are bounded outcome or feature classes; usernames, account/device
identifiers, send IDs, capabilities and hashes, certificates, ciphertext, and
sender-recipient correlations are never metric labels or trace fields.

---

## The stack

Compose injects `S3_ACCESS_KEY` and `S3_SECRET_KEY` from `.env` into SeaweedFS,
the bucket initializer, and the backend. No second credential file needs to be
edited or kept in sync.

The bundled Nginx already requires TLS. Before the first start, place a
certificate and key at `nginx/certs/fullchain.pem` and
`nginx/certs/privkey.pem`. For local evaluation only, generate a self-signed
localhost certificate:

```sh
mkdir -p nginx/certs
openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout nginx/certs/privkey.pem -out nginx/certs/fullchain.pem \
  -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1
```

Use the public-domain certificate procedure below for production. Then start
and wait for every health check:

```sh
docker compose up -d --build --wait
```

This builds the backend and frontend images, then starts all services:

| Service | Role |
|---------|------|
| `postgres` | Database |
| `seaweedfs-master` | SeaweedFS master node |
| `seaweedfs-volume` | SeaweedFS volume server |
| `seaweedfs-filer` | SeaweedFS filer |
| `seaweedfs-s3` | SeaweedFS S3 gateway |
| `seaweedfs-init` | One-shot: creates the S3 bucket |
| `backend` | Rust API server (Axum, internal port 3000) |
| `frontend` | The web apps — account, Drive, Chat, Photos, Maps, Office, Contacts, Mail and Pass — and the OnlyOffice editor sandbox, each on its own hostname (Nginx) |
| `nginx` | TLS reverse proxy — host port 38080 redirects to HTTPS on 38443 by default |

**The web apps and their hostnames.** Each app has its own origin:
`account.`, `drive.`, `chat.`, `photos.`, `maps.`, `office.`, `contacts.`,
`mail.`, `pass.` and `calendar.` under `KUTUP_BASE_DOMAIN` (or the explicit
`KUTUP_{ACCOUNT,DRIVE,CHAT,PHOTOS,MAPS,OFFICE,CONTACTS,MAIL,PASS,CALENDAR}_URL`). One more name,
`editor.` (`KUTUP_EDITOR_URL`), is not an app: it is the sandbox the
OnlyOffice editor runs in, which holds no session and no keys. The backend and the
`frontend` container read the same settings: the backend publishes the map to
the apps, and the `frontend` container serves one app per hostname (any other
hostname gets `404`) and sends the OnlyOffice sandbox's Content Security
Policy, which only Drive may embed. Point all eight names at the server, cover
them with the certificate, and keep the `Host` header when proxying; the
bundled `nginx` does.

**Email addresses and their keys.** Every account with a username has the
address `username@<CHAT_SERVER_NAME>` and an OpenPGP key, created in the
browser after sign-in (Account → Settings → Encryption keys, where keys can
also be replaced by a new one, imported, exported locked with a passphrase,
and marked obsolete or compromised). Outside OpenPGP clients (GnuPG,
Thunderbird, Proton) find the key through Web Key Directory, in one of two
places:

- the direct method, `https://<CHAT_SERVER_NAME>/.well-known/openpgpkey/hu/…`:
  the server name must reach this server over HTTPS (or a proxy in front of
  it must pass `/.well-known/openpgpkey/` through, as for
  `/.well-known/kutup/`);
- the advanced method, `https://openpgpkey.<CHAT_SERVER_NAME>/.well-known/openpgpkey/<CHAT_SERVER_NAME>/hu/…`.
  Clients ask here first whenever the name resolves, and a wildcard DNS
  record makes it resolve. Then it must answer: point it at this server and
  add it to the certificate (`KUTUP_ACME_EXTRA_DOMAINS=openpgpkey.<domain>`).
  Without a wildcard and without this record, the direct method alone is
  used.

The bundled `nginx` routes `/.well-known/openpgpkey/` to the backend on every
hostname. Mail itself is set up in "Mail" below.

---

## First login

Find the admin password confirmation in the backend logs:

```sh
docker compose logs backend | grep -i "admin\|bootstrap"
```

Open `https://localhost:38443` for the default local mapping (or your public
HTTPS domain) and log in. A self-signed local certificate produces a browser
warning. You will be redirected to a first-login setup page where you must:

1. Generate your **recovery phrase** (BIP39 mnemonic) — write it down and store it safely.
2. Optionally configure 2FA.

The recovery phrase is the only way to recover your account if you forget your password. It is never sent to the server.

---

## TLS / HTTPS

The checked-in Nginx configuration already redirects HTTP to HTTPS and serves
the application only from its TLS server block. Certificate files are mounted
read-only from:

```
nginx/certs/
├── fullchain.pem    # Certificate chain
└── privkey.pem      # Private key
```

Nginx cannot become healthy when either file is missing or invalid. After
renewing or replacing them, reload Nginx:

```sh
docker compose exec nginx nginx -s reload
```

The server's own outbound HTTPS (federation with other Kutup servers, Web
Push, outside mail keys, maps and the rest) runs on rustls with aws-lc-rs and
offers the post-quantum hybrid key exchange X25519MLKEM768 first, falling back
to X25519 or the NIST curves for peers without it. Nothing needs configuring.
The bundled Nginx still accepts TLS 1.2 as well as 1.3 (`docs/roadmap.md`).

### Automatic certificates

`docker-compose.acme.yml` adds a small companion that gets a Let's Encrypt
certificate for the app hostnames, renews it, and has Nginx pick each new
one up without a restart. It needs:

- `KUTUP_BASE_DOMAIN` in `.env` (the certificate covers `account`, `drive`,
  `chat`, `photos`, `maps`, `office` and `editor` under it; `KUTUP_ACME_DOMAINS`, a
  comma-separated list, names other hostnames instead, and
  `KUTUP_ACME_EXTRA_DOMAINS` adds names beside them, such as the group-call
  SFU's `sfu.<domain>`);
- each of those hostnames pointing at this machine;
- ports 80 and 443 reachable from the internet, and UDP 443 for HTTP/3
  (optional: browsers fall back to TCP). Let's Encrypt proves ownership by
  fetching a file over port 80, so no DNS credentials are kept on the
  server.

```sh
docker compose -f docker-compose.yml -f docker-compose.acme.yml up -d --wait
```

The overlay publishes Nginx on 80 and 443. On the very first start Nginx
serves a self-signed certificate for the few seconds until the real one
arrives. `KUTUP_ACME_EMAIL` (optional) is where Let's Encrypt sends expiry
warnings; `KUTUP_ACME_STAGING=1` gets untrusted test certificates for trying
a setup out. Follow it with `docker compose ... logs acme`; a failed check is
tried again every 15 minutes. The certificate and Let's Encrypt account live
in the `acme_state` volume and `nginx/certs/`.

### Using Certbot (Let's Encrypt) by hand

Obtain the initial certificate before starting the Compose Nginx, or stop it so
Certbot's standalone listener can own ports 80/443. Copy the live material into
the mounted directory, restrict the private key, then start/reload the stack:

```sh
# On the host (not inside Docker)
certbot certonly --standalone -d kutup.example.com

# Copy into nginx/certs/
mkdir -p nginx/certs
cp /etc/letsencrypt/live/kutup.example.com/fullchain.pem nginx/certs/
cp /etc/letsencrypt/live/kutup.example.com/privkey.pem nginx/certs/
chmod 600 nginx/certs/privkey.pem
docker compose up -d --build --wait
```

The Compose file uses development host ports `38080` and `38443`. A production
deployment can map `80:80` and `443:443`, or keep the loopback mappings and use
an existing edge proxy as described below.

---

## SERVER_URL

`SERVER_URL` must be set to the externally reachable base URL of your instance, including the scheme:

```
SERVER_URL=https://kutup.example.com
```

When chat federation is configured, this value is published as the delegated
`apiBase`. If it is wrong, cross-server sharing and chat routing will not work.

The unified v2 stack uses `FEDERATION_SERVER_NAME` and
`FEDERATION_SIGNING_KEY`. The name is the stable suffix in
`username@server`; no alias namespace is created. The stack persists a
self-signed genesis document and refuses startup if the configured seed is
silently changed. Account manifests are signed by clients and need no separate
server transparency seed. Production
federation requires public HTTPS and rejects loopback, private, link-local, and
other non-public resolved addresses; redirects are disabled.

To rotate the federation identity, keep the current seed in
`FEDERATION_SIGNING_KEY`, set a distinct `FEDERATION_NEXT_SIGNING_KEY`, stop
other replicas, and run:

```sh
docker compose run --rm backend federation-identity rotate
```

The command verifies and dual-signs one transition and is safe to retry. Then
move the new seed into `FEDERATION_SIGNING_KEY`, remove
`FEDERATION_NEXT_SIGNING_KEY`, and restart every replica. Losing the current
seed does not authorize replacement; remote peers will quarantine a competing
history and require an explicitly confirmed break-glass re-pin.

Without these variables the server makes its own identity on first start:
it is named after `CHAT_SERVER_NAME`, anchored at `SERVER_URL` (which must be
canonical HTTPS in production), and its seed is kept in the database table
`server_generated_keys`, so database backups carry it. Chat groups need this
identity even when every member is local, because clients verify each
ordering server's signed policy history; it admits no other server by itself.
Once a server has an identity it never makes another: to manage the seed
yourself (for rotation, say), copy it into the environment unchanged,

```sh
docker compose exec -T postgres psql -U kutup -d kutup -Atc \
  "SELECT encode(private_key, 'base64') FROM server_generated_keys WHERE purpose = 'federationIdentity'"
```

and set it as `FEDERATION_SIGNING_KEY` with `FEDERATION_SERVER_NAME` equal to
`CHAT_SERVER_NAME`. Back up the signing seed either way: losing it does not
authorize silent replacement, and remote servers will quarantine a conflicting
history.

After configuring the identity, manage the unified control plane in **Admin →
Settings → Federation**. It has an emergency global stop and a feature-scoped
mode (`disabled`, `allowlist`, `blocklist`, or `open`), minimum trust
(`tofu` or `verified`), and per-domain inbound/outbound action (`inherit`,
`allow`, or `block`) with an optional trust override. Fresh databases start in
`allowlist`. `disabled` hides discovery/capability advertisement as well as
denying both directions. Saved rules survive mode changes, and `open`
intentionally ignores their admission actions; trust requirements still apply.

Admission policy is applied before outbound discovery/queuing and inbound
origin discovery. Admitted peers must still pass discovery/history signatures,
pinned-identity trust, SSRF, request/response signatures, replay, body,
protocol, and rate-limit checks. First contact creates a TOFU pin only after
cryptographic verification. The admin UI shows full fingerprints for out-of-
band verification, discovery failures, rotations, and quarantine; break-glass
re-pin requires the old and new full fingerprints plus the exact domain and is
audited. A reverse-proxy IP rule is not an equivalent domain-identity policy.

The same responsive panel shows per-peer Chat delivery and Drive share counts,
quarantined/failed filters, authenticated discovery timestamps, and the exact
preserved signed identity documents behind a pin or quarantine. “Retry visible”
re-resolves up to 100 filtered peers without treating one failure as a batch
failure. The federation-only audit feed can be filtered to one domain and
exported as spreadsheet-safe CSV; exported evidence contains public identity
material and operational errors, never the server signing seed or plaintext
Drive share capabilities.

After changing these values, rebuild the backend:

```sh
docker compose up -d --build backend
```

---

## Chat account manifests and device limit

V1 needs no transparency signing key, witness process, auditor service or
checkpoint monitor. Remove `CHAT_TRANSPARENCY_SIGNING_KEY` from deployment
configuration. Every account signs its own complete manifest locally; the
server verifies and distributes the current head and append-only history but
cannot mark a peer verified.

The Chat device limit is the site setting `chatMaxActiveDevices` in
Administration (default 10, from 1 through 10; no environment variable). A
lower value is a local resource/product policy. Ten is the V1 protocol hard
cap and cannot be raised. Every device of an account, of every app (each
browser app is one: Chat, Office, Drive; and the CLI), counts toward
`devicesPerAccount` (default 32, from 1 through 127). A newly registered
device has `deviceListingGraceSeconds` (default 600) to add itself to its
account's device list before another device's update drops its row. A
row that never got listed stops counting toward the caps once that time is
up. A file's home trusts its copy of an editor's device list from another
server for `remoteManifestMaxAgeSeconds` (default 300) before reading it
again: that is how long a device removed on its own server can still send
edits to files here:

```sh
CHAT_MEDIA_MAX_PLAINTEXT_BYTES=2147483648
```

Each browser profile, private window, or profile whose site storage was
cleared is a separate Chat installation. Users can rename an installation from
Messages to an account-private label such as “Work laptop”. The immutable
numeric ID from 1 through 10 remains visible as secondary protocol-routing
metadata. Renaming does not rotate device keys, change manifest membership,
replace Direct Chat sessions or group sender keys, or migrate protected history.

`CHAT_MEDIA_MAX_PLAINTEXT_BYTES` is the per-attachment plaintext-class ceiling.
It defaults to the V1 hard cap of 2 GiB; an operator may lower it, but cannot
raise it without a future typed media-suite/protocol revision. This is an
individual-object admission limit. Chat media is charged to the account's one
storage pool, shared with Drive and the other apps.

First contact shows a gray shield. Users who require independent identity
authentication meet face to face and scan the conversation safety QR; an exact
match produces a green shield on that installation. A rollback, equivocation
or signed account-incarnation replacement produces a red quarantine and blocks
new sends. A healthy server response cannot clear it. For a legitimate
destructive account reset, the user scans the replacement QR; the client keeps
the old signed incarnation history and atomically promotes the new one.

Back up account recovery material. Recovery with the original phrase restores
the same master key and account authority. Administrative wipe is termination,
not recovery: it creates a new authority and requires contacts to re-verify.

### Continuous Chat history and retention

After unified recovery setup, Chat automatically protects display history and
eligible media in an account-local E2EE backup. There is no backup-disable or
device-transfer fallback. A clean browser restores verified history from the
account homeserver, but creates fresh device, Direct Chat and group protocol state.
See [`chat-backup.md`](chat-backup.md) for the lifecycle and
[`chat-backup-security-threat-model.md`](chat-backup-security-threat-model.md)
for the trust boundary.

The hourly job applies 30-day mailbox retention and 45-day ordinary
delivery-media retention by default, and drops send records (the ids that
make a retried send land once) after 30 days (`chat.send_retention_days`,
Server settings → Privacy and retention). Runtime admin settings can override
each, and zero disables that policy. Delivery-media cleanup never deletes separately
protected history media. Account deletion and administrator loss-recovery wipe
purge all backup rows, object prefixes, staging/reconciliation state, and
charged Chat bytes.

## Contacts-only sealed sender

Attachments, stickers, view-once media and voice notes in a direct chat travel
by sealed delivery; on a server that does not offer it they work only in Note
to Self and in groups.

Sealed delivery between accounts of the same server does not depend on
federation: turning federation off (Admin → Federation) stops other servers
from being reached, and leaves sealed delivery, and with it media in direct
chats, working on the server itself.

### Provisioned by the server (the default)

With neither `CHAT_SEALED_SENDER_*` setting, a server with a federation
identity (configured, or the one it makes for itself) offers sealed sender with
no setup:

- On first start it generates a root in memory, signs a 90-day online
  certificate with it, stores the root's public key, the certificate and the
  online private key (`chat_sealed_sender_certificates`), publishes the
  signed policy, and drops the root's private key. It is never written
  anywhere.
- 30 days before a certificate runs out it does the same with a new root. The
  new root and certificate are published at once and issue sender
  certificates from 24 hours and 5 minutes later, the same rule as for an
  offline root. The old certificate keeps issuing until then and leaves the
  policy when it expires; its online key is then wiped. Every instance checks
  hourly; a database lock makes them agree.
- A server that was down for most of a window renews at once rather than
  leaving a day in which nothing can issue.

What this gives up against an offline root is small. A copy of the database
holds the online key, which signs sender certificates until its certificate
expires, as the configured online key does; it cannot sign another server
certificate under that root. The policy itself is signed by the federation
identity key, which lives on the server in both modes, so whoever holds that
key could publish a root of their own either way. Sender certificates never
let anyone speak as an account: a recipient checks the identity key in each
one against the sender's signed device list, and the message inside is
authenticated by the device's own Signal identity.

### From an offline root

For an operator who wants the root kept off the server. Setting both values
replaces the server's own provisioning; a server that has published a policy
under an offline root does not switch back to its own by itself (start it
once with `feature-policy rotate sealed-sender` and the settings removed to do
so).

Provision the trust root on a machine that is not the Kutup application server.
The image contains an offline helper; copying that binary to the offline system
does not require copying the server configuration or database:

```sh
kutup-sealed-sender-provision root-generate /secure/kutup-sealed-root.key

kutup-sealed-sender-provision server-issue \
  --domain kutup.example.com \
  --root-key /secure/kutup-sealed-root.key \
  --online-key /secure/kutup-sealed-online.key \
  --certificate-id 1001 \
  --activates-at <unix-seconds> \
  --expires-at <unix-seconds> > sealed-policy.json
```

Both secret files are created once with mode `0600`; the helper refuses to
overwrite them or read an overly permissive root file. Keep the root offline.
Install the canonical policy JSON as `CHAT_SEALED_SENDER_POLICY` (on one
line; in `.env`, inside single quotes) and the exact contents of
`kutup-sealed-online.key` as `CHAT_SEALED_SENDER_ONLINE_PRIVATE_KEY`. The
policy's domain is the server's name: `FEDERATION_SERVER_NAME`, or
`CHAT_SERVER_NAME` on a server that made its own identity. A server that
cannot accept the two settings refuses to start, so try them first with a
one-off container, which goes through the same start-up checks without
touching the running server:

```sh
docker compose run --rm backend storage-check
```
 The server validates the root chain,
certificate window, online public/private match, suite, and domain at startup.
It advertises sealed sender only after the signed service policy is durable:

```sh
docker compose run --rm backend feature-policy rotate sealed-sender
```

The first deployment bootstraps sequence 1 automatically; the explicit command
is required whenever persisted policy and configured policy differ. For root
rotation, first publish both roots, activate a new root-signed online
certificate, wait at least 24 hours plus the configured clock skew, then remove
the old root in another policy sequence. Never delete an active old root in the
same policy that introduces its replacement.

Sealed delivery is contacts-only. The 16-byte delivery capability is derived
from the recipient profile key and only its SHA-256 verifier is stored. Blocking
publishes a new profile key/verifier before redistributing that key to remaining
contacts. Anonymous prekey and send routes accept neither cookies nor bearer
tokens; destination mailboxes and federation transactions contain no sender
account/device. First-contact requests, Note to Self, and linked-device sync
remain identified, and an established sealed conversation never silently falls
back to identified delivery.

---

## Storage and Backups

The complete recovery set spans these locations in the checked-in topology:

| Data | Location |
|------|----------|
| PostgreSQL database | `postgres_data` (Docker named volume) |
| SeaweedFS master metadata | `./data/seaweedfs-master` |
| SeaweedFS file chunks | `./data/seaweedfs-volume` |
| SeaweedFS filer/S3 namespace metadata | `/filerldb2` inside the `seaweedfs-filer` container unless you configure a durable filer store |
| Stalwart queue and DKIM keys (with Mail) | `stalwart_data` (Docker named volume) |

PostgreSQL contains the object references and encrypted key envelopes while
SeaweedFS contains the corresponding ciphertext. Back them up as one recovery
set. The simplest consistent operator procedure is a short maintenance window:

```sh
# Stop new application writes, then dump PostgreSQL.
docker compose stop nginx backend
mkdir -p backups/current
docker compose exec postgres pg_dump -U "${POSTGRES_USER:-kutup}" "${POSTGRES_DB:-kutup}" | gzip > backups/current/postgres.sql.gz

# Quiesce SeaweedFS, copy its container-local filer metadata, then archive the
# bind-mounted master and volume state.
docker compose stop seaweedfs-s3 seaweedfs-filer seaweedfs-volume seaweedfs-master
docker compose cp seaweedfs-filer:/filerldb2 backups/current/filerldb2
tar -czf backups/current/seaweedfs-data.tar.gz data/

# Resume and wait for the complete stack.
docker compose up -d --wait
```

Store the PostgreSQL dump, filer metadata, and master/volume archive together
off-site and test restoration on an isolated host. They are one logical
recovery point; restoring only the volume chunks does not restore the S3
namespace. When using a mounted or external filer store, replace the
`docker compose cp` step with that store's consistent backup procedure.
SeaweedFS object payloads are ciphertext, but database and object metadata are
still operationally sensitive. Protected content remains undecryptable without
the users' account keys/recovery material; encryption is not a substitute for
durable operator backups.

---

## Backups

Backups are encrypted with [age](https://age-encryption.org) to a public
key and stored in a bucket of their own. Set this up once, before the first
backup.

1. **Install age** on the machine that runs the backup scripts (the host,
   not a container): `apt install age` on Debian and Ubuntu (1.0 or newer).
   The scripts stop with a message when it is missing.
2. **Make the key pair on another machine** (your laptop, kept offline):
   `age-keygen -o kutup-backup.key`. It prints the public key (`age1…`).
   Put that in `.env` as `KUTUP_BACKUP_AGE_RECIPIENT`. The identity file
   `kutup-backup.key` never goes on the server: the server can write
   backups but not read them, so a stolen server or a leaked backup key
   reveals nothing. Keep at least two copies of the identity (for example a
   password manager and a printed copy in a safe); without it no backup can
   be read. Several recipients, comma-separated, let two people each hold
   their own identity.
3. **Create a second bucket**, with an access key of its own that can reach
   only that bucket: write and list (and delete, for pruning), never the
   data bucket. Put it in `.env` as `BACKUP_S3_ENDPOINT`,
   `BACKUP_S3_BUCKET`, `BACKUP_S3_ACCESS_KEY`, `BACKUP_S3_SECRET_KEY` (and
   `BACKUP_S3_REGION`, `auto` for R2). The scripts refuse to run while any
   is missing, and refuse the data bucket or its key: one lost bucket or one
   leaked key must not take both the data and its backups. Prefer a
   provider or account other than the data bucket's, and turn on object
   lock or versioning there if it has it.
4. **Give the blobs a second copy.** The data bucket holds the only copy of
   every file's ciphertext. Replicate it to a second bucket at the provider
   (Kutup itself needs no versioning in either; deletes reach the data
   bucket only after `server.storage.deleted_blob_retention_seconds`). The
   blobs are ciphertext, so a replica leaks nothing new.

**Deleted files wait before they leave storage.** A database dump taken at
time T names blobs that must still exist when it is restored. So the server
never deletes a blob at once: every delete is queued, and a job removes it
from the store only after `storageDeletedBlobRetentionSeconds`
(Administration → Server settings → Backups and health; two days at first,
checked every `storageDeletedBlobSweepSeconds`). Keep that wait longer than
the time between database backups plus a margin; with nightly backups, two
days. Within it a restored dump finds every blob it names. The bucket holds
deleted ciphertext that much longer; quotas count only what is not deleted.
A new write to a key whose delete is waiting calls the delete off.

**The readiness check** (`GET /api/health/ready`, [docs/api.md](api.md))
fails when the newest database backup, or the newest mail backup where mail
is on, is older than `healthBackupMaxAgeSeconds` (two days at first; 0 turns
that part off). From the host:

```sh
docker compose exec -T nginx wget -qO- http://backend:3000/api/health/ready
```

### What a restore needs

A lost machine leaves only what is elsewhere: the backup bucket, the data
bucket (or its copy) and the secrets below. Everything in this list that is
marked *offline copy* must be kept off the server, written down once, and
checked at each restore drill; the rest can be made again.

| What | Where | Without it | Offline copy |
|---|---|---|---|
| age identity (`kutup-backup.key`) | never on the server | no backup can be read | **yes** (the only copy is offline) |
| `OPAQUE_SETUP_KEYS` (or the file `OPAQUE_SETUP_KEYS_FILE` names) | `.env` | no one signs in with a password (everyone recovers with their recovery phrase), and every account data key it wraps is lost with the sealed server fields and the destruction replay (docs/plans/server-personal-data.md, L1) | **yes** |
| `MAIL_DKIM_KEYS` | `.env` | custom domains' DKIM keys stay sealed; each domain needs new DKIM records | **yes**, with custom domains |
| `MAIL_FORWARDING_KEYS` | `.env` | end-to-end forwardings stop (Outdated) until re-enabled | **yes**, with forwarding |
| `FEDERATION_SIGNING_KEY` (only when you set one; otherwise the identity is in the database) | `.env` | other servers no longer recognise this one | **yes**, when set |
| `CHAT_SEALED_SENDER_POLICY`, `CHAT_SEALED_SENDER_ONLINE_PRIVATE_KEY` (offline-root sealed sender only) | `.env` | sealed sender off until re-provisioned from the offline root | **yes**, when set |
| `JWT_SECRET` | `.env` | every session ends; people sign in again | yes (convenience) |
| `BACKUP_S3_*` | `.env`, provider console | the backups can't be fetched until a new key is made at the provider | yes, or provider access |
| `S3_ENDPOINT`, `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` | `.env`, provider console | the files can't be reached until a new key is made | yes, or provider access |
| `KUTUP_BACKUP_AGE_RECIPIENT` | `.env` | made again from the identity (`age-keygen -y kutup-backup.key`) | no |
| `MAIL_INBOUND_TOKEN`, `STALWART_ADMIN_SECRET`, `MAIL_STALWART_DOMAINS_TOKEN` | `.env`, Stalwart's volume | must match Stalwart's restored settings; set new ones on both sides otherwise | yes (convenience) |
| `CHAT_TURN_SECRET`, `CHAT_SFU_API_KEY`, `CHAT_SFU_API_SECRET` | `.env` | make new ones (and set them in coturn/LiveKit) | no |
| `POSTGRES_PASSWORD`, `ADMIN_ACCOUNT` | `.env` | a new password works for an empty database; the admin account is in the dump | no |
| Server names: `KUTUP_BASE_DOMAIN`, `SERVER_URL`, `CHAT_SERVER_NAME`, `FEDERATION_SERVER_NAME`, `MAIL_HOSTNAME` | `.env` | must be the same as before | yes (the whole `.env`) |
| Stalwart's DKIM key for the main domain | Stalwart's volume (mail backup) | new DKIM records | in the mail backup |
| TLS certificates | `nginx/certs` | issued again (ACME) | no |

Simplest: keep a copy of the whole `.env` with the identity, offline, and
update it whenever `.env` changes.

## Database backups

The database backups below do not hold `OPAQUE_SETUP_KEYS`, the server key
list (it is in `.env`), and must not: back it up on its own, somewhere else. A
database restored without it signs no one in, and the server-side personal
fields sealed under the account data keys (the authenticator secret, mail
headers and signatures, docs/plans/server-personal-data.md) can't be read (see
the security notes).

Each account's data key lives in the schema `account_keys`, which the database
dump leaves out; so does each shared mailbox's (a mail group's), which its
messages' headers are sealed under. `scripts/backup-postgres.sh` dumps it apart, under
`database-backups-keys/`, and keeps those dumps only for **Keep account key
backups** (Server settings → Privacy and retention, default 7 days). An
account deleted, or reset, more than that long ago has its key in no backup,
so what the server sealed for it can't be read from any copy.

The same schema holds the **destruction log** (docs/plans/server-personal-data.md,
A7): what was deleted, when and by whom, naming each account only by keyed
hashes of its id under the server key list's entries. A restore takes it
from the newest key dump, and before serving anything the server finds the
restored accounts it names, destroys their keys and closes them at once, so
the closing job deletes them again. Restore the current server key list with
it, not an older one: the hashes are made under the entries in use when the
account was deleted. The log is kept **Keep the destruction log** days
(default 1095), longer than any backup.

## Public links

Whether "anyone with the link" works is yours to set (docs/plans/server-personal-data.md,
A11). **Server settings → Accounts → Public links**: anyone with the link,
only people signed in to this server (a test server keeps its links among
its own accounts), or off. An administrator turns them off for one account
on its user page. A link that breaks the rules can be blocked from the
Reports page: under a legal order it answers `451 Unavailable For Legal
Reasons`, otherwise `410`; the reference you give (an order's number) is
seen only by administrators, and the block can be lifted.

## Notices, consents and other servers

Publish your terms, privacy notice and consent texts in **Administration →
Legal documents** (docs/plans/server-personal-data.md, A3 and A4): the text
stays at its address; the server keeps a fingerprint of the exact text. A
document required at sign-up is confirmed there, and a new version of it at
each account's next sign-in. Nothing published, nothing asked. People give
and withdraw consents in Settings → Privacy.

Whether an account's Chat and Drive talk to other Kutup servers is its own
switch (Settings → Privacy); new accounts start as **Server settings →
Accounts → New accounts talk to other servers** says, and an administrator
can set one account's. Where your law asks for consent before sharing data
with other servers, turn on **Server settings → Accounts → Ask for consent
before sharing data with other servers** (`server.federation_consent_required`,
off by default) and publish a `federation` text: turning the switch on then
asks each person for that consent (under the text, when one is published),
new accounts start off, an administrator can't turn it on for someone who
hasn't given it, and withdrawing the consent turns it off. Mail is email,
not federation: it isn't covered.

## Closing and deleting accounts

An account's owner deletes it in Settings → Account → Delete account (after
their password), and an administrator in the admin console (Close account,
or Delete account at once). A closed account is **closing** for **Wait before
deleting a closed account** days (Privacy and retention, default 14): its
sign-ins end, and a sign-in before then is offered to keep it. Then the
server deletes it with everything in it, its row and its data key, and
writes a destruction event.

A **legal hold** (admin console → the account → Legal hold, with a
reference) stops every deletion of the account and of anything of it: the
closing job waits, an administrator's delete or reset is refused, and the
retention jobs pass its sessions, security events and admin-log rows by.
Setting and lifting a hold are in the admin activity log.

The same goes for `MAIL_FORWARDING_KEYS`, when Mail's end-to-end forwarding
is on (docs/plans/mail-forwarding.md): the proxy factors in the database are
sealed under it, so a dump alone doesn't hold them. A database restored
without it keeps every message; its end-to-end forwardings stop (Outdated)
until their owners re-enable them. Mail keeps arriving either way.

A restored database also holds every account's device list as it was at
the backup. Clients keep the newest device list they have seen of their own
account (docs/plans/one-device-list.md §8), and refuse an older one as a
rollback: a server that serves an outdated list is exactly what they guard
against. So after a restore, accounts whose devices changed since the backup
can't add or remove a device until each client trusts the restored list
again:
- **CLI:** `kutup devices forget-pin` in each profile.
- **Web:** clear the app's site data in the browser (each app's address
  separately), or sign in from a new browser profile.
- **Chat:** clearing the Chat app's site data removes that browser's Chat
  device too; link it again from another device, as a new browser is.

`scripts/backup-postgres.sh` dumps the database, encrypts the dump with age
on this machine, and stores it in the backup bucket (`BACKUP_S3_*`, under
`database-backups/`); see [Backups](#backups) for the bucket, the key pair
and installing age first.

```sh
scripts/backup-postgres.sh                      # back up, then prune
scripts/backup-postgres.sh --list               # the database dumps
scripts/backup-postgres.sh --list-keys          # the account data key dumps
scripts/backup-postgres.sh --fetch <name> kutup.dump kutup-backup.key   # download, check, decrypt
scripts/backup-postgres.sh --restore <name> kutup-backup.key            # check, decrypt, pg_restore
```

Backups older than `KUTUP_BACKUP_KEEP_DAYS` are removed after each run; the
newest is never removed. Each run also records the backup in the database
(`backup_runs`), where the readiness check reads its age. To run it nightly
with systemd, from the deployment's directory (here `/opt/kutup`):

```ini
# /etc/systemd/system/kutup-backup.service
[Unit]
Description=Back up the Kutup database to object storage
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
WorkingDirectory=/opt/kutup
ExecStart=/opt/kutup/scripts/backup-postgres.sh

# /etc/systemd/system/kutup-backup.timer
[Unit]
Description=Nightly Kutup database backup

[Timer]
OnCalendar=*-*-* 02:30:00 UTC
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
systemctl daemon-reload && systemctl enable --now kutup-backup.timer
journalctl -u kutup-backup.service      # each run's result
```

To restore onto a fresh server: set up `.env` from the offline copy (see
[What a restore needs](#what-a-restore-needs)), bring the identity file, then

```sh
docker compose up -d --wait postgres
scripts/backup-postgres.sh --restore <name> kutup-backup.key
docker compose up -d --wait
```

`--restore` refuses while the backend runs, and decrypts the whole backup
and checks it before the database is touched: age authenticates every
chunk, so a backup that was changed or cut fails here, and nothing is
restored. It prints how long `pg_restore` took.

The account data keys and the destruction log (the schema `account_keys`)
are dumped apart, under `database-backups-keys/` (`--list-keys`), and kept
only `server.retention.key_backup_days` (default 7). `--restore` always takes the
NEWEST key dump, whichever database dump it restores (a fourth argument
names another). Keys of accounts deleted since are in it no more, so their
sealed fields stay unreadable; at start the server deletes those accounts
again (their rows came back with the database dump). It may hold keys of
accounts made after the database dump: those go before the foreign key is
added back, which would fail on them (and leave the keys without their
cascade). By hand, the steps are:

```sh
scripts/backup-postgres.sh --fetch <name> kutup.dump kutup-backup.key
docker compose exec -T postgres pg_restore -U kutup -d kutup --clean --if-exists --no-owner < kutup.dump
scripts/backup-postgres.sh --fetch keys:<newest key dump> keys.dump kutup-backup.key
docker compose exec -T postgres pg_restore -U kutup -d kutup --clean --if-exists --no-owner \
  --section=pre-data --section=data < keys.dump
docker compose exec -T postgres psql -U kutup -d kutup -v ON_ERROR_STOP=1 \
  -c "DELETE FROM account_keys.account_data_keys k WHERE NOT EXISTS (SELECT 1 FROM accounts u WHERE u.id = k.account_id)" \
  -c "DELETE FROM account_keys.mail_group_data_keys k WHERE NOT EXISTS (SELECT 1 FROM mail_groups g WHERE g.id = k.group_id)"
docker compose exec -T postgres pg_restore -U kutup -d kutup --no-owner --exit-on-error \
  --section=post-data < keys.dump
```

The server refuses to start while the account data keys have lost their
foreign key to the accounts, or a shared mailbox's keys theirs to the mail
groups (a restore that skipped the key steps): without it, deleting an
account or a group would no longer destroy its key.

The dump holds accounts, key envelopes and object references; the files'
ciphertext stays in the object store. A restore therefore returns to the
moment of the dump. Files added since then are in the store but no longer
listed (`kutup-server orphan-sweep` finds those). Files deleted since then
are still in the store as long as the dump is younger than
`storageDeletedBlobRetentionSeconds` (see [Backups](#backups)); a restore
from an older dump finds some of them missing.

## Restore drill

A backup is only as good as the last restore that worked. Run this drill
before the first production data matters, after every change to backups,
and a few times a year (docs/plans/restore-drill-and-alerting.md). Run it on
another machine, from nothing but what a lost server would leave: the backup
bucket, the blob bucket (or its replica) and the offline secrets ([What a
restore needs](#what-a-restore-needs)). Never copy anything from the running
server, and never point the drill at the live blob bucket.

On a test machine with lane stacks, `scripts/restore-drill.sh` runs steps 1
to 4 for you (an empty `kutup-drill-l<lane>` stack from the release images,
the newest dump, step 3's long wait for deleted blobs, a scratch copy of the
blob bucket made with rclone, the server started with
`BACKGROUND_JOBS=false` and then with its jobs on, Stalwart's volume), then
the readiness, `check-config` and migrations checks, and prints the timings
and the data-loss window; `--help` lists what it needs, `--dry-run` prints
every step, and `scripts/test-restore-drill.sh` tests it offline.

The restored apps live at the addresses the `.env` copy names
(`KUTUP_BASE_DOMAIN` or `KUTUP_<APP>_URL`, and `SERVER_URL`). On a machine
where those names don't lead to the drill (a test machine; the drill's lane
ports are the lane's + 100), point them at the drill's own address, or the
restored apps send the browser to the original server:

```sh
p=41543   # lane 3: the lane's HTTPS port + 100
sets=(--set "SERVER_URL=https://account.localhost:$p")
for app in account drive chat office editor maps photos contacts mail pass calendar; do
  sets+=(--set "KUTUP_$(echo "$app" | tr a-z A-Z)_URL=https://$app.localhost:$p")
done
scripts/restore-drill.sh --env <offline .env copy> --identity kutup-backup.key \
  --images <tag> --source-bucket <blob bucket or replica> --scratch-bucket <name>-drill \
  --lane 3 --set S3_ACCESS_KEY=<scratch key> --set S3_SECRET_KEY=<its secret> "${sets[@]}"
```

Images built here with `scripts/publish-images.sh --no-push` serve as they
are: Compose finds them locally and skips the pull. `--down` leaves the
scratch bucket; empty it with its own key once the checks are done. The
restored stack never delivers anything under the production identity: the
server runs with `OUTBOUND_DELIVERY=false` (no federation requests, sent
mail or push notifications) and Stalwart in its recovery mode, so its
restored queue stays held. A drill by hand should do the same.

1. **Start an empty stack** from the release images
   ([Running published images](#running-published-images)), with `.env`
   from the offline copy. Set `S3_*` to a **copy** of the blob bucket (made
   at the provider, or `rclone sync` from the replica): a purge job in the
   restored stack must never delete production blobs. Not `aws s3 sync` on
   Cloudflare R2: the AWS CLI reads tags before every multipart copy (each
   object over 8 MiB) or sends a tagging directive on the others, and R2
   implements neither (`NotImplemented`). Start only
   PostgreSQL: `docker compose up -d --wait postgres`.
2. **Restore the newest database dump**, timing it:
   `scripts/backup-postgres.sh --list`, then
   `scripts/backup-postgres.sh --restore <name> kutup-backup.key`. Write
   down the time it prints.
3. **Keep every background job from deleting** until the checks are done:
   before the backend starts, set a long wait for deleted blobs:
   ```sh
   docker compose exec -T postgres psql -U kutup -d kutup -c \
     "INSERT INTO site_settings (key, value) VALUES ('server.storage.deleted_blob_retention_seconds', '7776000')
      ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
   ```
   Then start the stack (`docker compose up -d --wait`); put the setting back
   (Administration → Server settings) when the drill is over.
4. **Restore Stalwart's volume**, where mail is on:
   `scripts/backup-stalwart.sh --list`, then
   `scripts/backup-stalwart.sh --restore <name> kutup-backup.key`.
5. **Check, as a user:**
   - sign in with the password, and with the recovery phrase;
   - open a file uploaded before the dump, a large one included;
   - open one uploaded after the dump: expect a clean "missing" state, not a
     crash;
   - Chat history comes back from the Chat backup in a new browser: with no
     other device to link from, Chat offers "Link this device"; choose "I
     don't have my other devices", then Start over, and the conversations
     come back;
   - Mail: old messages open. A new message sends and arrives (the DKIM key
     came back) only once delivery is on again: in a drill, sending is held
     (`OUTBOUND_DELIVERY=false`, Stalwart in recovery mode), so check it on
     the real restore (docs/plans/wipe-final-test.md §6.2);
   - a Pass vault opens;
   - a second server still federates with the restored one (its federation
     identity came back).
6. **Check, as the operator:**
   - the migrations table matches the release
     (`SELECT max(version) FROM _sqlx_migrations`);
   - `docker compose run --rm --no-deps backend check-config` passes;
   - `GET /api/health/ready` answers. In a drill it answers 503 with only
     `backups` (no backup has run from the restored stack) and `mail`
     (Stalwart in recovery mode) failing; every other check passes. A real
     restore answers 200 once its first backup has run and Stalwart is out
     of recovery mode;
   - with L4, the destruction replay runs, and accounts destroyed after the
     dump stay destroyed.
7. **Write it down** in the entry below: the date, the time to restore, the
   data lost (the time between the dump and the moment of the "loss"), and
   every step that needed knowledge this runbook does not have. Fix the
   runbook, not your memory.

### Restore, as last run

| Date | Release | Dump restored | Time to restore | Data lost | Gaps found in this runbook |
|---|---|---|---|---|---|
| 2026-11-20 (E1, staging) | a4de4d451eb2 (2026.1120.1) | `kutup-20261120T042227Z.dump.age` with its key dump, `stalwart-20261120T042246Z.tar.gz.age` | 58 s scripted, from an empty scratch bucket (dump fetched, checked and restored 18 s, 20 MB of blobs copied 2 s, Stalwart 8 s, server restarted with jobs on 12 s); the user and operator checks about 5 min more | 3 min: dumped 04:22:27Z, the staging server counted lost at 04:25:33Z; the one file uploaded after the dump (04:23:35Z) is gone, and Drive and the CLI report it as not found | The blob copy failed on R2 (`aws s3 sync`, see step 1: the script now uses rclone); the script skipped step 3 (it now sets the wait); the app addresses for a drill beside the original; Chat's "Start over" path in a new browser; readiness answers 503 in a drill, not 200; Mail's send check can't run in a drill. A file whose blob is missing from the copy shows "This file can't be opened … check your connection" after a 500 from the server, not a "missing" state (docs/roadmap.md, "Backup / restore CLI") |

## Database roles

The server can run as its own database role, apart from the owner that holds
the tables (docs/plans/server-personal-data.md, A8). Then the security and
admin logs are **append-only for the server**: it may add rows (and count a
repeated failed sign-in into one), but not change or delete them, so a
compromised server can't rewrite what it did. The owner role runs the
migrations, grants the server's role its rights at each start, and deletes
log rows past their retention (Server settings → Privacy and retention). The
admin log is also hash-chained; Activity says whether the chain holds.

With one role, everything works, but those logs are not append-only: the
server says so at start, in `kutup-server check-config`, and on the admin
Activity page.

With the bundled compose, name the role in `.env`:

```
POSTGRES_APP_USER=kutup_app
POSTGRES_APP_PASSWORD=<openssl rand -hex 32>
```

A new database gets the role when it is created (`postgres/initdb`). For a
database that already exists, create it once by hand:

```sh
docker compose exec -T postgres psql -U kutup -d kutup \
  -c "CREATE ROLE kutup_app LOGIN PASSWORD '<openssl rand -hex 32>'"
```

Then `docker compose up -d --wait`: the server connects as `kutup_app`, and
as `POSTGRES_USER` only for migrations, grants and pruning
(`DATABASE_OWNER_URL`, set from it). Outside the bundled compose, set
`DATABASE_URL` to the server's role and `DATABASE_OWNER_URL` to the owner's.
The owner must own the tables: start with two roles on a fresh database, or
move an existing database's objects to the owner first (`REASSIGN OWNED BY`).

### A fork's own tables

The core's schema (one baseline migration, in `public` and `account_keys`)
holds only the core's tables. A fork that needs its own (a hosted edition's
billing, say) keeps them in the Postgres schema `enterprise`, with its own
migrations: set `ENTERPRISE_MIGRATIONS` to a directory of sqlx migrations
(`<version>_<name>.up.sql` / `.down.sql`) in the fork's server image. After
the core's migrations, the server creates the schema if it is missing and
runs that directory there, recording it in `enterprise._sqlx_migrations`
(the core's chain stays in `public._sqlx_migrations`), as the owner role
when there is one; the server's role is granted the schema's tables at each
start. In those migrations an unqualified name is the fork's: `enterprise` is
the whole search path, so a core table is named with its schema
(`REFERENCES public.accounts (id)`). The core never runs any (unset by
default), and a core update never touches the schema.

## Updating

```sh
git pull
docker compose up -d --build --wait
```

Database migrations run automatically on backend startup.

Servers that federate Chat with each other update together when a federation
wire version changes. Sealed Chat federation moved to version 2 on 2026-10-18
(a device mismatch now closes its sequence): a server on version 2 and one on
version 1 refuse each other's sealed sends for good, and the client sees them
as refused. The version-2 server logs "sealed federation peer runs another
version" when it refuses a version-1 send, and "the recipient's server refused
a sealed send for good" (with the peer's error) when a version-1 server
refuses its own; the version-1 server logs only a generic invalid transaction.
Sealed sends between the two resume once both run the same version.
Plain (unsealed) Chat federation moved to version 2 on 2026-10-27, for the
same reason (a device mismatch closes its sequence there too, so it no
longer holds back the sends behind it): servers on versions 1 and 2 refuse
each other's plain sends ("unsupported chat federation version"), and those
sends wait in the origin's queue until both run the same version.
Chat media offers changed the same way (also 2026-10-27): a destination now
records its final refusals too, so a refused offer no longer leaves a gap
before the next. Update federating servers together: an older destination
answers a sequence gap after an offer it refused, and the offers behind it
wait until it is updated. Delivered and refused deliveries of every kind,
and the answers a server gave its peers, are kept for `federationRecordDays`
(Server settings → Federation, 30 days) and then deleted.

Each backend also holds up to `SEALED_FLUSH_LOCK_CONNECTIONS` (default 4)
Postgres sessions of its own beside its main pool: one per destination server
it is delivering sealed Chat to at that moment, holding a session advisory
lock so two backends never deliver to the same server at once. Count them in
Postgres's `max_connections`. Session advisory locks need a direct connection
or a session-mode pooler: behind PgBouncer in transaction mode they don't
hold.

---

## Running Behind an Existing Reverse Proxy

If you already have Nginx or Caddy on the host, bind the bundled TLS proxy only
to loopback. The default development ports can be made explicit as:

```yaml
nginx:
  ports:
    - "127.0.0.1:38080:80"
    - "127.0.0.1:38443:443"
```

Then proxy from the public edge to the bundled HTTPS listener. Prefer trusting
the private upstream certificate; `proxy_ssl_verify off` is acceptable only for
this loopback hop:

```nginx
server {
    listen 443 ssl;
    server_name kutup.example.com;

    ssl_certificate     /etc/letsencrypt/live/kutup.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/kutup.example.com/privkey.pem;

    location / {
        proxy_pass https://127.0.0.1:38443;
        proxy_ssl_verify off;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        # Required for large file uploads:
        client_max_body_size 0;
        proxy_request_buffering off;
    }
}
```

For **Caddy**:

```
kutup.example.com {
    reverse_proxy https://127.0.0.1:38443 {
        transport http {
            tls_insecure_skip_verify
        }
    }
}
```

### Browser cache policy

Every static file the apps load has a URL that changes when its content does,
so the bundled frontend caches them for good (`Cache-Control: public,
max-age=31536000, immutable`):

- Vite's `/assets/` bundles (content-hashed file names);
- the Rust/WASM runtimes under `/crypto-wasm/<hash>/` and `/chat-wasm/<hash>/`,
  directories named for the files' content hash, which the bundle names;
- the OnlyOffice client and x2t on the editor host under
  `/onlyoffice/dist/<version>/`, directories named for their versions.

The pages that name them (`index.html`, the editor's `inner.html` and
`x2t.html`) are `no-cache`. An outer cache or CDN may keep these policies as
they are; it must not cache the HTML pages longer.

Files are stored compressed at build time (gzip and brotli, served with
`Vary: Accept-Encoding`). A reverse proxy in front should pass
`Accept-Encoding` through and not recompress.

---

## Koru edge (optional)

Koru is a web application firewall and
reverse proxy in one binary (Rust, on Pingora). `docker-compose.koru.yml`
puts it on the edge ports in place of the bundled nginx; everything behind it
(the frontend container's own nginx, which serves the apps and their
Content-Security-Policy, the backend, the relays) stays as it is. The nginx
edge remains the default.

**Licence.** Koru has no licence yet and is not distributed with Kutup: there
is no Koru image or source here, and its image is never published. It is
built from your own checkout of its sources, for your own server only.

**The image.** `scripts/build-koru-image.sh` builds
`kutup-koru:<Koru commit>-<hash of koru/>` on the machine with the checkout
(`KORU_SRC`; `KUTUP_KORU_COMMIT`, default its `HEAD`; a checkout with
uncommitted changes is refused), from that commit's files and this
checkout's `koru/` (so a changed start script gets an image of its own),
and prints the image's name, id and commit. The overlay runs
the image `KUTUP_KORU_IMAGE` names and never pulls one:

```sh
scripts/build-koru-image.sh        # kutup-koru:<koru commit>-<hash> sha256:… <koru commit>
# .env: KUTUP_KORU_IMAGE=kutup-koru:<koru commit>-<hash>
#       COMPOSE_FILE=docker-compose.yml:docker-compose.koru.yml
docker compose up -d --wait
```

On a server deployed with `scripts/deploy.sh`, the deploying machine does
this: with `KUTUP_DEPLOY_KORU_SRC` set to the Koru checkout (and the
server's `COMPOSE_FILE` naming `docker-compose.koru.yml`), it builds or
reuses the image, copies it with `docker save | ssh <server> docker load`
unless the server has it already, checks that the server's image has the
same layers (Docker's two image stores give one image different ids), sets `KUTUP_KORU_IMAGE` and `KUTUP_KORU_IMAGE_ID` in the server's
`.env` (the tag is only ever written by a deploy; the id is checked again
at every deploy), records the Koru commit and image id in `deploy-history/` beside
the other images, runs `koru check` instead of `nginx -t`, reloads Koru
with `SIGHUP` after the start, and keeps the new and the previous Koru
image (a rollback with `KUTUP_KORU_COMMIT` set to the earlier commit then
copies nothing). The server needs no registry token and no checkout of
Koru. `--dry-run` says what it would copy and set, and changes nothing.

**Switching a running server from nginx to Koru.** Rehearsed on a test
stack with the acme overlay and the call relays running (2026-11-24):

1. Check the names first: nginx answers every host name, Koru only those
   its configuration lists. With the image on the server,
   `KUTUP_KORU_IMAGE=kutup-koru:<tag> scripts/check-koru-names.sh` prints the
   sites, the TURN streams and their upstreams, and every name on
   `nginx/certs/fullchain.pem` that Koru would not serve (exit status 1).
   Add a missing name to `KUTUP_ACME_EXTRA_DOMAINS`. (It needs Python 3.11
   or newer, for `tomllib`.)
2. Keep the current settings: `cp .env .env.bak-pre-koru`.
3. In `.env`: take `docker-compose.acme.yml` out of `COMPOSE_FILE` and add
   `docker-compose.koru.yml` and `docker-compose.koru-certbot.yml` (below); set `KORU_MODE=detect`, `KORU_TLS=files`,
   `KUTUP_HTTP_PORT=80` and `KUTUP_HTTPS_PORT=443` (the acme overlay
   published 80 and 443 itself; without these Koru publishes 38080 and
   38443). Give the key to Koru's user:
   `chown 65532:65532 nginx/certs/privkey.pem` (nginx, Stalwart's setup
   and LiveKit read it as root anyway; coturn runs as 65532 with this
   overlay).
4. Redeploy the running release: `KUTUP_DEPLOY_KORU_SRC=… scripts/deploy.sh
   <the running tag>` (`--dry-run` first). Its `koru check` refuses a key
   Koru cannot read before anything changes. Until the deploy has written
   `KUTUP_KORU_IMAGE` into `.env`, `docker compose up`, `run` and `config`
   refuse to start; `ps`, `exec`, `logs`, `stop` and `start` (the backup
   units' calls) still work with Compose 5 (check `docker compose version`
   with an older one). The deploy removes the old nginx container, which
   keeps the ports although its service is off, and the acme container,
   then starts Koru: the edge is down for those few seconds, and calls in
   progress end, since coturn and LiveKit restart with their own TLS. If
   the start fails after that, the deploy says so; go back to nginx as
   below. Browsers that remember nginx's HTTP/3 offer fall back to HTTP/2.

**Back to nginx** (also rehearsed), from the deployment's directory:

```sh
docker compose rm -sf koru
sed -i -e "s#^COMPOSE_FILE=.*#$(grep '^COMPOSE_FILE=' .env.bak-pre-koru)#" \
  -e '/^KORU_MODE=/d; /^KORU_TLS=/d; /^KUTUP_HTTP_PORT=/d; /^KUTUP_HTTPS_PORT=/d' \
  -e '/^KUTUP_KORU_IMAGE=/d; /^KUTUP_KORU_IMAGE_ID=/d' .env
docker compose up -d --wait --remove-orphans
curl -sI https://drive.<domain>/ | grep -i '^server:'     # server: nginx
```

Only the edge's lines change, so the images a later deploy pinned stay.
coturn goes back to its own user and plain TCP behind nginx. The key may
stay owned by 65532; the next renewal by the acme overlay writes it as
root again.

**Certificate renewal.** With Koru on the edge, Koru renews the
certificate itself: `KORU_TLS=acme` (Koru 2026-11-25 or later, for the
export). Koru orders one certificate for every name (the apps, `editor.`,
`sfu.`, the mail host, the extra names and the TURN names, as certbot's) and
exports it as `nginx/certs/fullchain.pem` and `privkey.pem`, key first,
each renamed into place, owned by Koru's user (65532, which coturn also
runs as; LiveKit and Stalwart read it as root). Every site reads those files
in both modes, so when switching from certbot the certificate already there
keeps serving until Koru's first one replaces it. `nginx/certs/` must be
writable by Koru's user: `chown 65532:65532 nginx/certs`.

Koru re-reads its sites' certificate files on `SIGHUP`, coturn and LiveKit
only at start. Stalwart's setup copies the files for Stalwart and has it
reread them, at start and once a day (`STALWART_WATCH_CERTIFICATES`). So a
systemd path unit runs `scripts/reload-certificate-users.sh` whenever
`fullchain.pem` changes: it refuses a key Koru could not read, sends Koru
`SIGHUP`, and restarts coturn, LiveKit (a relayed call reconnects) and
Stalwart's setup (so mail takes the new certificate at once). With the nginx
edge it does nothing. kutup.dev's first certificate from Koru (2026-11-25)
showed why the setup restart matters: until then Stalwart reread the files
only in the daily loop, so a copy made at start kept the old certificate on
port 25 until the next day.

```ini
# /etc/systemd/system/kutup-certificates.path
[Path]
PathChanged=/opt/kutup/nginx/certs/fullchain.pem
[Install]
WantedBy=multi-user.target

# /etc/systemd/system/kutup-certificates.service
[Service]
Type=oneshot
WorkingDirectory=/opt/kutup
ExecStart=/opt/kutup/scripts/reload-certificate-users.sh
```

`systemctl daemon-reload && systemctl enable --now kutup-certificates.path`.
Do not try `KUTUP_ACME_STAGING=1` on a live server: Koru would export the
staging certificate, which browsers do not trust, over the real one. Staging
belongs on a test stack. On a live server the export is the safety net: if
an order fails, the files stay as they were and keep serving.

Alternatively, certbot keeps renewing as with nginx: `KORU_TLS=files` with
`docker-compose.koru-certbot.yml` after `docker-compose.koru.yml` in
`COMPOSE_FILE` (in place of `docker-compose.acme.yml`). Koru then answers
certbot's HTTP-01 challenges from the shared webroot, on every site and on a
plain-HTTP catch-all for the TURN names, and certbot writes the key owned by
Koru's user; the same path unit reloads everything.
`docker compose exec acme certbot renew --dry-run` checks it against the
staging service.

`koru/render.sh` writes Koru's configuration at every start from the
settings the apps already read, as nginx's own does:

- every app host (`KUTUP_BASE_DOMAIN`, or `KUTUP_<APP>_URL`), `MAIL_HOSTNAME`
  and the other names in `KUTUP_ACME_DOMAINS` and `KUTUP_ACME_EXTRA_DOMAINS`
  on one site: the frontend
  by default, the API, `/api/fed/` and `/.well-known/` (federation discovery,
  `security.txt`, the Web Key Directory) to the backend;
- the editor sandbox on a site of its own whose `/api/` is 404;
- `sfu.<domain>` (`CHAT_SFU_URL`) to LiveKit, with an hour for its socket;
- `turn.<domain>` (`CHAT_TURN_URLS` with `turns:`, or the name in
  `KUTUP_ACME_EXTRA_DOMAINS`) and `sfu-turn.<domain>` (`CHAT_SFU_TURN_DOMAIN`)
  passed through by name on port 443 without being decrypted. Koru cannot end
  TLS for a passed-through connection, so with this overlay coturn ends it
  itself (port 5350) and LiveKit too (port 5349), with the same certificate.

nginx's limits carry over: 1 MB bodies outside `/api/`, 10 GB on it, streamed;
5 minutes for an API answer, an hour for Drive (uploads and live editing) and
the Chat socket, 15 minutes for linking a device; 15 sign-in attempts (login
start, second factor, registration, recovery grant) a minute per address and
1,000 API requests per 10 seconds; HSTS, `nosniff` and `Referrer-Policy` on
every answer, Koru's own included, and no CSP at the edge. Koru's 429 says
`rateLimited`, as nginx's does. Public calendar and Drive links are logged by
their route alone (`/api/v1/calendar/links/*`): no id, no key, also in
Koru's events and error lines.

| Setting | Default | |
|---|---|---|
| `KORU_MODE` | `detect` | `detect` logs what Koru would refuse; `block` refuses it (403 with an event id). Start with `detect` and read the events (`docker compose logs koru`, lines with `"action"`) before blocking. |
| `KORU_TLS` | `files` | `files`: the sites read `nginx/certs/fullchain.pem` and `privkey.pem`, readable by UID 65532 (Koru's user), renewed by someone else (certbot: `docker-compose.koru-certbot.yml`). `acme`: Koru gets and renews one certificate for every name from Let's Encrypt (HTTP-01 on port 80, or TLS-ALPN-01 on 443; set `KUTUP_HTTP_PORT=80` and `KUTUP_HTTPS_PORT=443`; `KUTUP_ACME_EMAIL`, `KUTUP_ACME_STAGING=1`) and writes it to those same files, for the sites, the relays and Stalwart ("Certificate renewal" above). Leave `docker-compose.acme.yml` out either way. |
| `KORU_RELAY_CERT`, `KORU_RELAY_KEY` | `nginx/certs` | The relays' certificate: the same files in both modes. They read it at start; the path unit restarts them on a new one. |
| `KORU_TRUSTED_PROXIES`, `KORU_PROXY_PROTOCOL_FROM` | none | Behind a load balancer: whose `X-Forwarded-For` to believe, or which balancers send the PROXY protocol. |
| `KORU_RELAY_PROXY_PROTOCOL` | none | `v1`/`v2`: a PROXY header in front of passed-through TURN connections. Neither coturn's TLS listener nor LiveKit's reads one, so leave it unset with the bundled relays; they see Koru's address, as they see nginx's today. |

What differs from the nginx edge:

- **No HTTP/3**: Koru (Pingora) has none; browsers use HTTP/2 over TCP.
- **No compression of API answers**: Koru compresses per site, not per
  route, so it is off (the apps' files arrive compressed already).
- **Rate-limit counters per route**: the four sign-in requests and each API
  route count apart, where nginx had one zone each.
- **Mail with `KORU_TLS=acme`**: Stalwart reads `nginx/certs/`; with Koru's
  own certificates, give Mail its certificate there yourself, or use `files`.

`scripts/test-koru-edge.sh` (with `KUTUP_KORU_IMAGE` set) runs Koru in block mode in front of a stub and checks the limits, headers and
log privacy above; the static gate checks the written configuration
(`scripts/test-koru-config.py`).

---

## Maps

Kutup stores no map data. On the admin **Maps** page you choose the
providers people may use (OpenFreeMap and OpenStreetMap, which need no API
key, and optionally your own tile server), and whether map traffic goes
through this server: **off** (browsers load maps from the provider),
**each person chooses**, or **always**. Each person's maps stay off until
they turn them on in their account's Maps settings. Turn maps off entirely
for no third-party requests at all.

Through the relay, providers see the server instead of people's addresses.
The relay keeps one shared tile cache in `MAPS_CACHE_DIR` (the compose file
uses the `maps_cache` volume; without the variable it is a temporary
directory), sized on the Maps page. Keep the cache on when OpenStreetMap is
offered: its [tile usage policy](https://operations.osmfoundation.org/policies/tiles/)
does not allow fetching the same tiles repeatedly. If your own tile server
is only reachable from the Kutup server (e.g. on the Docker network), set
map traffic to **always**.

Browsers may load maps straight from a provider only if its origin is in
`KUTUP_MAP_DIRECT_ORIGINS` (comma-separated, e.g.
`https://tile.openstreetmap.org,https://tiles.openfreemap.org`), which both
the backend and the frontend container read: the apps' Content-Security-Policy
allows those origins and no others. Blank (the default), every map comes
through the relay whatever the Maps page says; the page marks providers that
are relay-only, and **off** is accepted only when every offered provider is
listed.

The Maps app (`KUTUP_MAPS_URL`, e.g. `maps.example.org`, served by the same
frontend image) keeps people's place lists. Each list is an encrypted Drive
file (`.kutupmap`) that counts against its owner's storage, so no separate
storage or service is needed. Lists work with maps turned off: places are
then added by city (searched on the device) or by coordinates.

The Contacts app (`KUTUP_CONTACTS_URL`, e.g. `contacts.example.org`, the
same frontend image) is the account's address book. Names and email addresses
are readable by the server (for suggestions in pickers); every other detail is
end-to-end encrypted, and each contact's readable part is signed by the
account so the server cannot change it. Contacts count against the account's
storage. An existing deployment that names its apps one by one must add
`KUTUP_CONTACTS_URL` (or set `KUTUP_BASE_DOMAIN`), point `contacts.` at the
server and add it to the certificate; with `docker-compose.acme.yml` the name
is requested automatically.

Kutup Pass (`KUTUP_PASS_URL`, e.g. `pass.example.org`, the same frontend
image) is the password manager (`docs/plans/pass.md`). Its vaults are KeePass
files (`.kdbx`) in Drive, so they share the Drive storage quota, open in
KeePassXC through `kutup sync`, and need nothing more on the server than the
vault secrets it keeps sealed. An existing deployment that names its apps one
by one must add `KUTUP_PASS_URL` (or set `KUTUP_BASE_DOMAIN`), point `pass.`
at the server and add it to the certificate; with `docker-compose.acme.yml`
the name is requested automatically.

The Calendar app (`KUTUP_CALENDAR_URL`, e.g. `calendar.example.org`, the
same frontend image) keeps each calendar much as Proton Calendar does: its
own OpenPGP key, the passphrase shared with each member on their account key
(post-quantum, and kept through renames), and events encrypted but for their
times (`docs/plans/calendar.md`). It needs a Mail address key, which signs
the events and which the account makes at its first sign-in. Calendars
and events count against the owner's storage quota; the calendars per
account, events per calendar and the changes one sync carries are
administrators' settings (Server settings). An existing deployment that names
its apps one by one must add `KUTUP_CALENDAR_URL` (or set
`KUTUP_BASE_DOMAIN`), point `calendar.` at the server and add it to the
certificate; with `docker-compose.acme.yml` the name is requested
automatically.

The Photos app (`KUTUP_PHOTOS_URL`, e.g. `photos.example.org`, the same
frontend image) shows people's photos and videos by when and where they were
taken. Photos are ordinary Drive files in folders people choose (by default
a "Photos" folder in My files), so they share the Drive storage quota and
need nothing more on the server. Dates, places and the rest are read on the
device and sealed inside each file's encrypted metadata; the Places map
uses the map settings above.

---

## Mail

The Mail app (`KUTUP_MAIL_URL`, e.g. `mail.example.org`, the same frontend
image) reads and writes mail in the browser: messages between Kutup users are
end-to-end encrypted, and the server stores every message encrypted to its
address key. A deployment that names its apps one by one must add
`KUTUP_MAIL_URL` (or set `KUTUP_BASE_DOMAIN`); with `docker-compose.acme.yml`
the name is on the certificate automatically. The same `mail.` name can serve
the web app (port 443) and Stalwart (port 25).

Kutup receives mail for `<username>@CHAT_SERVER_NAME` through
[Stalwart](https://stalw.art), which runs unmodified beside it
(`docker-compose.mail.yml`, `docs/plans/mail.md`). Stalwart answers on port
25, asks Kutup whether each recipient exists and has room, and hands accepted
mail to Kutup, which encrypts it to the address key before storing it. Mail
counts against the account's storage. An account can receive mail once it
has signed in to the Account app once, which creates its address key.

1. In `.env`, set `MAIL_HOSTNAME` (e.g. `mail.example.org`),
   `MAIL_INBOUND_TOKEN` and `STALWART_ADMIN_SECRET` (each
   `openssl rand -hex 32`). With `docker-compose.acme.yml`, add
   `MAIL_HOSTNAME` to `KUTUP_ACME_EXTRA_DOMAINS` so port 25 offers a trusted
   certificate. The backend gets `MAIL_HOSTNAME` too: it trusts DMARC only
   from the `Authentication-Results` header Stalwart writes under that name
   (people's allow lists rely on it). `stalwart-setup` turns Stalwart's
   `addAuthResultsHeader` on for port 25 and stops with a `FATAL` line if
   Stalwart reports it off. Kutup sends through Stalwart's submission port
   (2587), which is internal: only the backend reaches it, and Stalwart's
   inbound throttles skip it (Kutup limits each account's sending itself;
   port 25 keeps them). `stalwart-setup` stops with a `FATAL` line if a
   throttle still covers it. To let people forward their mail (Mail →
   Settings → Forwarding), also set `MAIL_FORWARDING_KEYS`
   (`echo "1:$(openssl rand -base64 32)"`); without it no forwarding can be
   set up.
2. Open TCP port 25 inbound and outbound. Many hosting providers block
   outbound port 25 until asked; mail to people outside Kutup needs it.
3. Start with the mail file added:
   `docker compose -f docker-compose.yml -f docker-compose.acme.yml -f docker-compose.mail.yml up -d --wait`.
   The `stalwart-setup` service applies Kutup's settings to Stalwart
   (`stalwart/plan.ndjson`) on every start and reloads its certificate daily.
   Stalwart's own management port is never published.
4. DNS, for the domain after the `@` (`example.org`) unless noted:

   | Record | Value |
   |---|---|
   | `mail.example.org` A | the server's IPv4 address; its PTR (set at the hosting provider) must be `mail.example.org` |
   | SPF: TXT on `example.org` | `v=spf1 ip4:<the IPv4 address> -all` |
   | DKIM: TXT records | the ones Stalwart generated: `docker compose exec stalwart-setup stalwart-cli get Domain <id>` shows its `dnsZoneFile` (find the id with `stalwart-cli query Domain`) |
   | DMARC: TXT on `_dmarc.example.org` | `v=DMARC1; p=none; rua=mailto:postmaster@example.org`, tightened to `quarantine` and `reject` once reports look clean |
   | MX on `example.org` | `10 mail.example.org`, **last**, once everything above is in place |

   Stalwart sends over IPv4 only, so no IPv6 PTR is needed.

**Sending safety.** One account sending spam can get the server's address
blocklisted, and then nobody's mail arrives. Kutup limits mail to outside
addresses per account (100 recipients an hour and 500 a day, and 50 a day in
an account's first week: `MAIL_SEND_RECIPIENTS_PER_HOUR`, `…_PER_DAY`,
`MAIL_NEW_ACCOUNT_RECIPIENTS_PER_DAY`, `MAIL_NEW_ACCOUNT_DAYS`), pauses an
account whose mail bounces too often, and shows who sends how much under
Administration → Mail sending, where an account can be paused, resumed or
given its own limits. `postmaster@`, `abuse@`, `security@` and `hostmaster@`
are groups: add the people who read them under Administration → Mail
groups; until then they reach every administrator. Read them.
`/.well-known/security.txt` names `security@`. Before the MX switch, register the domain with
[Google Postmaster Tools](https://postmaster.google.com) and
[Microsoft SNDS](https://sendersupport.olc.protection.outlook.com/snds/) so
complaints and reputation reach you. Stalwart's spam filter does not score
outgoing mail: its rules judge the connection more than the content, and
refused ordinary mail in tests.

**Sending outside.** Administration → Mail sending decides who may send to
addresses outside Kutup: nobody (`off`; Mail offers only Kutup addresses),
administrators only (`admins`, for a sending trial from the real Mail app) or
everyone (`on`). A change applies at once, without a restart, and is recorded
in the activity log. `MAIL_OUTSIDE_SENDING` (default `off`) only gives the
first value, when the server starts without one stored; after that the
administrators' choice wins, and changing the variable does nothing. Keep it
off until SPF, DKIM, DMARC and the PTR are in place; receivers judge a new
address by its first messages. Mail between Kutup users always goes.

**Checking a domain.** `scripts/check-mail-ready.sh example.org
--dkim-selector <selector> --address you@example.org` prints one line per
check (A, PTR, MX, SPF, DKIM, DMARC, port 25 with STARTTLS and its
certificate, both WKD methods) and fails when one does. Run it from a machine
outside the server, before the MX switch and after (`--after` then makes a
wrong MX fail). Many networks block outbound port 25; the script says so
instead of failing, and receiving a message from Gmail checks that part.

**Mail backups.** Stalwart's `stalwart_data` volume holds its DKIM private
keys and the mail it has not handed over yet; losing it means publishing new
DKIM records. `scripts/backup-stalwart.sh` stores it encrypted beside the
database backups (same backup bucket and age recipient, see
[Backups](#backups), under `mail-backups/`, `KUTUP_MAIL_BACKUP_PREFIX` to
change), stopping Stalwart for the seconds the
copy takes (senders retry). Run it nightly like the database backup:

```ini
# /etc/systemd/system/kutup-mail-backup.service
[Unit]
Description=Back up Kutup's Stalwart data to object storage
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
WorkingDirectory=/opt/kutup
ExecStart=/opt/kutup/scripts/backup-stalwart.sh

# /etc/systemd/system/kutup-mail-backup.timer
[Unit]
Description=Nightly backup of Kutup's Stalwart data

[Timer]
OnCalendar=*-*-* 03:00:00 UTC
RandomizedDelaySec=15m
Persistent=true

[Install]
WantedBy=timers.target
```

```sh
systemctl daemon-reload && systemctl enable --now kutup-mail-backup.timer
systemctl status kutup-mail-backup.service   # a failed run shows as failed
```

To restore: `scripts/backup-stalwart.sh --list`, then `--restore <name>
kutup-backup.key` with the offline identity file. It decrypts and checks the
whole backup first (a changed or cut backup restores nothing), then stops
Stalwart, replaces the volume's contents, and starts it again.

**Moving MX to Kutup.** Mail starts arriving at Kutup only when the domain's MX
record points at it, so this is the last step, done once the rest works.
Mail between Kutup users and mail Kutup sends out work before it; inbound
mail from outside does not. `scripts/check-mail-ready.sh` covers most of the
list. Check, in order:

1. `mail.example.org` resolves to the server's IPv4 address and its PTR is
   `mail.example.org` (`dig +short -x <address>`).
2. SPF, DKIM and DMARC are published (the table above), and any SPF include
   left by an earlier mail service is gone: Cloudflare Email Routing adds
   `include:_spf.mx.cloudflare.net`, so replace the record with Kutup's.
3. Port 25 answers from outside with a trusted certificate:
   `openssl s_client -starttls smtp -connect mail.example.org:25 -servername mail.example.org`.
4. WKD answers in both places above (`curl -sS -o /dev/null -w '%{http_code}'`
   on each `policy` URL gives `200`), so OpenPGP users write to Kutup users
   encrypted from the first message.
5. Every person who should receive mail has signed in once (that creates
   their key; mail to an account without one is refused), and
   `postmaster@` and `abuse@` reach people who read them (their groups'
   members, or every administrator).
6. The domain is registered with Google Postmaster Tools and Microsoft
   SNDS.
7. A sending trial: Administration → Mail sending set to "Administrators
   only", then an administrator sends from Mail to Gmail, Outlook and Proton
   addresses and checks each arrives in the inbox with SPF, DKIM and DMARC
   passing (Gmail's "Show original"). Then "Everyone".

Then lower the MX record's TTL (300 seconds) a day ahead, remove the earlier
service's MX records (with Cloudflare Email Routing, disable it, which removes
its `route*.mx.cloudflare.net` records and its forwarding rules), and add
`MX 10 mail.example.org`. Send a message from an outside account (Gmail,
Proton) and see it arrive in Kutup Mail; `docker compose logs stalwart` shows
each delivery. To go back, restore the earlier MX records: mail queued at
senders is retried, and nothing already stored in Kutup is lost.
[`test/mail-proton.md`](test/mail-proton.md) is the end-to-end check with
Proton once mail flows.

Stalwart keeps its queue (mail not yet handed over) and its DKIM keys in the
`stalwart_data` volume. Back it up with the rest; losing it means
publishing new DKIM records.

**Custom domains** ([`plans/mail-custom-domains.md`](plans/mail-custom-domains.md)).
Accounts can bring their own domains, as with Proton, once the server has:
- `MAIL_DKIM_KEYS`: the keys the shared DKIM keys are sealed under, in the
  `MAIL_FORWARDING_KEYS` form (`1:$(openssl rand -base64 32)`). The DKIM keys
  live in Kutup's database, so a Stalwart restore keeps signing.
- `MAIL_STALWART_DOMAINS_TOKEN` (`openssl rand -hex 32`): the password of a
  Stalwart account, `kutup-domains`, that `stalwart-setup` makes with its
  permissions replaced by managing domains and DKIM signatures only
  (`MAIL_STALWART_URL` defaults to `http://stalwart:8080`). Kutup keeps
  Stalwart's custom domains in step with its own; it never touches the
  server's own domain.
- Administration → Mail → Domains set to `everyone` (the default) or
  `approve`.

DNS you publish once, under the server's own domain:
- `_spf.<server>` TXT `v=spf1 ip4:<outbound IPv4> ip6:<outbound IPv6> -all`:
  customers' SPF includes it.
- One wildcard TXT per DKIM selector, `*.kutup1._dk.<server>` (and
  `kutup2`, `kutup3` as they come), with the value Administration → Mail →
  Domains shows. Customers' CNAMEs point under them, so nothing is published
  per customer. A new key waits, unused, until its TXT has been in DNS for a
  day; the console says which to publish. Keys rotate every 180 days, one
  selector at a time, and the old one stays published for a week.

Customers' MX points at `MAIL_HOSTNAME`, so receiving needs no certificate per
domain. The checks ask `MAIL_DNS_RESOLVER` (an `ip:port`) or the system's
resolver, and validate DNSSEC themselves, so that resolver must pass DNSSEC
records (RRSIG, DNSKEY, DS) through. Docker's embedded resolver forwards to
the host's, and some host setups strip those records: every check of a signed
domain then comes back unknown and the domain never verifies. If yours does,
point `MAIL_DNS_RESOLVER` at a resolver that keeps them (a local Unbound, or a
public one such as `1.1.1.1:53`). `MAIL_BACKUP_MX` names a backup MX you run,
if any.

---

## Security Hardening

- **Change all defaults** in `.env` before first start. The defaults are intentionally weak placeholders.
- **Firewall:** Only expose ports 80 and 443 (TCP), and UDP 443 for HTTP/3. All other services (PostgreSQL, SeaweedFS) must not be reachable from the internet. Without UDP 443 browsers stay on HTTP/2 over TCP; nothing breaks, it is only slower on lossy mobile links.
- **JWT_SECRET:** Use `openssl rand -hex 64`. A weak secret allows forging authentication tokens.
- **OPAQUE_SETUP_KEYS, the server key list:** the keys sign-in's OPAQUE
  setups are sealed under (docs/plans/opaque.md), and, below, the group send
  keys and every account's data key. The server keeps each account's OPAQUE record, which
  is useless for guessing passwords offline as long as the setup's secrets are
  out of reach; they are stored sealed under this key, so a database dump or
  backup alone gives nothing to attack.
  - **Format:** `id:base64(32 bytes)`, comma-separated. The highest id is the
    current one. The server refuses to start on a malformed list, and on a key
    that does not open a stored setup.
  - **As a file:** the server also takes `OPAQUE_SETUP_KEYS_FILE`, a file
    holding the list (a mounted secret), never both. The bundled
    `docker-compose.yml` passes the variable; to use a file, set it in your
    own compose override or service unit instead.
  - **Back it up apart from the database,** never in the same place. Losing it
    signs no one in: every account then recovers with its recovery phrase and
    sets a new password.
  - **To rotate,** add a key with a higher id. Each account moves to the new
    setup at its next sign-in, silently. A setup no account uses any more is
    dropped. If the old key leaked, the accounts still on it stay open to
    offline guessing until they sign in again; ending their sessions hastens
    that.
  - **Never derived from `JWT_SECRET`:** rotating that one leaves passwords
    alone.
  - **Group send keys are sealed under it too** (Chat groups,
    docs/plans/group-send-endorsements.md §4). Each start seals them again
    under the current key, so after adding a key, start the server once
    before you remove the old id; a key whose id is gone stops the server at
    start.
  - **Every account's data key is wrapped under it too**
    (docs/plans/server-personal-data.md, A2): the key the server seals that
    account's server-side personal fields under. Each wrapped key names the
    entry it is wrapped under. After you add an entry, keys move to it when
    they are next used and in batches of 500 a minute; an entry can be
    removed once no key uses it:

    ```sh
    docker compose exec -T postgres psql -U kutup -d kutup -c \
      "SELECT sealing_key_id, count(*) FROM (SELECT sealing_key_id FROM account_keys.account_data_keys
         UNION ALL SELECT sealing_key_id FROM account_keys.mail_group_data_keys) k GROUP BY 1"
    ```

    The server refuses to start without an entry that still wraps keys,
    naming each such entry and how many keys it wraps.
  - **The destruction log names deleted accounts under it** (A7): each event
    holds a keyed hash of the account under every entry in the list at the
    time, so a restore can find accounts deleted since its dump. Keep an
    entry while events made only under it (or older entries) are kept
    (Keep the destruction log, default 1095 days): the server refuses to
    start while a kept event names no entry of the list.
- **Group send endorsement keys:** made on first start when `CHAT_GROUPS`
  and federation are on, stored sealed (above). `kutup-server chat-zk-keys
  rotate` makes a new key that issues from then on; the old one keeps
  verifying until the last endorsement it issued expires (at most about two
  days), then goes. Run it if a database dump with `OPAQUE_SETUP_KEYS` may
  have leaked; a second rotation waits until the first one's old key is
  gone. Group sends that fail meanwhile fall back to one copy per member, so
  nothing is lost.
- **Referral codes:** stored only as HMACs under a key the server makes once and keeps in its database (`server_generated_keys`), so rotating `JWT_SECRET` leaves open codes working and a database restore keeps them; a new, empty database voids them.
- **ADMIN_ACCOUNT:** Keep this set — it defines the protected break-glass admin (never demotable/deletable). Rotate its password after first login, but don't remove the variable, or the break-glass protection lapses.
- **Quotas:** Set each account's storage quota (one pool for every app) in the admin dashboard to prevent abuse.
- **Updates:** Keep Docker images and the application updated.

---

## Running published images

Building Kutup compiles the Rust server and the browser WebAssembly, which
needs several GiB of memory. A small server can run images built on another
machine instead.

On the build machine, logged in to the registry (`docker login ghcr.io`):

```sh
scripts/publish-images.sh
```

It builds the server and web images from the current commit, refuses a
working tree with uncommitted changes, tags both with the commit, pushes
them, and prints two lines to put in the server's `.env`:

```
KUTUP_SERVER_IMAGE=ghcr.io/kutup-project/kutup-server:<commit>
KUTUP_WEB_IMAGE=ghcr.io/kutup-project/kutup-web:<commit>
```

`KUTUP_IMAGE_REGISTRY` changes where they go. On the server, add
`docker-compose.images.yml` to the compose files; nothing is built there:

```sh
docker compose -f docker-compose.yml -f docker-compose.images.yml pull
docker compose -f docker-compose.yml -f docker-compose.images.yml up -d --wait
```

To update, publish from the new commit, change the two lines in `.env`, and
run the same two commands. The server applies its database migrations when
it starts.

With Mail, the script also publishes Stalwart's setup image and prints a third
line, `KUTUP_STALWART_SETUP_IMAGE=…`; add `docker-compose.mail.yml` and
`docker-compose.mail-images.yml` to the compose files (after
`docker-compose.images.yml`) so it is pulled rather than built there.

### Scripted updates

`scripts/deploy.sh` does a whole update from the build machine over ssh, the
same way every time, and stops at the first failure:

```sh
KUTUP_DEPLOY_HOST=root@kutup.example scripts/deploy.sh <commit> --dry-run
KUTUP_DEPLOY_HOST=root@kutup.example scripts/deploy.sh <commit>
```

It refuses a commit whose CI on `master` did not pass. It pulls the three
images and records their digests and the running ones under `deploy-history/`
on the server. Then it runs both backups (see Database backups and Mail),
checks out the commit and validates its nginx config, and only then sets the
image lines in `.env` (keeping `.env.bak-<old>`), each pinned by digest as
`<repo>:<tag>@sha256:…` so a re-pushed tag never changes what runs. It starts
the stack and checks it:
migrations, backend errors, Stalwart's setup, storage, and every app host. It
keeps the new and the previous release's images and removes older ones; a
rollback is a deploy of the previous tag.
`--dry-run` stops after pulling and changes nothing. `KUTUP_DEPLOY_KEY`,
`KUTUP_DEPLOY_DIR` and `KUTUP_DEPLOY_HOSTS` are optional.

`--wipe` is for a clean-slate release: after typing the host name to confirm,
it drops the database volume and empties the bucket, keeping the backup
prefixes and Stalwart's volume (its DKIM keys). Every account and its data is
gone. It refuses a release without the squashed baseline migration.

## Using another S3 store

Kutup's server needs only ordinary S3 requests: put, get, list, delete,
batch delete and multipart upload. It does not need bucket versioning,
lifecycle rules or presigned URLs, and browsers never talk to the store —
every byte goes through the backend, so the bucket should stay private (no
public access, no public custom domain). The bundled SeaweedFS is a default,
not a requirement.

Resumable uploads are stored as equal-sized parts, so a store that refuses
parts of different lengths (Cloudflare R2) works too, and no client has to
know which store is behind the server. Every object is written once under a
key of its own and read and deleted by that key, never by an S3 version id.
Checked with `storage-check` against SeaweedFS and Cloudflare R2.

To run on a store you already have (Cloudflare R2, Backblaze B2, Hetzner
Object Storage, MinIO, AWS S3, …):

1. Create a private bucket and an access key that can read, write, list and
   delete in it.
2. In `.env`, set `S3_ENDPOINT` to the store's S3 API address and
   `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_BUCKET` and `S3_REGION` to its values
   (R2's region is `auto`). The server addresses the bucket path-style
   (`<endpoint>/<bucket>/<key>`).
3. Check the store once, before any data depends on it:
   ```sh
   docker compose -f docker-compose.yml -f docker-compose.external-s3.yml run --rm backend storage-check
   ```
   It runs every kind of request the server makes, under its own
   `kutup-storage-check/` prefix, removes what it wrote, and prints one line
   per check. It exits non-zero if the store cannot do something Kutup needs.
4. Start the stack with both files, which leaves the SeaweedFS services out:
   ```sh
   docker compose -f docker-compose.yml -f docker-compose.external-s3.yml up -d --build --wait
   ```

**Timeouts.** A store that stalls fails the request with a clear error
rather than holding it, along with the database transaction it runs in. The
defaults suit a remote store on a slow link; each is a setting in `.env`:

| Setting | Default | What it limits |
|---|---|---|
| `S3_CONNECT_TIMEOUT_SECONDS` | 10 | Opening a connection |
| `S3_READ_TIMEOUT_SECONDS` | 60 | Waiting for the store's answer once a request is sent |
| `S3_STALL_SECONDS` | 20 | A transfer, up or down, that moves no bytes |
| `S3_REQUEST_TIMEOUT_SECONDS` | 30 | One try of a request without a body (heads, deletes, lists, multipart bookkeeping) |
| `S3_MAX_ATTEMPTS` | 3 | Tries per request, the first included |

A transfer that keeps moving has no total limit, because a whole object can
be many gigabytes.

**Unfinished multipart uploads.** Resumable uploads are S3 multipart
uploads. A cancelled or abandoned one is aborted when its upload is removed;
if that abort fails (the store was unreachable), its parts stay in the
bucket, unlisted and still taking space. The server's upload sweep lists the
store's multipart uploads and aborts any that no upload names once they are
older than the **Abort leftover upload parts after** server setting (a day
by default). A store that supports it can do the same on its own side: a
bucket lifecycle rule that aborts incomplete multipart uploads after a day
(S3's `AbortIncompleteMultipartUpload` with `DaysAfterInitiation: 1`; R2 and
B2 have the same rule in their bucket settings). Keep the rule's age at
least as long as the setting, so an upload still running is never cut off.

The admin page cannot ask such a store for its capacity; set
`STORAGE_TOTAL_BYTES` if you want a capacity readout. The SeaweedFS backup
steps above do not apply: the store's durability is the provider's, and the
PostgreSQL backup is still yours to take.

## SeaweedFS bucket versioning and lifecycle

Kutup does not use S3 object versioning and needs none:
every key holds one revision of something and is never overwritten. Every
object of a file lives under `files/{id}/` (`revisions/{revisionId}` for the
first upload and each version, `assets/{assetId}`,
`thumbnails/{variant}/{objectId}`), and version retention is Kutup's job
(`docs/plans/drive-versions-v2.md`: the last day whole, then hourly for a
week, then daily up to each account's setting, 7 days to 10 years). A delete
is a plain delete of the key. On an unversioned bucket it is final; on a
versioned one it leaves a noncurrent version, which the lifecycle rule below
removes a day later.

The `seaweedfs-init` Compose service creates the bucket (without versioning)
and applies `lifecycle.json`, only a safety net for a bucket that has
versioning from an earlier setup: anything overwritten or deleted outside
Kutup's own deletes (noncurrent versions, expired delete markers) goes after
a day. A bucket that already has versioning keeps it (S3 can only suspend
it); that is harmless. Re-run it after upgrading:
```sh
docker compose run --rm seaweedfs-init
```
