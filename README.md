<p align="center">
  <img src="internal/web/static/logo.svg" width="96" height="96" alt="wgroster logo">
</p>
<h1 align="center">wgroster</h1>
<p align="center"><em>Self-service WireGuard configs and live fleet status.</em></p>

<p align="center">
  <img src="docs/screenshots/status.png" alt="wgroster status dashboard" width="880">
</p>

**wgroster** is a minimalist, self-hosted portal where users grab their own
WireGuard configuration and admins keep a live view of every concentrator and
peer across the fleet.

It is **tracking-only**: it is the source of truth for *who gets which config*
and shows *what each concentrator reports*, but it **never connects to or writes
to your WireGuard servers**. Provisioning peers on the servers stays in your
hands (manually, via Ansible, or via the bundled agent that runs **on** the
concentrator).

## Features

**Self-service (users)**
- Sign in with LDAP or OpenID Connect SSO; register a machine by pasting its **public key** — the
  private key never reaches the server.
- Generate a key pair **in the browser** (no `wg` CLI needed), or paste an
  existing one.
- Download a ready-to-use `.conf`, or scan a **QR code** from the mobile app:
  the private key is pasted into the page and filled in by the browser, never
  sent to the server. The config page walks through the install on **Linux,
  macOS, Windows and mobile**, opening on the visitor's platform.
- Optional **scan-once self-enrollment** (`self_enroll`): name a device, the
  browser generates the keys and an IP is reserved on the spot, so a complete
  config/QR is shown immediately — it connects once an admin approves (guarded
  by `max_pending_per_user` and `pending_expiry_days`).

**Administration**
- Declare VPN **endpoints** (concentrators) with their public key, `host:port`,
  `AllowedIPs`, DNS, MTU and keepalive; each gets a rotatable **upload token**
  and a downloadable **concentrator `wg0.conf`** (interface + all peers).
- Approve pending machines — their count sits next to **Machines** in the
  navbar and filters the list in one click — or **create & activate** a machine
  directly.
- **Disable** a machine to take it out of service without deleting it: it leaves
  every concentrator's expected peer list but keeps its address, endpoint links
  and history, so enabling it again is one click.
- IP addresses from a global pool with **next-free suggestion** and uniqueness
  validation; link a machine to **one or more endpoints** (multi-site).
- Endpoint fields are validated on the spot (`AllowedIPs`, `host:port`, DNS,
  tunnel IP, MTU, keepalive), and two endpoints whose `AllowedIPs` **overlap**
  cannot be combined on one machine — WireGuard would route the shared networks
  through only one of the peers, leaving the other tunnel silently unused.
- Edit everything (name, key, address, endpoints) from a clean modal.
  Disable and delete sit in a per-row menu, behind confirmations that name the
  machine and the consequence (released address, machines an endpoint deletion
  cuts off). Upload tokens are blurred on screen until revealed.

**Source of truth & drift detection**
- Concentrators push `wg show dump`; wgroster compares it to the declared peers
  and flags **online / offline / missing-on-hub / not-linked-here / unexpected**
  and **AllowedIPs mismatch**.
- Resolve drift from the peer drawer in one step: **adopt** a peer whose key the
  portal has never seen (importing a config that predates wgroster), or **link /
  approve** a known machine the hub already carries.
- Exposes the **expected peer list** (`wg` / `tsv` / `json`) so external tooling
  (or the bundled agent) can reconcile the servers.

**Offboarding**
- Once a day the portal asks the directory whether every machine owner still
  exists. An account that stays gone for `orphan_grace_days` is flagged on the
  machines page, in the audit log and on the alert webhook — and, with
  `orphan_action: disable`, its machines are **disabled** and drop out of every
  concentrator's expected peer list.

- The dormancy check reports machines that have not handshaked for
  `dormant_days` (and those approved long ago that never connected), optionally
  disabling them — a device nobody uses any more keeps a working peer otherwise.

**Observability**
- Live **status dashboard** (auto-refresh) with per-peer **throughput**. It
  counts machines connected apart from tunnels up: a machine linked to several
  endpoints opens one tunnel to each, and is connected once one is up.
- Click a peer for a **detail drawer**: rx/tx **traffic curves** (14-day
  history), recent reports, identity/drift, and remote-IP info — reverse DNS
  plus optional **offline GeoIP** (MaxMind, looked up locally, no external call).
- **Prometheus** `/metrics`, optional **alert webhook**, and a filterable
  **admin audit log** with CSV export.

**Auth & accounts**
- OpenLDAP (admin via group membership, display name from `cn`, and avatar from
  `jpegPhoto` when present — shown in the navbar and on the admin machines list;
  names and photos of users who never logged in are resolved too, via the
  `search_bind_dn` service account or anonymously when the directory allows it).
  Without a directory photo, an SSO user's avatar comes from the `picture`
  claim, downloaded at sign-in from the issuer's host or `oidc.picture_hosts`
  only (an image of 1 MiB at most, no redirect followed).
- Optional **OpenID Connect** single sign-on (Keycloak, Authentik, Entra ID,
  Google…) next to the password form: code flow with PKCE, admin from a groups
  claim or from the LDAP admin group, optional `allowed_groups` gate.
- Optional **local admin** (bcrypt) to bootstrap or run without LDAP, with
  self-service password change.
- HMAC-signed session cookies, CSRF protection, login rate-limiting.

**UI & ops**
- **System / Light / Dark** theme, keyboard- and screen-reader-friendly
  (explanations behind badges open on hover, focus and tap).
- Single static Go binary, pure-Go SQLite (no CGO), Docker image.
- Front-end assets **self-hosted & embedded** (no CDN) → **strict CSP** (no
  inline JS/eval); content-hashed for cache-busting.
- Graceful shutdown, security headers (HSTS behind HTTPS), reverse-proxy aware.

## Screenshots

| Per-peer detail drawer (traffic, geo, drift) | Admin — machines grouped by user |
| :--: | :--: |
| ![peer drawer](docs/screenshots/status-drawer.png) | ![machines](docs/screenshots/machines.png) |
| **Self-service dashboard** | **Dark mode** |
| ![dashboard](docs/screenshots/dashboard.png) | ![dark mode](docs/screenshots/status-dark.png) |

<sub>More in [`docs/screenshots/`](docs/screenshots) (endpoints, audit log, login). Regenerate with `scripts/screenshots.sh`.</sub>

## Quickstart (2 minutes, no LDAP)

Prebuilt images are published to the GitHub Container Registry, so all you need
is Docker:

```sh
mkdir -p data
cat > config.yaml <<'EOF'
listen: ":8080"
session_key: "dev-only-change-me"
database: "/data/wgroster.db"
vpn_cidr: "10.0.0.0/16"
local_admin:
  username: "admin"
  password: "admin"      # dev only; use password_hash in production
EOF
docker run --rm -p 8080:8080 \
  -v "$PWD/config.yaml:/config/config.yaml:ro" \
  -v "$PWD/data:/data" \
  ghcr.io/wgroster/wgroster:latest
```

Prefer building from source? See [Binary](#binary) below.

Open <http://127.0.0.1:8080>, sign in as `admin` / `admin`, then:

1. **Endpoints** → create one (any public key / `host:port` works to explore).
2. **My machines** → **Add a device**; click **Generate a key pair in this
   browser**, keep the private key it shows, name the machine and **Add**.
3. **Machines** (admin) → **Review & approve**: check the IP, tick the endpoint,
   **Approve & activate**.
4. Back to **My machines** → **View config**, paste the private key, then
   **Download ready-to-use .conf** or **Show QR code**.

No LDAP, no WireGuard install required to try the flow.

## How it works

Each machine has a **single** WireGuard interface (one `Address` from the global
`vpn_cidr` pool, which may span several ranges) and one `[Peer]` block per linked endpoint. Client IPs are
globally unique across all sites; each endpoint declares the networks reachable
behind it via its `AllowedIPs`.

```
internal/
  config/  YAML configuration            geoip/  optional offline MaxMind lookup
  store/   SQLite persistence (pure Go)   ldap/   OpenLDAP bind + admin group
  auth/    signed session cookies + CSRF  ipam/   global client address pool
  wg/      config gen + "wg show" parse   web/    handlers, templates, embedded assets
```

## How does it compare to wg-portal?

[wg-portal](https://github.com/h44z/wg-portal) is the reference project in this
space and it is excellent — if it fits your needs, use it. The two tools solve
different problems:

| | wgroster | wg-portal |
| --- | --- | --- |
| Relationship to the servers | never connects to them; agents push status and pull the expected peer list | manages the interfaces directly (wgctrl, MikroTik, pfSense) |
| Unit of management | a user's machine: one address, N endpoints | a WireGuard interface and its peers |
| Private keys | never leave the client | generated and stored server-side, so configs can be emailed |
| Fleet view | status dashboard, per-peer traffic history, drift detection | Prometheus metrics for Grafana |

Pick wgroster if your concentrators are provisioned by something else (Ansible,
an appliance, a team that owns them) and you need a roster plus an honest view
of what each hub actually reports. Pick wg-portal if you want the portal itself
to configure WireGuard, or if you need passkeys, per-peer expiry, email
delivery or a database other than SQLite.

## Configuration

Copy `config.example.yaml` to `config.yaml` and adjust it. Key fields:

- `vpn_cidr` — global client address pool (e.g. `10.0.0.0/16`), or a list of
  non-overlapping ranges (`["10.0.0.0/16", "10.8.0.0/24"]`) filled in order.
- `ldap.*` — OpenLDAP URL, bind DN pattern, admin group, name attribute, photo
  attribute (`photo_attr`, default `jpegPhoto`), optional service account.
- `session_key` — secret for signing cookies (`openssl rand -hex 32`), or the
  `WG_SESSION_KEY` environment variable.
- `local_admin` (optional) — built-in admin, checked before LDAP. LDAP becomes
  optional when it is set.
- `oidc.*` (optional) — OpenID Connect sign-in: `issuer`, `client_id`,
  `client_secret` (or `WG_OIDC_CLIENT_SECRET`), and the claims used for the
  login, name and groups. Register `<base_url>/oidc/callback` as the redirect
  URI at the provider. With LDAP also configured, the `username_claim` must
  hold the directory login, so both sign-in paths own the same machines; set
  `ldap.password_login: false` to keep LDAP for lookups only (photos, admin
  group, offboarding) so the password form cannot bypass the provider's MFA.
  With SSO configured, the login page leads with the SSO button and folds the
  password form (LDAP or local admin) behind a *Sign in with login and
  password* link; `/login?local=1` opens it directly — worth a bookmark for
  when the provider is down.
  The first SSO sign-in of a login **binds it to the provider's subject**
  (`sub`, never reassigned): another account presenting that login later is
  refused and audited (`oidc.identity_refused`), so renaming oneself at the
  provider cannot take over a colleague's machines or admin rights. A login
  that never signed in through SSO is not bound yet, so the `username_claim`
  must not be user-editable at the provider (default `preferred_username`;
  Keycloak: keep "Edit username" off). When an account is recreated at the
  provider, `wgroster -config config.yaml -oidc-unbind <login>` lets its next
  sign-in bind afresh.
- `audit_retention_days` — prune admin audit entries older than N days
  (0 = keep forever).
- `orphan_grace_days`, `orphan_action` — directory offboarding check
  (0 = off); see [Offboarding](#offboarding).
- `psk_key`, `require_psk` — WireGuard preshared keys, encrypted at rest with
  `psk_key` (or `WG_PSK_KEY`); see [Preshared keys](#preshared-keys-post-quantum-protection).
- `metrics_token`, `alert_webhook_url`, `geoip_db` / `geoip_asn_db`,
  `cookie_secure`, `trusted_proxy` — see the sections below.

Generate a bcrypt hash for the local admin password:

```sh
echo -n 's3cret' | ./wgroster -hash-password   # -> $2a$10$...  (local_admin.password_hash)
```

## Running

### Docker

```sh
cp config.example.yaml config.yaml   # then edit it
docker compose up -d
```

Compose pulls `ghcr.io/wgroster/wgroster:latest`; the database lives in `./data`
and the config is mounted read-only. To build the image locally instead,
uncomment `build: .` in `docker-compose.yml` and run `docker compose up -d
--build`. Set `TZ` (e.g. `environment: { TZ: Europe/Paris }`) for local times in
the UI/audit log.

Image tags: `latest` (default branch), `vX.Y.Z` / `vX.Y` (releases), and the
commit SHA. Pin a release tag in production.

### Binary

```sh
go build -o wgroster ./cmd/wgroster
./wgroster -config config.yaml
```

## Concentrators

Each concentrator pushes its status regularly. The **agent kit** automates this
and runs entirely **on the concentrator** — wgroster never connects to it.

```sh
install -m755 scripts/wgroster-agent.sh /usr/local/bin/wgroster-agent.sh
cp scripts/wgroster-agent.{service,timer} /etc/systemd/system/
# edit WG_PORTAL_URL / WG_ENDPOINT_ID / WG_TOKEN / WG_RECONCILE in the .service
systemctl daemon-reload
systemctl enable --now wgroster-agent.timer
```

- `WG_RECONCILE=0` (default) → **monitoring only** (push `wg show dump`).
- `WG_RECONCILE=1` → also **reconcile**: pull the expected peers and apply them
  locally with `wg syncconf` (add/update/remove in a single call, leaving the
  sessions of unchanged peers alone) so the hub matches wgroster. The portal
  ends the list with a `# end of wgroster peer list: N peer(s)` trailer, and the
  agent applies it only when that trailer is present and matches the `[Peer]`
  sections it received. A truncated answer, an empty body or a proxy error page
  fails the run and leaves the hub untouched, while a list that is really empty
  is applied, so removing the last machine of a hub takes effect. Upgrade the
  portal before the agents: an agent refuses a list without the trailer.
  The agent also checks **what** the list asks for, so that the portal decides
  who is a peer but never what the hub routes: only the lines the portal emits,
  one `AllowedIPs` per peer, each a host route (`/32` or `/128`), no address
  given to two peers. Set `WG_PEER_CIDRS` to the VPN pool (e.g. `10.0.0.0/16`,
  IPv4) and every peer address must also fall inside it. A list that fails any
  of these is not applied — a compromised portal cannot hand a key of its own
  `0.0.0.0/0`, a subnet or a colleague's address.

**Prefer the systemd timer over cron.** A failed `oneshot` run is recorded in
the journal (`journalctl -u wgroster-agent`) and shows up in
`systemctl --failed` — it never emails you. The agent also retries transient
network blips (`curl --retry`), so a brief outage doesn't even count as a
failure. If you must use cron instead, remember cron mails on *any* output: set
`MAILTO=""` in the crontab, or route diagnostics to the journal
(`… 2>&1 | logger -t wgroster-agent`) rather than blindly discarding them with
`>/dev/null`. You don't need local mail to catch a silent concentrator anyway —
wgroster alerts on it centrally via `wg_last_report_age_seconds` (see
[Monitoring & alerting](#monitoring--alerting)).

Or do it by hand (the ready-made commands and token are on the **Endpoints**
admin page). Note that a raw `wg show dump` holds the hub's private key and the
peers' preshared keys; the agent masks both before uploading, a hand-made push
does not:

```sh
wg show all dump | curl -s -H "Authorization: Bearer <TOKEN>" \
  --data-binary @- https://wgroster.example.com/api/endpoints/<ID>/status

curl -s -H "Authorization: Bearer <TOKEN>" \
  "https://wgroster.example.com/api/endpoints/<ID>/expected-peers?format=wg"
```

**Bootstrapping a new concentrator.** Every endpoint exposes a complete
`wg0.conf` for the hub itself: an `[Interface]` section (tunnel address, listen
port, MTU — with a `PrivateKey` placeholder you fill in, since wgroster never
sees private keys) followed by one `[Peer]` per assigned machine. Unlike
`expected-peers` (which returns only the peer list for ongoing reconciliation),
this is the full file for first-time setup. It is available three ways:

- **Concentrator setup** panel on the **Endpoints** admin page — shown inline,
  copyable, and downloadable.
- Pulled with the endpoint's upload token (no portal login), e.g. on first boot:

```sh
curl -s -H "Authorization: Bearer <TOKEN>" \
  "https://wgroster.example.com/api/endpoints/<ID>/config" > /etc/wireguard/wg0.conf
```

Then fill in the private key and `wg-quick up wg0`. The file carries the
preshared keys of the peers that have one: keep it `0600`.

## Preshared keys (post-quantum protection)

WireGuard can mix a **preshared key** (PSK) into its handshake, next to the
Curve25519 key exchange. An attacker who records the VPN traffic today and
breaks Curve25519 later with a quantum computer ("harvest now, decrypt later")
still cannot decrypt it without the PSK. wgroster generates one PSK **per link**
— per machine and endpoint pair, 32 random bytes in the `wg genpsk` format — so
a key that leaks exposes one link, not the others of that machine. It writes
the PSK on both sides: in the `[Peer]` of the concentrator in the machine's
`.conf`/QR code, and in the `[Peer]` of the machine in the concentrator's
`wg0.conf` and in `expected-peers` (`format=wg` and JSON; `format=tsv` carries
no key).

**Turning it on.** Set `psk_key` (32 bytes, `openssl rand -base64 32`), or the
`WG_PSK_KEY` environment variable, which takes precedence and keeps the key out
of the config file. The PSKs are encrypted with it (AES-256-GCM, each bound to
its link) before they reach the database, so the database or a backup alone
does not reveal them. Keep `psk_key` **out of the backups of the database** and
store it like any other secret: without it the stored PSKs are lost, and
wgroster refuses to start when the database holds PSKs it cannot decrypt (no
key, or the wrong one) rather than serving configs without them.

Once `psk_key` is set, **every new link gets a PSK**: new machines, and
endpoints added to an existing machine (the device imports a new config for a
new `[Peer]` anyway). Adopting or linking a peer from the status page is the
exception: that peer already runs on the hub without a PSK, so it keeps running
without one until it is migrated.

**Migrating existing machines, link by link.** A PSK must be the same on both
sides of a pair — one side with a PSK and the other without one is a failed
handshake — but each pair is independent, so a concentrator carries peers with
and without PSK side by side and there is no flag day. Existing links keep
working without a PSK. Users see *Configuration update available* on their
machines; **Update my configuration**, on the machine's configuration page,
generates the PSKs of its links and shows the new `.conf`/QR code at once. From
the agents' next run, the concentrators expect the PSK, and the device's old
config stops connecting: **there is a short interruption until the user imports
the new config**, which the page tells them to do right away. Administrators
can run the same action from a machine's **Config** page. **Rotate preshared
keys** on the same page replaces all of a machine's PSKs with the same flow.
Changing a machine's public key also gives all its links fresh PSKs: the device
imports a new config for its new key anyway.

The admin views track the migration: the machines page counts the *links
without PSK* and shows `PSK: yes / partial / no` per machine, with a `*` on the
endpoints of the links that have none; the endpoints page counts them per hub.
The status page compares each link with what the hub reports in `wg show dump`:
*PSK not applied* means the portal has a PSK the hub does not use yet — the
agent has not run since, or does not reconcile.

**The agents must run with `WG_RECONCILE=1`** to receive the PSKs: the hub
learns them only from `expected-peers`. With `WG_RECONCILE=0` a migrated link
stops working, and stays down, until you update the hub by hand. The agent
masks the PSKs (and the hub's private key) in the dump it uploads; wgroster
only records whether a peer has a PSK.

**Rotating `psk_key`.** Set the new key as `psk_key` and the old one as
`psk_key_previous` (or `WG_PSK_KEY_PREVIOUS`), and restart: the stored PSKs
are re-encrypted with the new key at startup (the log says how many), then
remove `psk_key_previous`. The PSKs themselves do not change, so no device or
concentrator notices. Backups taken before the rotation still need the old key.

**Enforcing it.** Once the machines page shows no link without PSK, set
`require_psk: true`. wgroster then refuses to produce a config or an expected
peer without a PSK: such a machine is left out of the concentrators'
`wg0.conf` and `expected-peers` (a comment in the list counts them), and its
config page only offers the update. `require_psk` needs `psk_key`. Links
created by adopting a peer get a PSK too in this mode.

## Offboarding

The portal is the source of truth for *who* gets a config, so an account that
disappears from the directory must not leave a working peer behind. With
`orphan_grace_days` set (LDAP required), the hourly maintenance sweep asks the
directory once a day whether each machine owner still has an entry:

```yaml
orphan_grace_days: 7      # consecutive days absent before acting
orphan_action: "flag"     # flag (report only) | disable (take machines out of service)
```

- **flag** (default) — the owner gets a *Not in directory* badge on the machines
  page, an `owner.orphaned` entry in the audit log and an alert webhook. Nothing
  else changes: you decide what to do.
- **disable** — additionally marks the owner's active machines **disabled**,
  which removes them from `expected-peers` on every concentrator (the agent then
  drops the peer on its next run). The address and endpoint links are kept, so if
  the account comes back it is one click to enable them again.

The failure mode that matters here is the *false* positive, so the check is
built to fail safe:

- an absence only counts when the directory actually answered — an unreachable
  server, a refused bind or a revoked service account is "no information", never
  a departure;
- it takes `orphan_grace_days` consecutive daily answers, and one presence
  resets the counter (a re-created account recovers on its own);
- a round where **no owner at all could be confirmed present**, or where a
  **majority** look absent, is refused outright and logged: a wrong
  `bind_dn_pattern`, a revoked search account or a directory that stopped
  allowing anonymous reads makes everyone look gone, and that must not
  disconnect the fleet. A portal with a single machine owner therefore never
  flags — there is no second owner to corroborate the directory.

**Sessions follow the directory too**, independently of `orphan_grace_days`.
Every 15 minutes the portal holds each live session (LDAP or SSO) against the
directory: a login the directory answers is gone loses its sessions at once
(`session.revoked`), and the admin flag follows the admin group both ways
(`session.admin_revoked` / `session.admin_granted`) — otherwise a departed user
or a demoted administrator would keep their access until the session ran out
(`session_max_lifetime`, 7 days by default). The same fail-safe rules apply: an
unanswered lookup changes nothing, and a round where most logins look absent is
refused. The local admin account is never touched, nor is the admin flag of SSO
sessions when the provider's claims decide it (`oidc.admin_groups`).

Disabled is a status of its own, deliberately not "pending": an offboarded
device is not awaiting review, so it stays out of the queue, out of
`max_pending_per_user` and out of `pending_expiry_days` — its address is never
silently freed while the account is gone. Machines that *are* sent back to
pending (a user changing the public key of an active or disabled machine — a
disabled one cannot be re-enabled with a key nobody reviewed) are subject to
`pending_expiry_days`
like any other, counted from the moment they entered the queue rather than from
their creation, so you get the full review window before the address is freed.

## Dormant devices

An offboarded *owner* is only half the problem: a device that simply stopped
being used keeps a working peer forever. With `dormant_days` set, the same
hourly sweep looks at what the concentrators report:

```yaml
dormant_days: 90          # days without a handshake before acting
dormant_action: "flag"    # flag (report only) | disable (take out of service)
```

The portal records the latest handshake it ever saw for each public key, so the
answer survives the peer disappearing from a hub — a machine no concentrator
carries any more is *more* dormant, not less. A machine that was approved more
than `dormant_days` ago and never connected at all counts too.

A dormant machine gets an orange badge on the machines page, a
`machine.dormant` (or `machine.dormant_disabled`) entry in the audit log and an
alert webhook, once — not on every sweep. If the device shows up again the flag
clears on its own; a machine that was *disabled* stays disabled until an
administrator enables it.

The same fail-safe reasoning as offboarding applies, because the same kind of
mistake is possible — silence that says nothing about the devices:

- no endpoint has reported in the last hour → nobody is telling the portal what
  is happening, so nothing is dormant;
- more than half the active machines look dormant → the shape of an outage that
  has just ended (every agent stopped, a rotated upload token, the portal itself
  down for a week), not of a fleet. A portal with a single active machine
  therefore never reaps it.

## Monitoring & alerting

The **Status** page shows per-peer throughput and drift. Click a peer for the
detail drawer (traffic curves, recent reports, reverse DNS, and — if you provide
local **MaxMind GeoLite2** databases via `geoip_db` (Country *or* City) and
optionally `geoip_asn_db` — country/city/ASN, resolved offline).

`/metrics` exposes a Prometheus model (never anonymous — needs `metrics_token`
or an admin session):

- `wg_build_info{version="…"}` — always 1, labelled with the running version.
- `wg_endpoints_total`, `wg_endpoints_reporting`, `wg_machines_total`,
  `wg_machines_pending`, `wg_machines_disabled`, `wg_machines_dormant`
- `wg_peers_online|offline|missing|unlinked|unexpected{endpoint="…"}` —
  `unlinked` counts reported peers the portal knows but has not activated on that
  endpoint, `unexpected` those with a public key it has never seen.
- `wg_last_report_age_seconds{endpoint="…"}` — alert when a concentrator goes
  quiet.

```yaml
scrape_configs:
  - job_name: wgroster
    metrics_path: /metrics
    scheme: https
    authorization: { credentials: "<METRICS_TOKEN>" }
    static_configs: [{ targets: ["wgroster.example.com:443"] }]
```

An optional **alert webhook** (`alert_webhook_url`) is POSTed on transitions:

```json
{"endpoint":"paris","type":"missing","status":"firing","detail":"2 peer(s) missing on hub","time":"2026-06-04T08:00:00Z"}
```

`type`: `stale | missing | unlinked | unexpected | mismatch | orphan | dormant |
pending`; `status`: `firing | resolved`. An `orphan` alert carries `user`
instead of `endpoint`, and `dormant` and `pending` alerts carry `machine`.
`pending` fires (within a minute) for each machine awaiting approval — including
one sent back for review after a key change — and resolves once it is approved,
deleted or expired; with `base_url` set, the detail links to the review page:

```json
{"user":"jdoe","type":"orphan","status":"firing","detail":"owner \"jdoe\" is no longer in the directory (2 machine(s) disabled)","time":"2026-08-28T08:00:00Z"}
{"machine":"jdoe/laptop","type":"dormant","status":"firing","detail":"machine \"laptop\" of \"jdoe\" is dormant (last handshake 4 months ago) and has been disabled","time":"2026-08-28T08:00:00Z"}
{"machine":"jdoe/phone","type":"pending","status":"firing","detail":"machine \"phone\" of \"jdoe\" is awaiting approval — review at https://wgroster.example.com/admin/machines","time":"2026-08-28T08:00:00Z"}
```
Every admin action is recorded on the **Audit** page (`/admin/audit`). Filter it
by text (actor, action or target), actor, action and date range; the filters run
on the whole log, not just the rows on screen. **Export CSV** downloads every
matching entry (up to 100,000, newest first); cells that a spreadsheet would read
as a formula are prefixed with `'`.

## Security & production checklist

- [ ] Serve over HTTPS at a reverse proxy and set `cookie_secure: true`
      (enables HSTS).
- [ ] Set a stable `session_key` (or `WG_SESSION_KEY`).
- [ ] Use `local_admin.password_hash` (bcrypt), never `password` — or LDAP only.
- [ ] `trusted_proxy: true` **only** behind a proxy that overwrites
      `X-Forwarded-For` (correct client IPs and login rate-limiting).
- [ ] Set `metrics_token` for Prometheus.
- [ ] Set `orphan_grace_days` so departed accounts stop being valid peers.
- [ ] Set `psk_key` (or `WG_PSK_KEY`), run the agents with `WG_RECONCILE=1`,
      migrate the machines, then set `require_psk: true`.
- [ ] Back up the SQLite database — and `psk_key`, separately.

Reverse proxy examples — Caddy:

```
wgroster.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

nginx:

```nginx
location / {
    proxy_pass         http://127.0.0.1:8080;
    proxy_set_header   Host              $host;
    proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header   X-Forwarded-Proto $scheme;
}
```

## Backups

All state is the single SQLite file (`database:`). `wgroster -backup` writes a
consistent copy of it while the portal keeps running — no `sqlite3` binary
needed, so it works in the distroless image too:

```sh
# Binary
wgroster -config /etc/wgroster/config.yaml -backup "/backup/wgroster-$(date +%F).db"

# Docker Compose (the copy lands in the ./data volume)
docker compose exec wgroster wgroster -config /config/config.yaml \
  -backup "/data/wgroster-$(date +%F).db"
```

The target must not exist yet (an existing file is never overwritten), and the
copy is created `0600`: it holds the same upload tokens and password hashes as
the live database. The preshared keys in it are encrypted with `psk_key`, which
is not in the database: back that key up separately, or the restored PSKs
cannot be read. To restore, stop the portal and put the copy back in place
of `database:`.

## Development

The CSS is built with Tailwind **v4** and committed prebuilt at
`internal/web/static/app.css`, so neither building nor running the portal needs
Node. Regenerate it after changing any template's classes, otherwise the new
classes have no styles. The standalone CLI is enough:

```sh
# One-off download; swap macos-arm64 for your platform (linux-x64, …).
curl -fsSL -o /tmp/tailwindcss \
  https://github.com/tailwindlabs/tailwindcss/releases/download/v4.3.5/tailwindcss-macos-arm64
chmod +x /tmp/tailwindcss

/tmp/tailwindcss -i tailwind.input.css -o internal/web/static/app.css --minify
```

Configuration is CSS-first in `tailwind.input.css` — there is no
`tailwind.config.js`. Dark mode is a `@custom-variant dark` keyed on the `dark`
class (v4's replacement for v3's `darkMode: "class"`), and `source(none)` plus
an explicit `@source` limits content scanning to the templates.
`npx @tailwindcss/cli` does not work here: v4 resolves `@import "tailwindcss"`
from the input file's directory and would need a `node_modules` at the repo
root.

Shared UI pieces are components in `tailwind.input.css` (`@layer components`):
`card`, `input`, `label`, `btn-primary` / `-secondary` / `-dark` / `-ghost`,
`badge` with `badge-ok` / `-neutral` / `-warn` / `-orange` / `-danger` /
`-info` / `-extra`, `chip`, `tab`, `link`, `menu-panel`, `code-block`… Use them
instead of repeating utility lists; a utility next to one (`btn-secondary px-3
py-1.5 text-sm`) adjusts it, since utilities win over components. Colours carry
one meaning each: blue for actions, green only for online/OK, amber for what
needs an action, red for drift. State that JavaScript changes is exposed as an
ARIA attribute (`aria-pressed`, `aria-checked`, `aria-selected`) and styled
from the CSS: classes added from JS are invisible to the Tailwind scanner, which
reads only the templates.

Run the checks: `gofmt -l . && go vet ./... && golangci-lint run ./... && go test ./...`
(`golangci-lint` v2, configured in `.golangci.yml`).

Regenerate the README screenshots (seeds a fake DB, runs the server, drives a
headless Chrome — requires Google Chrome / Chromium):

```sh
./scripts/screenshots.sh        # writes docs/screenshots/*.png
```

`tools/seed` builds the demo database and `tools/screenshots` (a separate Go
module, so chromedp never reaches the main one) captures the pages.

## License

Licensed under the [Apache License 2.0](LICENSE).

---

<p align="center">
  <sub>Sponsored by</sub><br>
  <a href="https://bleemeo.com"><img src="https://bleemeo.com/static/logos/bleemeo_logo.svg" alt="Bleemeo" height="40"></a>
</p>

