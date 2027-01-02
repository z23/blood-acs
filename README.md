# blood-acs

A clean-room, memory-safe **Access Control Server (AAA)** written in [Blood](https://github.com/anomalyco/blood), built on [`z23/blood-net@v0.9.5`](https://github.com/z23/blood-net) (`net.tacacs`, `net.radius`, `net.ldap`, `net.syslog`, `net.sockopt`).

Ships full **TACACS+** (**RFC 8907** over TCP & **RFC 9887** over TLS 1.3) and **RADIUS / RadSec** (**RFC 2865 / 2866 / 3579 / 5997** over UDP & **RFC 6614** over TLS 1.3) on a unified identity, RBAC policy, CIDR client matching, VRF socket binding, password hashing, Prometheus telemetry, and audit plane, with native **LDAPv3 / Active Directory** integration.

Zero custom C source files in `blood-acs`. Zero `std.Unsafe`. Linear socket/TLS handles, bounded worker pools, ReDoS-proof command regexes, Blast-RADIUS `Message-Authenticator` enforcement, and deterministic offline & loopback test suites.

## Features

- **TACACS+ Protocol (RFC 8907 & RFC 9887)**
  - **RFC 8907 over TCP (port 49)**: MD5 pseudo-pad obfuscation with secret wiping, `SINGLE_CONNECT` persistent connection multiplexing, strict odd/even `seq_no` validation.
  - **RFC 9887 over TLS 1.3 (port 300)**: backend-agnostic `tls.Tls` capability in `pkg/acs` & `pkg/web`, wired to Blood's `tls.awslc` AWS-LC TLS 1.3 backend in `cmd/blood-acs`, loading PEM cert chains & keys and strictly enforcing `FLAG_UNENCRYPTED` over TLS (forbidding legacy MD5 obfuscation per RFC 9887 §3.3).
  - **Authentication**: ASCII multi-round Login (prompts, banners, abort handling, attempt limits), PAP, CHAP (MD5), MS-CHAPv1, MS-CHAPv2, `Enable`, and RFC 8907 §5.4.2.7 `ChangePass` (`GetData` for old password, `GetPass` for new password; executes RFC 3062 or AD `unicodePwd` change).
  - **Authorization (RBAC)**: Policy groups with cycle-checked inheritance, service authorization (`shell`, `junos-exec`, `ppp`, etc.) with RFC 8907 §6.2 mandatory (`=`) / optional (`*`) AV-pair reconciliation (`PassAdd` / `PassRepl`), and per-command + argument matching compiled eagerly with Blood's linear-time `pkg/regex`.
- **RADIUS & RadSec AAA Plane (`[radius]`, `net.radius`)**
  - **UDP Auth (`1812`) & UDP Acct (`1813`)**: RFC 2865/2866 listeners with RFC 5080 duplicate request suppression (`DedupCache`) and cached reply retransmission.
  - **RFC 6614 RadSec over TLS 1.3 (`2083`)**: Multi-packet TCP/TLS stream framing (`net.radius.TcpStream`) over TLS 1.3 (`ALPN: radius/tls`), defaulting shared secrets to `"radsec"` unless overridden per client via `radius_secret`.
  - **Blast-RADIUS Defense (RFC 3579 / CVE-2024-3596)**: Enforces `Message-Authenticator` (Attribute 80) whenever present, requires it on EAP (`EAP-Message`), `Status-Server`, and whenever `require_message_authenticator = true` (default), and signs all outgoing `Access-Accept`, `Access-Reject`, and `Access-Challenge` packets with `Message-Authenticator`.
  - **Authentication Methods**: **PAP** (local Argon2id/PBKDF2/SHA-256/`clear:` + live LDAPv3/AD bind), **CHAP** (`CHAP-Password` + `CHAP-Challenge` / Request Authenticator), **MS-CHAPv2** (`MS-CHAP-Challenge` + `MS-CHAP2-Response` -> `MS-CHAP2-Success` + RFC 2548/3079 `MS-MPPE-Send-Key`, `MS-MPPE-Recv-Key`, `MS-MPPE-Encryption-Policy`, `MS-MPPE-Encryption-Types`), and stateful multi-round **EAP-MD5** (`EAP-Identity` -> `Access-Challenge` with 16-byte CSPRNG challenge & bounded-TTL one-time `State` token -> `EAP-Success` / `EAP-Failure`).
  - **RBAC Policy Reply Attributes**: Populates `Class` (matched policy group name), `Filter-Id`, `Service-Type`, `Session-Timeout`, and Cisco `Cisco-AVPair` (`Vendor-Id = 9, Vendor-Type = 1`) VSAs from inherited `[[group]]` definitions.
  - **Accounting & Health Checks**: Verified `Accounting-Request` (Code 4 -> JSONL, RFC 5424 Syslog, SQLite, live SSE, signed `Accounting-Response` Code 5) and RFC 5997 `Status-Server` (Code 12) probes across Auth, Acct, and RadSec ports.
- **Management VRF / Interface Binding (`net.sockopt`)**
  - Optional `bind_interface` (`SO_BINDTODEVICE` on Linux / `IP_BOUND_IF` on macOS, plus `SO_REUSEADDR`) on every TACACS+ `[[listener]]`, `[radius]`, and `[web]` listener.
- **Shared Access Controls & Native LDAPv3 / Active Directory (`net.ldap`)**
  - Longest-prefix IPv4/IPv6 CIDR NAS client matching (`::ffff:a.b.c.d` unwrapping), per-client `radius_secret` override, per-user and per-group source CIDR ACLs, client-group ACLs, UTC day/time windows, account expiry/disabled enforcement, and brute-force failure delay.
  - Multi-DC URL failover (FQDN DNS + IP literals, plaintext/StartTLS/LDAPS TLS 1.3), RFC 4515 filter-injection escaping, `memberOf` + AD nested group OID `1.2.840.113556.1.4.1941` + POSIX groups, AD `userAccountControl` & bind sub-codes (`532`/`533`/`773`/`775`), RFC 3062 & AD `unicodePwd` password change, and bounded TTL `GroupCache`.
- **Local Password Security & Secrets**
  - PHC **Argon2id** (`$argon2id$v=19$...`), **PBKDF2-HMAC-SHA256** (`$pbkdf2-sha256$...`), salted SHA-256, plus explicit `clear:` opt-in for CHAP / MS-CHAPv1 / MS-CHAPv2 / EAP-MD5.
  - `${ENV_VAR}` interpolation keeps TACACS+/RADIUS shared secrets, LDAP bind passwords, Web UI session secrets, and Prometheus metrics tokens out of config files.
- **Accounting, Audit Logging & Prometheus `/metrics`**
  - Structured JSONL append log (`std.json.Writer`) and **RFC 5424 Syslog** (`[tacacs@32473 ...]` / `[radius@32473 ...]`) over UDP or RFC 6587 TCP (`net.syslog`).
  - Lock-free atomic telemetry counters exposed at `GET /metrics` (`text/plain; version=0.0.4; charset=utf-8`) covering TACACS+ (`authen`/`author`/`acct` totals, pass/fail/error, active connections), RADIUS/RadSec (`access_requests_total`, `access_accepts_total`, `access_rejects_total`, `access_challenges_total`, `accounting_requests_total`, `status_server_requests_total`, `radsec_connections_total`, `invalid_authenticators_total`), and LDAP group cache hits/misses/entries, with optional constant-time `Authorization: Bearer <metrics_token>` protection.
- **Optional Zero-Build Embedded Web UI (`[web]`)**
  - Opt-in single-binary Network Ops console served over pure-Blood HTTP/1.1 + optional TLS 1.3 (`pkg/http`, `pkg/tls`) — zero Node/npm build step, zero external CDN dependencies, zero overhead when disabled.
  - Pure-Blood SQLite 3 WAL store (`pkg/bsqlite`) for filterable TACACS+ & RADIUS audit/accounting history + CSV export, versioned TOML config revisions + one-click rollback, and NAS inventory metadata (`vendor`, `site`, `notes`, live hit counts).
  - Live Server-Sent Events (`EventSource` via `http.SseHub`) audit stream, NAS Inventory CRUD, Local Users, LDAP/AD config + live probe tester, RBAC Policy Group editor + interactive **Policy Simulator**, and TOML Editor with Validate / Diff / Hot-Reload.
  - Security: `HttpOnly; SameSite=Strict` keyed-BLAKE3 signed session cookies, constant-time `X-CSRF-Token` validation, strict CSP/frame headers, `admin` vs `auditor` roles, brute-force login lockout, and `--web-readonly` GitOps mode.
- **Daemon Lifecycle & Deployment**
  - Bounded `std.sync.Channel` worker pool per TCP/TLS listener, `SIGHUP` live configuration reload (atomically swaps validated TACACS+, RADIUS, NAS client, user, group, and web metrics policy & flushes LDAP cache; retains previous valid config on error), and `SIGINT`/`SIGTERM` graceful draining.
  - Ships a multi-stage production [`Dockerfile`](Dockerfile) (non-root `blood-acs` user) and hardened systemd service [`deploy/blood-acs.service`](deploy/blood-acs.service) (`CAP_NET_BIND_SERVICE` + `CAP_NET_RAW`).

> **Security notice:** Blood's `std.crypto` (Argon2id, PBKDF2, SHA-256, SHA-1, MD5), `pkg/tls`, and `pkg/tls/awslc` bindings are early pre-alpha and unaudited. Treat this daemon accordingly until upstream crypto and TLS audits complete.

## Quick Start

```sh
# Build the Release daemon binary
blood build --release --frozen blood_acs.main -o blood-acs

# Generate an Argon2id password hash for local break-glass users
./blood-acs --hash-password 'my-strong-password'

# Validate configuration (TOML, CIDRs, regexes, hashes, LDAP URLs, TACACS+/RadSec/Web TLS PEMs)
ACS_CORE_SECRET=s3cr3t ./blood-acs --config examples/blood-acs.toml --check

# Start the server (SIGHUP reloads config, SIGINT/SIGTERM shuts down cleanly)
ACS_CORE_SECRET=s3cr3t ./blood-acs --config examples/blood-acs.toml
```

## Container & Systemd Deployment

```sh
# Build container image (exposes 49/tcp, 300/tcp, 1812/udp, 1813/udp, 2083/tcp, 8080/tcp)
docker build -t blood-acs:v0.2.0 .

# Systemd installation
sudo install -m 0755 blood-acs /usr/local/bin/blood-acs
sudo install -m 0644 deploy/blood-acs.service /etc/systemd/system/blood-acs.service
sudo systemctl daemon-reload
sudo systemctl enable --now blood-acs
```

## Embedded Web UI Screenshots

The optional zero-build Web UI (`[web]` in TOML or `--web-bind`) is embedded directly inside the single `blood-acs` binary — zero Node/npm build step and zero external CDN assets.

### Dashboard & Live SSE Telemetry
![Dashboard & Live SSE Telemetry](docs/screenshots/dashboard.png)

### RBAC Policy Simulator
![RBAC Policy Simulator](docs/screenshots/policy-simulator.png)

### NAS Inventory & Live Hit Counters
![NAS Inventory](docs/screenshots/inventory.png)

### Audit & Accounting Explorer
![Audit & Accounting Explorer](docs/screenshots/audit.png)

### Live TOML Config Editor & Revision Rollback
![Configuration & Revisions](docs/screenshots/config-revisions.png)

## Workspace Layout

- `pkg/acs` (`acs`): Shared AAA engine, TACACS+ (`session`, `listener`) & RADIUS/RadSec (`radius`, `radius_listener`) protocol servers, VRF socket binding (`net.sockopt`), Prometheus telemetry, and unit, property, and live loopback TCP/UDP/TLS/LDAP tests.
- `pkg/web` (`acs.web`): Optional embedded Web UI, Prometheus `GET /metrics` endpoint, pure-Blood SQLite WAL store (`bsqlite`), signed session auth/CSRF/lockout, REST + SSE API (`pkg/http`), zero-build SPA assets, and full loopback HTTP/SQLite tests.
- `cmd/blood-acs` (`blood_acs`): CLI daemon binary (`--config`, `--check`, `--web-bind`, `--web-readonly`, `--hash-password`, `--version`).
- `examples/blood-acs.toml`: Complete ISP/enterprise example configuration.
- `Dockerfile` & `deploy/blood-acs.service`: Multi-stage Debian `bookworm` container build and hardened systemd unit.

## Development

```sh
blood check --frozen
blood lint --frozen
blood test --frozen
blood build --release --frozen blood_acs.main -o /tmp/blood-acs
```
