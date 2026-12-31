# blood-acs

A clean-room, memory-safe **Access Control Server (AAA)** written in [Blood](https://github.com/anomalyco/blood), built on [`z23/blood-net@v0.9.1`](https://github.com/z23/blood-net) (`net.tacacs`, `net.ldap`, `net.syslog`).

Ships full **RFC 8907 (TACACS+)** and **RFC 9887 (TACACS+ over TLS 1.3)** support with native LDAPv3 / Active Directory integration today, with shared identity, RBAC policy, CIDR client matching, password hashing, and audit layers structured to add **RADIUS / RadSec** (`net.radius`) alongside TACACS+.

Zero C source files. Zero `std.Unsafe`. Linear socket/TLS handles, bounded worker pools, ReDoS-proof command regexes, and deterministic offline & loopback test suites.

## Features

- **TACACS+ Protocol (RFC 8907 & RFC 9887)**
  - **RFC 8907 over TCP (port 49)**: MD5 pseudo-pad obfuscation with secret wiping, `SINGLE_CONNECT` persistent connection multiplexing, strict odd/even `seq_no` validation.
  - **RFC 9887 over TLS 1.3 (port 300)**: backend-agnostic `tls.Tls` capability in `pkg/acs` & `pkg/web` (zero FFI), wired to Blood's `tls.awslc` AWS-LC TLS 1.3 backend in `cmd/blood-acs`, loading PEM cert chains & keys and strictly enforcing `FLAG_UNENCRYPTED` over TLS (forbidding legacy MD5 obfuscation per RFC 9887 §3.3).
  - **Authentication**: ASCII multi-round Login (prompts, banners, abort handling, attempt limits), PAP, CHAP (MD5), MS-CHAPv1, MS-CHAPv2, `Enable`, and RFC 8907 §5.4.2.7 `ChangePass` (`GetData` for old password, `GetPass` for new password; executes RFC 3062 or AD `unicodePwd` change).
  - **Authorization (RBAC)**: Policy groups with cycle-checked inheritance, service authorization (`shell`, `junos-exec`, `ppp`, etc.) with RFC 8907 §6.2 mandatory (`=`) / optional (`*`) AV-pair reconciliation (`PassAdd` / `PassRepl`), and per-command + argument matching compiled eagerly with Blood's linear-time `pkg/regex`.
  - **Access controls**: Longest-prefix IPv4/IPv6 CIDR NAS client matching (with `::ffff:a.b.c.d` unwrapping), per-user and per-group source CIDR ACLs, client-group ACLs, UTC day/time windows, account expiry/disabled enforcement, and brute-force failure delay.
- **Native LDAPv3 / Active Directory Backend (`net.ldap`)**
  - Multi-DC URL failover with both FQDN DNS resolution (`std.sys.Dns`) and IP literals, supporting plaintext, StartTLS, and LDAPS (TLS 1.3).
  - RFC 4515 filter-injection escaping, `memberOf` + AD nested group resolution (`1.2.840.113556.1.4.1941`) + POSIX group filters.
  - AD `userAccountControl` & bind diagnostic sub-codes (`532`/`533`/`773`/`775`), RFC 3062 & AD `unicodePwd` password change, and bounded TTL `GroupCache`.
- **Local Password Security & Secrets**
  - PHC **Argon2id** (`$argon2id$v=19$...`), **PBKDF2-HMAC-SHA256** (`$pbkdf2-sha256$...`), salted SHA-256, plus explicit `clear:` opt-in for legacy CHAP/MS-CHAPv1/v2.
  - `${ENV_VAR}` interpolation keeps shared secrets and bind passwords out of config files.
- **Accounting & Audit Logging**
  - Structured JSONL append log (`std.json.Writer`) and **RFC 5424 Syslog** (`[tacacs@32473 ...]`) over UDP or RFC 6587 TCP (`net.syslog`).
- **Optional Zero-Build Embedded Web UI (`[web]`)**
  - Opt-in single-binary Network Ops console served directly by `blood-acs` over pure-Blood HTTP/1.1 + optional TLS 1.3 (`pkg/http`, `pkg/tls`) — zero Node/npm build step, zero external CDN dependencies, zero overhead when disabled.
  - Pure-Blood SQLite 3 WAL store (`pkg/bsqlite`) for filterable audit/accounting history + CSV export, versioned TOML config revisions + one-click rollback, and NAS inventory metadata (`vendor`, `site`, `notes`, live hit counts).
  - Live Server-Sent Events (`EventSource` via `http.SseHub`) audit stream, NAS Inventory CRUD, Local Users with server-side Argon2id/PBKDF2 hashing, LDAP/AD config + live RootDSE/bind/user-lookup probe tester, RBAC Policy Group editor + interactive **Policy Simulator** (dry-run `acs.authorize_request`), and TOML Editor with Validate / Diff / Hot-Reload.
  - Security: `HttpOnly; SameSite=Strict` keyed-BLAKE3 signed session cookies, constant-time `X-CSRF-Token` validation, strict CSP/frame headers, `admin` vs `auditor` roles, brute-force login lockout, and `--web-readonly` GitOps mode.
- **Daemon Lifecycle**
  - Bounded `std.sync.Channel` worker pool per listener, `SIGHUP` live configuration reload (atomically swaps validated config & flushes LDAP cache; retains previous valid config on error), and `SIGINT`/`SIGTERM` graceful draining.

> **Security notice:** Blood's `std.crypto` (Argon2id, PBKDF2, SHA-256, MD5), `pkg/tls`, and `pkg/tls/awslc` bindings are early pre-alpha and unaudited. Treat this daemon accordingly until upstream crypto and TLS audits complete.

## Quick Start

```sh
# Build the daemon binary
blood build blood_acs.main -o blood-acs

# Generate an Argon2id password hash for local break-glass users
./blood-acs --hash-password 'my-strong-password'

# Validate configuration (TOML, CIDRs, regexes, hashes, LDAP URLs, TLS PEMs)
ACS_CORE_SECRET=s3cr3t ./blood-acs --config examples/blood-acs.toml --check

# Start the server (SIGHUP reloads config, SIGINT/SIGTERM shuts down cleanly)
ACS_CORE_SECRET=s3cr3t ./blood-acs --config examples/blood-acs.toml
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

- `pkg/acs` (`acs`): Shared AAA engine & TACACS+ protocol library (`types`, `cidr`, `password`, `config`, `config_render`, `policy`, `auth`, `audit`, `session`, `listener`) plus unit, property, and live TCP/TLS/LDAP loopback tests.
- `pkg/web` (`acs.web`): Optional embedded Web UI, pure-Blood SQLite WAL store (`bsqlite`), signed session auth/CSRF/lockout, REST + SSE API (`pkg/http`), zero-build SPA assets, and full loopback HTTP/SQLite tests.
- `cmd/blood-acs` (`blood_acs`): CLI daemon binary (`--config`, `--check`, `--web-bind`, `--web-readonly`, `--hash-password`, `--version`).
- `examples/blood-acs.toml`: Complete ISP/enterprise example configuration.

## Development

```sh
blood check
blood lint
blood test
blood build blood_acs.main -o /tmp/blood-acs
```
