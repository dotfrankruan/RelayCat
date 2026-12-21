# 🏗️ Architecture

English | [简体中文](ARCHITECTURE.zh-CN.md)

[← Back to README](../README.md) · Related: [Building](BUILDING.md) · [CLI](CLI.md) · [Export](EXPORT.md) · [Operations](OPERATIONS.md) · [Security Policy](../SECURITY.md)

This document covers RelayCat's architecture, Vault design, SSH privilege model, remote execution protocol, proxy provisioning, SS2022 key/device model, Web Dashboard security, and security/threat model summary.

## Architecture

```text
┌──────────────────────────── Local machine (macOS / Linux) ───────────────────────────┐
│  relaycat single executable                                                           │
│                                                                                       │
│  ┌─────────────────┐  loopback HTTP   ┌────────────────────────────────────┐         │
│  │ Web Dashboard   │◄─── 127.0.0.1 ───►│ internal/server                    │         │
│  │ go:embed assets │                  │ Host/Origin/CSRF/CSP/rate-limit/   │         │
│  └─────────────────┘                  │ auto-lock                          │         │
│                                       └───────────────┬────────────────────┘         │
│                                                       │                               │
│  ┌──────────────┐  ┌───────────────┐  ┌──────────────▼─────────────┐                 │
│  │ Vault        │◄─┤ SQLite (WAL)  │  │ Provision / Tasks          │                 │
│  │ Argon2id +   │  │ ciphertext     │  │ deploy, rollback, rotate,  │                 │
│  │ XChaCha20    │  │ records only   │  │ revoke, compensate          │                 │
│  │ Key Slots    │  └───────────────┘  └──────────────┬─────────────┘                 │
│  └──────────────┘                                    │                               │
│                                      ┌───────────────▼────────────────────┐          │
│                                      │ Export (Mihomo/Surge/SIP002/SR)    │          │
│                                      └───────────────┬────────────────────┘          │
└──────────────────────────────────────────────────────┼───────────────────────────────┘
                                                       │ existing SSH service (only management transport)
                              ┌────────────────────────▼───────────────────────┐
                              │ Managed Linux server (systemd)                  │
                              │                                                │
                              │  sshd :22 (or existing custom port)            │
                              │   └─ relaycat account (password locked, only   │
                              │      this dedicated key allowed)               │
                              │       authorized_keys:                         │
                              │       restrict,command="/usr/local/libexec/    │
                              │         relaycat/relaycat-remote"              │
                              │       └─ sudo -n relaycat-helper (only sudo)   │
                              │           └─ /usr/local/libexec/relaycat/      │
                              │              relaycat-helper (root:root 0755)  │
                              │              · fixed allowed operations,       │
                              │                strict type validation          │
                              │              · pinned sing-box version         │
                              │                + SHA-256 verification          │
                              │              · AES-256-GCM encrypted config    │
                              │                backups                         │
                              │              · check → backup → atomic replace  │
                              │                → restart → E2E TCP/UDP verify  │
                              │                → automatic rollback on failure │
                              │                                                │
                              │  relaycat-sing-box.service (independent unit)  │
                              │   User=relaycat-sb, least-privilege sandbox    │
                              │   sing-box :18443 (TCP+UDP, SS2022 SIP023)     │
                              └────────────────────────────────────────────────┘
```

Code structure:

| Path | Responsibility |
| --- | --- |
| `cmd/relaycat` | CLI: `serve` / `version` / `doctor` / `backup` / `restore` / `export` |
| `cmd/relaycat-helper` | Remote root-owned restricted helper (statically cross-compiled and embedded in the main program) |
| `cmd/relaycat-remote` | Remote forced-command handler (unprivileged, forwards validated JSON to the helper) |
| `internal/crypto` | XChaCha20-Poly1305, Argon2id calibration, HKDF-SHA256; no custom cryptographic protocols |
| `internal/database` | Pure-Go SQLite (`modernc.org/sqlite`), versioned migrations, WAL/secure_delete |
| `internal/vault` | Master Key, Key Slots, Password / YubiKey / Secure Enclave / Recovery |
| `internal/ssh` | System SSH Agent, Host Key capture/pinned validation, ECDSA P-521 management key, forced command |
| `internal/bootstrap` | Statically audited bootstrap script templates, account/helper/sudoers/systemd bootstrap |
| `internal/protocol` | Structured JSON protocol among manager ↔ remote ↔ helper (operation allowlist) |
| `internal/remotehelper` | Helper implementation: system information, install, deploy, rollback, service operations, E2E verification, encrypted backups |
| `internal/singbox` | Pinned version `1.14.9` metadata/SHA-256, strict server configuration generation and validation, safe unpacking |
| `internal/ss2022` | Key length validation, `crypto/rand` generation, SIP023 usernames and composite passwords |
| `internal/provision` | Bootstrap, install, deploy, authorize, rotate, revoke, multi-server compensation transactions |
| `internal/tasks` | Persistent task queue, concurrency limit 2, failed/rolled-back states |
| `internal/export` | Mihomo YAML, Surge Profile, SIP002/SIP022 URI, Shadowrocket-compatible links |
| `internal/auth` | High-entropy sessions, CSRF Token, unlock rate limiting |
| `internal/server` | Loopback Dashboard HTTP API and all security middleware |
| `internal/audit` | Append-only, automatically redacted non-sensitive audit log |
| `internal/web/assets` | Standalone frontend directory (vanilla JS + CSS), embedded via `go:embed`, no external resources |
| `internal/artifacts` | Embedded Linux amd64/arm64 static helper/remote binaries (gzip) |

## Vault Design

### Envelope Encryption

- **Master Key**: a 256-bit random key generated by `crypto/rand`, kept only in process memory.
- **Key Slots**: each unlock method independently wraps the same Master Key and is stored in the `key_slots` table:
  - **Password Slot (complete implementation)**: Argon2id derives a 256-bit KEK (a fresh 16-byte salt is used for every new password/change), and `XChaCha20-Poly1305` wraps the Master Key. At startup `crypto/calibrate` measures device performance to select the time cost (memory 64 MiB, 4 lanes, time 2..10; the current development machine records time=10), and stores algorithm, time, memory, threads, key_len, and salt in the slot JSON for audit and cross-device unlock.
  - **YubiKey Slot**: uses HMAC-SHA1 challenge-response in YubiKey OTP slot 2 as a hardware PRF. A random 32-byte challenge is computed inside the YubiKey via `ykman otp calculate 2`, and the 160-bit response is expanded via HKDF-SHA256 into a KEK that wraps the Master Key. **RelayCat does not write to or modify YubiKey configuration**; users must pre-configure `ykman otp chalresp --generate --touch 2`. Runtime capability detection checks whether `ykman` and the device exist and explicitly displays the reason when missing.
  - **macOS Secure Enclave Slot (UserPresence)**: creates a non-exportable P-256 key inside the Secure Enclave (the non-persistent hardware key token `toid` is stored only in slot parameters and does not rely on keychain authorization/entitlement files), with access control `kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence`. During wrapping, ECDH is performed between an ephemeral software P-256 key and the Enclave public key, and HKDF-SHA256 derives the KEK that wraps the Master Key; **on every unlock**, the hardware key is recovered through `LAContext` (`kSecUseAuthenticationContext`, disabling the Touch ID reuse window) and `SecKeyCopyKeyExchangeResult` completes ECDH inside the Secure Enclave; the system requires **Touch ID or macOS login password** confirmation. Automated tests with interaction disabled can demonstrate that the hardware rejects silent operations (`User interaction required`). **It does not depend on or require storing the ECDSA P-521 SSH private key.** If the current Mac has no Secure Enclave or the login session is locked (for example `OSStatus -25308`), or the binary is not a macOS + CGO build, capability detection truthfully returns unavailable with the reason (the capability probe uses a one-time probe key without UserPresence and does not show a verification prompt).
  - **Recovery Slot (optional)**: generates a random 256-bit recovery code (`RC1-XXXX-…`), shown only once at registration; HKDF-SHA256 derives a KEK that wraps the Master Key.
- **Record encryption**: all entities (`server`, `ssh_key`, `device`, `credential`, `config_version`, `task`, `setting`) are encrypted with `XChaCha20-Poly1305` and stored in the `records` table. Every encryption uses a fresh 192-bit nonce generated by `crypto/rand`; ciphertext layout `version(1) || nonce(24) || ciphertext || tag(16)`.
- **AAD binding**: record AAD is `relaycat:record:v1:<record_type>:<record_id>`, slot wrapping AAD is `relaycat:vault:slot:v1:<slot_id>`, preventing cross-record/cross-type/cross-slot ciphertext substitution. Record IDs only allow `[A-Za-z0-9_.-]`, and types only `[a-z_]`.
- **Changing password**: re-derives the KEK and only rewraps the Master Key (same slot ID, new salt, new KDF parameters), **without re-encrypting business records**; tests assert the business record ciphertext bytes are exactly identical before and after the change. After the change, the current session rotates and all other sessions are invalidated.
- **Lock state**: `vault.Manager` is locked by default initially; `Lock()` zeroes the Master Key in memory and triggers callbacks to clear all Dashboard sessions and activity timers. All APIs check whether the Vault is unlocked before any business logic.
- **Idle auto-lock**: a background timer defaults to 15 minutes (configurable 60–86400 seconds) of inactivity; it is deferred while deployment tasks exist. Idle time is refreshed on every authenticated request and task state change. Manual locking while tasks are running returns 409, avoiding interruption of remote configuration transactions.
- **Memory wiping limitations**: after locking, RelayCat overwrites the key slices it holds, but the Go runtime/GC may already have copied keys to the heap, stack, or swap; it cannot guarantee the absence of remnants in physical memory; see [SECURITY.md](../SECURITY.md).

### Key Slot Management

- Supports adding/revoking/replacing unlock methods; **deleting the last valid Key Slot is forbidden** (returns `last_slot`).
- Slot listing returns only metadata (type, label, creation/last-used time, password slot KDF summary), never wrapped ciphertext or keys.
- Every unlock writes a usage record to `last_used_at`.

### Database

- Schema version is recorded jointly by `PRAGMA user_version` and `schema_migrations`; currently v3 (v1 core tables, v2 audit table, v3 indexes). Migrations are transactional, forward-only, and idempotent; opening a database newer than the current binary is refused.
- Pure-Go driver `modernc.org/sqlite`; a single connection avoids `SQLITE_BUSY`; enables `journal_mode=WAL`, `synchronous=FULL`, `secure_delete=ON`, `foreign_keys=ON`, `busy_timeout=5000`.
- The database file is pre-created as `0600` and the data directory as `0700`; WAL/SHM inherit owner-only permissions. WAL and backups contain only ciphertext records; audit events explicitly contain only non-sensitive fields and undergo defensive redaction.

## SSH Privilege Model and Initial Registration

### Initial Probe and Host Key Confirmation

1. `POST /api/servers/probe` validates address, port, and username, then authenticates using the system SSH Agent (only requests Agent signatures, does not read/export private keys, does not enable Agent Forwarding).
2. The probe connection captures the Host Key presented by the server (supports plain public keys and OpenSSH Host Certificates) and only runs a fixed read-only shell script to gather system information. At this point the Host Key is **not yet trusted**; no write requests are sent.
3. The frontend displays the Host Key type and SHA-256 fingerprint; the user must explicitly check confirmation and **re-paste the fingerprint**, while explicitly confirming sudo privileges. The server compares the fingerprint again. Probe results expire after 10 minutes, are single-use, and at most 32 are retained.
4. All subsequent management connections use pinned Host Key validation (never `InsecureIgnoreHostKey`); if the Host Key changes, the connection is immediately rejected with `HostKeyChangedError`, the task fails, audit logs `ssh.host_key_changed`, and the server record's `last_error` is used for UI hints.

### Per-Server Independent Management Key

- At registration, a separate **ECDSA P-521** key pair (OpenSSH PEM private key) is generated for that server; the private key is immediately encrypted and stored in the Vault's `ssh_key` record and never displayed in UI/logs/API lists.
- Only the single `authorized_keys` entry for that server is installed remotely:

```text
restrict,command="/usr/local/libexec/relaycat/relaycat-remote" ecdsa-sha2-nistp521 AAAA... relaycat@xxxxxxxx
```

`restrict` disables PTY, port forwarding, Agent forwarding, and X11 forwarding; `command=` forces all SSH sessions to execute only `relaycat-remote`.

### Bootstrap Script

The bootstrap script is a statically audited template in source that embeds only the verified ECDSA P-521 public key and base64-encoded helper/remote binaries, and concatenates no user input:

- Creates the system account `relaycat` (home `/var/lib/relaycat`, shell `/bin/sh`, password field locked with `usermod -L`) and the non-login service account `relaycat-sb` (`/usr/sbin/nologin`); if a same-named `relaycat` account not belonging to RelayCat is found without a RelayCat ownership marker, it refuses to continue.
- Creates `/usr/local/libexec/relaycat/{relaycat-remote,relaycat-helper}` (`root:root 0755`), `/etc/relaycat` (`root:relaycat-sb 0750`), `/etc/relaycat/sing-box` (`root:relaycat-sb 0750`), `/var/lib/relaycat` and `.ssh` (`relaycat:relaycat`), `/var/lib/relaycat/backups` (`root:root 0700`), and `/etc/relaycat/backup.key` (`root:root 0600`, 32 random bytes, created only if absent).
- Writes `/etc/sudoers.d/relaycat` (`root:root 0440`, validated with `visudo -cf` first):

```text
relaycat ALL=(root) NOPASSWD: /usr/local/libexec/relaycat/relaycat-helper
```

- Writes `relaycat-sing-box.service` and runs `systemctl daemon-reload`; the bootstrap script itself does not modify the SSH port, `sshd_config`, firewall, or any existing administrator accounts/keys. Allowing UFW during subsequent deployment configuration is handled by the root helper in `config.apply` (see below).

## Remote Execution Protocol and Restricted Helper

`relaycat-remote` (ordinary user `relaycat`) does only three things: validate the request envelope, forward it to `relaycat-helper` through the fixed sudo command, and return the JSON response as-is. It does not accept arbitrary shell commands.

Protocol version 1, request format `{"version":1,"op":"...","params":{...}}`, with operations limited to:

| Operation | Parameters | Description |
| --- | --- | --- |
| `system.info` | `{}` | Returns OS, architecture, kernel, systemd, service status, sing-box version, configuration summary, backup count, active services/firewall tools (modifies nothing, contains no secrets) |
| `singbox.install` | `{"version":"1.14.9"}` | Accepts the pinned version only; downloads the official archive, verifies SHA-256/size, safely unpacks, atomically installs, verifies `version`, enables the service |
| `config.apply` | `{"config":{...},"version_id":"<16 hex>"}` | Strictly validates the RelayCat SS2022 server configuration; check → UFW allow (if active) → encrypted backup → atomic replacement → restart → E2E verification → automatic rollback on failure |
| `config.rollback` | `{"backup_id":"<16 hex>"}` | Restores configuration from an AES-256-GCM encrypted backup and runs the same verification/failure-rollback flow |
| `backups.list` | `{}` | Lists encrypted backup ID, time, and size |
| `service.status/start/stop/restart` | `{}` | Only operates on `relaycat-sing-box.service` (start/restart require a deployed configuration) |

Security constraints:

- All requests are always strictly JSON-decoded (`DisallowUnknownFields`, single document, maximum 1 MiB), and each operation additionally strictly validates types, ID regex, and the version allowlist.
- No operation accepts path, URL, command, or shell string parameters; all file locations are fixed.
- Server configuration allows only one `shadowsocks` inbound, tag must be `relaycat-ss`, listen must be `::`, port 1024–65535 (80/443 not allowed), only the two SS2022 AES methods, PSK strictly matching standard Base64 and length, username strictly `[a-z][a-z0-9_]{2,31}`, at most 256 users, duplicate usernames/PSKs/reused server PSK all rejected, outbound only allows a single `direct`, and unknown fields and extra inbounds are always rejected.
- Output from `sing-box check` or external commands has all PSKs replaced and is truncated before return; error responses contain no keys.
- The helper is root-owned and not modifiable by `relaycat`; `relaycat-sb` is a separate unprivileged service account; even if the proxy process is compromised, it cannot read `/etc/relaycat/backup.key`, cannot modify the helper, and cannot sudo.
- The remote helper enforces validation of `/etc/relaycat/relaycat-owned.json` (`managed_by=relaycat`, `schema=1`) before performing any write/service operations.

## Proxy Provisioning

### Installation

- Accepts only the pinned official release archive: `https://github.com/SagerNet/sing-box/releases/download/v1.14.9/...`; after verifying the pinned SHA-256 and size, uses `archive/tar` + `compress/gzip` to safely extract **exactly one** regular file named `sing-box` (rejecting symlinks, hard links, path traversal, absolute paths, multiple files, and oversized files).
- Installs to the RelayCat dedicated path `/usr/local/libexec/relaycat/sing-box` (`root:root 0755`) and does not touch `/usr/bin/sing-box` or sing-box used by other services.
- After installation, runs `sing-box version` to verify version `1.14.9`, then enables the service. Repeated execution is idempotent (returns `already_installed: true` if already installed).

### Idempotent Deployment Flow (`config.apply`)

1. Strictly validate the candidate configuration object and canonicalize the JSON.
2. Write the candidate to a `0600` temporary file and run `sing-box check -c <candidate>`; on failure the current configuration is untouched and `config_check_failed` is returned.
3. **UFW firewall handling**: the helper locates the `ufw` command and runs read-only `ufw status`. If `Status: active` is detected, it runs only `ufw allow <port>/tcp` and `ufw allow <port>/udp` for the candidate configuration's proxy port (idempotent, no shell concatenation, only TCP/UDP port families), then continues deployment; `ApplyResult` returns `firewall_status` (`ufw-allowed` / `ufw-inactive` / `no-ufw`) and `firewall_note`. If UFW is not active, no firewall rules are modified and it notes manual allowance before enabling; if the helper does not find ufw, it records `no-ufw`. If `ufw status` or `ufw allow` fails, it returns `firewall_failed` and **does not modify the current configuration/service/backups**. RelayCat does not run `ufw enable/disable/reset`, and does not modify SSH rules or other existing rules; cloud security groups, firewalld/nftables/iptables custom rules still need to be handled by the user.
4. Read the current effective configuration and strictly validate it; encrypt a backup with the root-only AES-256-GCM key to `/var/lib/relaycat/backups/backup-<id>.rcb` (AAD binds the backup ID, `0600`), retaining at most 10 (oldest automatically cleaned up).
5. Atomically replace `/etc/relaycat/sing-box/config.json` as `root:relaycat-sb 0640` (same-directory temporary file `fsync` + `rename` + directory `fsync`).
6. `systemctl restart relaycat-sing-box.service`, wait for active, then wait for the local listening port to be ready.
7. **Proxy connectivity verification**: when active users exist in the configuration, the helper writes a temporary sing-box client configuration (`0600`) under `/run/relaycat-verify-*` (`0700`), starts a local temporary SOCKS client, authenticates through the running server's SS2022 inbound, and performs a real TCP echo and a SOCKS5 UDP Associate echo test in sequence; afterward it terminates the processes and removes the temporary directory. With no users, only service status and listening port are verified.
8. If any step (restart, listening, TCP/UDP verification) fails:
   - A previous version exists: atomically restore the previous configuration → restart → re-verify; returns `apply_failed_rolled_back`, `rolled_back=true`, `previous_restored=true`.
   - First deployment: stop the service, remove the failed configuration, and return `apply_failed_no_previous`.
   - Rollback itself fails: return `apply_failed_rollback_failed` with a clear error message.
9. Only after the remote side returns deployment and verification success does the Provision Service write to the Vault (new configuration version, key rotation, authorization state, etc.).

> Note: the current helper's E2E verification uses the first active SIP023 user in configuration order to verify TCP and UDP; independent connectivity of other users is covered by actual client acceptance. `sing-box check` and strict schema validation cover all user keys.

### Pre-First-Deployment Checks

The probe stage checks the operating system, CPU architecture (amd64/arm64 only), systemd, sudo availability, free disk (bootstrap requires ≥50 MiB), tools (base64/gzip/systemctl/visudo, etc.), TCP/UDP listening ports, and existing RelayCat paths. The system information interface also detects common active services (nginx/caddy/apache/haproxy/bind/named/dnsmasq/coredns/unbound/sing-box/xray/v2ray/tailscaled/docker/ssh, etc.) and names of installed firewall tools, but **RelayCat does not modify existing Nginx/SSH/DNS configurations, does not enable/disable/reset firewalls, does not change the SSH port, and does not automatically occupy 80/443; it only appends TCP/UDP allow rules for RelayCat's proxy port to an active UFW during proxy deployment**.

### systemd Unit

`relaycat-sing-box.service` uses `User=relaycat-sb`, `Group=relaycat-sb`, and enables `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectSystem=strict`, `ProtectHome`, `ProtectKernelTunables/Modules`, `ProtectControlGroups`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`, `RestrictNamespaces`, `LockPersonality`, `MemoryDenyWriteExecute`, an empty `CapabilityBoundingSet`, `SystemCallFilter=@system-service`, `RestrictSUIDSGID`, `RemoveIPC`, `LimitNOFILE=65535`, `Restart=on-failure`, `RestartSec=3s`. `WantedBy=multi-user.target`; it recovers automatically after reboot.

## SS2022 Keys and Device Model

- Supported methods and strict key lengths: `2022-blake3-aes-128-gcm` = **16 bytes**; `2022-blake3-aes-256-gcm` = **32 bytes**. All are generated by `crypto/rand` using standard padded Base64; validation uses strict canonical decoding, rejecting URL-safe, truncated, whitespace-padded, or wrong-length values.
- Entity relationships:
  - `Device`: name, type (laptop/phone/tablet/router/desktop/other), notes, state (`active` / `disabled` / `revoked`).
  - `Credential`: independent authorization for device × server, containing a unique SIP023 username (`d<first 5 chars of device>_<first 6 chars of credential>`) and independent user PSK (same length as server PSK, and never equal to the server PSK or other user PSKs). Client password is `serverPSK:userPSK` (SIP023).
  - `Server`: stores server PSK, method, port, public key, Host Key fingerprint, configuration version, etc.; the entire record is encrypted.
  - `ConfigVersion`: encrypted snapshot after a successful deployment (server PSK and effective user list); history listing returns only redacted views such as user count, verification flag, and backup ID.
- State semantics: a credential enters the running configuration only when `Credential.State=active` and its device is `active`. Disabling a device removes its users from all related server configurations and verifies; credentials are retained but unusable; re-enabling redeploys; revoking a device irreversibly revokes all credentials.
- Failure safety:
  - Authorizing a new device: first saved as a `pending` record, changed to `active` after deployment verification succeeds; on failure the pending record is deleted, leaving no half-finished state.
  - Rotating a device key: only generates and deploys a new PSK for the target user; on failure the helper automatically rolls back and the Vault keeps the old PSK. On success, old exported configurations become invalid.
  - Rotating a server key: generates a new server PSK and new PSKs for all non-revoked users in the same candidate configuration; only writes back to the Vault all at once after overall deployment verification succeeds; on failure all keep old values.
  - Revoking a credential/disabling/revoking a device: commits local state only after remote deployment verification succeeds; across multiple servers, if a later server fails, compensating deployments restore the old configuration on already-succeeded servers. If compensation itself fails, a clear error is returned prompting immediate inspection.

## Web Dashboard Security

- Binds only to loopback by default and exclusively (`127.0.0.1:8787`, `::1`, or `localhost`); non-loopback addresses such as `--listen 0.0.0.0:…` are rejected before startup.
- **Host validation**: all requests (including static assets) require `Host` to exactly match the loopback host + actual listening port allowlist, defending against DNS rebinding.
- **Origin validation**: all non-GET/HEAD/OPTIONS requests (including setup/unlock) must include `Origin` with scheme `http` and a host exactly in the allowlist; rejects `Origin: null`, missing, cross-site, and Origin with path/userinfo; `Sec-Fetch-Site: cross-site` is rejected directly with 403; CORS preflight is not supported (OPTIONS returns 405, with no `Access-Control-Allow-Origin`).
- **CSRF**: each session has an independent 256-bit CSRF Token that must be submitted via the `X-CSRF-Token` header, compared in constant time; only GET/HEAD are exempt.
- **Session**: after login/unlock, a 256-bit random token is issued and stored only as a SHA-256 hash in memory; cookie name `relaycat_session`, `HttpOnly`, `SameSite=Strict`, `Path=/`, absolute validity 12 hours; `Secure` is set only on TLS requests (default local HTTP loopback).
- **Vault lock gate**: all protected APIs first return `423 vault_locked` when the Vault is locked, independent of whether the frontend hides buttons; locking immediately clears the session table and activity times.
- **Unlock rate limiting**: password/hardware/recovery-code unlock share a rate limiter; after every 5 failures it locks for 30 seconds, then doubles on each subsequent trigger up to 5 minutes; a successful unlock resets it. During lockout it returns `429` with `Retry-After`.
- **Security response headers**: strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, COOP/CORP; all APIs use `Cache-Control: no-store`.
- **Input and request limits**: strict JSON decoding (rejects unknown fields/trailing data), enforced `Content-Type: application/json`, per-route body limits (auth 8 KiB, general 32/128 KiB, export/batch export 256 KiB, 413 when exceeded), HTTP Server sets `ReadHeaderTimeout 5s`, `ReadTimeout 30s`, `WriteTimeout 65s`, `IdleTimeout 90s`, `MaxHeaderBytes 16 KiB`. All remote operations have independent context timeouts; task queue concurrency limit 2, per-task timeout 8 minutes; panics are recovered and logged as structured logs.
- **XSS protection**: the frontend is vanilla JS and does not use `innerHTML`, `eval`, or `new Function`; all dynamic text is written via `textContent`/DOM APIs; it references no external scripts, fonts, CDN, analytics, or images; CSP forbids inline scripts/styles.
- **Secret display**: API lists and details do not return SSH private keys, PSKs, or Server PSK; PSKs are returned only in confirmed export responses; recovery codes are returned only once in the registration response; one-time secret dialogs clear DOM text when closed; the frontend does not use `localStorage`/`sessionStorage`, and the CSRF Token is kept only in JS memory.
- **Static assets**: embedded via `go:embed`, explicitly allowing only `/`, `/assets/app.js`, and `/assets/styles.css`; everything else returns 404.

## Security Model and Threat Model

### Trust Boundaries

- **Trusted**: local operating system and current user session, Vault password/hardware token, initial keys loaded in the system SSH Agent, local browser. The test server is explicitly authorized by the user.
- **Protected**: SSH private keys, server PSKs, device user PSKs, server/topology metadata in the Vault database and backups; proxy configurations and backups on remote servers; management API.
- **Not defended by RelayCat**: attackers with local administrator/root privileges or able to ptrace the process, compromised remote server root, compromised client devices, browser extensions, OS/compiler/dependency supply chain, physical memory/swap forensics.

See [SECURITY.md](../SECURITY.md) for the full description and vulnerability reporting method.
