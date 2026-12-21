# RelayCat

English | [简体中文](README.zh-CN.md)

**RelayCat** is an open-source, local-first proxy server management tool by **FRANDUSTRY LIMITED**, aimed at individuals and small teams. It uses a single local executable to manage multiple Linux servers accessed through their existing OpenSSH service, and deploys [sing-box](https://github.com/SagerNet/sing-box) + **Shadowsocks 2022 (SIP022 / SIP023 multi-user)** remotely.

- Does not depend on any FRANDUSTRY cloud service; no cloud accounts, no telemetry, no external CDN.
- Does not add public management ports: the only remote management channel is the server's existing SSH service.
- Agentless: no RelayCat daemon runs remotely, only a restricted forced-command handler and a root-owned restricted helper.
- After the management app is closed or the local machine is shut down, the remote sing-box proxy service continues to run independently under systemd.
- The Vault is locked by default on every start; all sensitive records are stored in local SQLite using Envelope Encryption.

> Current version (Phase 1–5) only supports `2022-blake3-aes-128-gcm` and `2022-blake3-aes-256-gcm`, TCP + UDP relay, SIP023 multi-user. No other proxy protocols are introduced.

---

## Table of Contents

- [Architecture](#architecture)
- [Supported Platforms](#supported-platforms)
- [Build Instructions](#build-instructions)
- [Quick Start](#quick-start)
- [CLI](#cli)
- [Vault Design](#vault-design)
- [SSH Privilege Model and Initial Registration](#ssh-privilege-model-and-initial-registration)
- [Remote Execution Protocol and Restricted Helper](#remote-execution-protocol-and-restricted-helper)
- [Proxy Provisioning](#proxy-provisioning)
- [SS2022 Keys and Device Model](#ss2022-keys-and-device-model)
- [Client Configuration Export](#client-configuration-export)
- [Web Dashboard Security](#web-dashboard-security)
- [Security Model and Threat Model](#security-model-and-threat-model)
- [Backup and Restore](#backup-and-restore)
- [Service Deployment and Uninstall](#service-deployment-and-uninstall)
- [Testing](#testing)
- [Known Limitations](#known-limitations)
- [Acceptance Record](#acceptance-record)

---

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

---

## Supported Platforms

| Role | Platform | Notes |
| --- | --- | --- |
| Management client | macOS arm64 | Primary platform; Secure Enclave Slot is available when CGO is enabled (the default), requiring a logged-in, unlocked local graphical session; each unlock requires Touch ID or system login password confirmation |
| Management client | Linux amd64 / arm64 | Pure-Go static build (`CGO_ENABLED=0`); Secure Enclave is shown as unavailable with the reason |
| Managed server | Linux amd64 / arm64 + systemd + OpenSSH | Primarily supports modern systemd distributions such as Debian/Ubuntu; requires `base64`, `gzip`, `systemctl`, `visudo`, `sudo`, `useradd`, `groupadd` |

Phase 1 does not manage OpenWrt, containers without systemd, or non-Linux servers.

---

## Build Instructions

Requires Go 1.26+ (Go 1.27 used in development), `make`, and `gzip`. Cross-compiling the Linux helper does not require CGO.

```bash
make artifacts   # regenerate internal/artifacts/bin/linux_{amd64,arm64}/relaycat-{helper,remote}.gz
make build       # build bin/relaycat (current platform; CGO is used on macOS for Secure Enclave)
make build-linux # build bin/relaycat-linux-amd64 and bin/relaycat-linux-arm64 (CGO_ENABLED=0)
make test        # go test ./...
make race        # go test -race ./...
make vet         # go vet ./...
make fuzz        # run each Fuzz target for 10 seconds
```

`bin/relaycat` embeds frontend assets and helper/remote binaries for Linux amd64/arm64. The `sing-box` version is pinned in source to **v1.14.9**, and the corresponding official release package SHA-256 is pinned in `internal/singbox/release.go`:

| Architecture | Official release package | SHA-256 |
| --- | --- | --- |
| linux/amd64 | `sing-box-1.14.9-linux-amd64.tar.gz` | `24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33` |
| linux/arm64 | `sing-box-1.14.9-linux-arm64.tar.gz` | `4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505` |

The upstream release has no separate signature or checksum asset for this version, so RelayCat pins manually reviewed and computed digests in the source; installation only accepts official GitHub Release archives that exactly match the pinned version, size, and SHA-256, and safely extracts the single `sing-box` executable. It does not run `curl | sh` and does not overwrite sing-box at any other path.

---

## Quick Start

```bash
./bin/relaycat doctor            # optional: check platform, embedded artifacts, SSH Agent, data directory, and Vault
./bin/relaycat serve             # defaults to http://127.0.0.1:8787 , data directory ~/.relaycat
```

1. Open `http://127.0.0.1:8787/` in a browser. The first launch asks you to set an emergency password of **at least 12 characters**; the same page detects and allows **simultaneously checking Secure Enclave registration (checked by default if available) and/or YubiKey** (requires touch, with HMAC-SHA1 challenge-response configured in OTP slot 2). After creation it automatically unlocks once; subsequent starts are locked by default. After registering a hardware slot, the password slot can be removed in "Security Settings" to keep only hardware unlock (at least one valid slot must always remain).
2. In "Servers → Add Server", enter the server address, SSH port, and username. RelayCat performs initial authentication through the system SSH Agent (`SSH_AUTH_SOCK`) and displays the **Host Key fingerprint**, system, architecture, sudo, systemd, disk, tools, and listening ports advertised by the server. If the Agent has no initial key loaded, run `ssh-add <key>` first.
3. Verify the Host Key fingerprint through an independent trusted channel, re-paste the fingerprint to confirm, and explicitly check to allow sudo bootstrap; choose the server name, SS2022 method (default AES-128-GCM), and proxy port (by default selects a free port starting from `18443`, requires `≥1024`, does not use 80/443). After submission, a task is created and bootstrapped asynchronously.
4. After bootstrap completes, click "Install sing-box" on the server card to download/verify/install the pinned version and deploy for the first time. Server cards and detail pages support "Rename" (supports Unicode names such as Chinese and flag emoji; only modifies the local display/export name and does not trigger remote deployment).
5. Add devices in "Devices" (such as MacBook, iPhone, iPad, OpenWrt Router), then "Authorize Server". Each device receives an independent SIP023 username and independent SS2022 user PSK on each server; they are written to the Vault only after deployment and verification succeed.
6. In "Configuration Export", select single-device export or batch export (multiple devices/existing nodes merged into the same configuration file), optionally check "Output override configuration" to generate a `[YAML]` incremental patch, select nodes and optional entry policy, enter `EXPORT` for second confirmation, and export. The page does not display any plaintext PSK or SSH private key by default.
6.1 Existing external nodes can be manually added on the "Existing Nodes" page; they are marked "unmanaged", and RelayCat only encrypts and saves their credentials and writes them into configurations normally during export.
7. Test key rotation and independent revocation: the "Proxy Credentials" page can rotate device keys or revoke a single credential; the server detail page can rotate the server key (simultaneously rotating all non-revoked user keys) or start/stop the service; the "Devices" page can disable/enable/revoke devices.
8. The Dashboard is bilingual (**English / 简体中文**). It selects the initial language from `?lang=en` / `?lang=zh` or the browser language (English fallback), and provides a language switcher on the lock/setup screens and in the top bar. English documentation is the default; Chinese editions are kept as `*.zh-CN.md`.

`serve` only accepts loopback listen addresses (`127.0.0.1`, `::1`, `localhost`); passing `0.0.0.0` or other addresses is rejected.

---

## CLI

```text
relaycat serve   [--listen 127.0.0.1:8787] [--data-dir DIR]
relaycat version
relaycat doctor  [--data-dir DIR]
relaycat backup  [--data-dir DIR] [--out FILE] [--force]
relaycat restore [--data-dir DIR] --in FILE [--force]
relaycat export  [--data-dir DIR] --device NAME_OR_ID [--format mihomo|surge|sip002|shadowrocket]
                 [--servers ID,ID] [--existing ID_OR_NAME,...] [--out FILE] [--force]
                 [--transit-name NAME] [--transit-mode include_all|selected]
                 [--transit-landing ID,ID] [--transit-entry ID,ID | --entry landing=entry]
                 [--output-override] [--override-group Proxies]
```

- `doctor` does not modify the Vault or print secrets; it checks data directory/database permissions, schema, SQLite integrity, Vault slots, embedded artifacts, and runtime hardware unlock capability.
- `backup` uses SQLite `VACUUM INTO` to produce a consistent snapshot; the output file mode is fixed at `0600` and existing files are not overwritten by default. Backups contain only encrypted records, without plaintext credentials, Vault passwords, or the Master Key.
- `restore` first validates the backup read-only (SQLite integrity, schema version, core tables) and refuses to overwrite an existing database by default; `--force` preserves the old database and its `-wal`/`-shm` as `.pre-restore-<timestamp>` before atomic replacement. When `serve` holds the exclusive data directory lock, `restore` refuses to run; stop the service first.
- `export` reads the Vault password hidden in the terminal, requires typing `EXPORT` for second confirmation, writes only to a file, and does not print plaintext to stdout; the target file defaults to `0600`, refuses to overwrite existing files by default, and refuses to export disabled/revoked devices or unauthorized servers.
- `export`'s `--transit-name` / `--transit-mode` / `--transit-landing` / `--transit-entry` generate a unified entry policy group; the legacy `--entry landing=entry` is retained as a `selected` mode shorthand (multiple landing nodes share the same entry candidate set); formats that do not support chained proxies, such as SIP002 / Shadowrocket, emit a warning and ignore the entry policy.
- `export --existing` writes manually added existing/external nodes together with managed nodes into YAML/conf/URI; `--output-override` (Mihomo YAML only) outputs a `[YAML]` incremental override patch, and `--override-group` specifies the target primary policy group name (default `Proxies`).

---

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
- **Memory wiping limitations**: after locking, RelayCat overwrites the key slices it holds, but the Go runtime/GC may already have copied keys to the heap, stack, or swap; it cannot guarantee the absence of remnants in physical memory; see [SECURITY.md](SECURITY.md).

### Key Slot Management

- Supports adding/revoking/replacing unlock methods; **deleting the last valid Key Slot is forbidden** (returns `last_slot`).
- Slot listing returns only metadata (type, label, creation/last-used time, password slot KDF summary), never wrapped ciphertext or keys.
- Every unlock writes a usage record to `last_used_at`.

### Database

- Schema version is recorded jointly by `PRAGMA user_version` and `schema_migrations`; currently v3 (v1 core tables, v2 audit table, v3 indexes). Migrations are transactional, forward-only, and idempotent; opening a database newer than the current binary is refused.
- Pure-Go driver `modernc.org/sqlite`; a single connection avoids `SQLITE_BUSY`; enables `journal_mode=WAL`, `synchronous=FULL`, `secure_delete=ON`, `foreign_keys=ON`, `busy_timeout=5000`.
- The database file is pre-created as `0600` and the data directory as `0700`; WAL/SHM inherit owner-only permissions. WAL and backups contain only ciphertext records; audit events explicitly contain only non-sensitive fields and undergo defensive redaction.

---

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

---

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

---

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

---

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

---

## Client Configuration Export

All exports are generated locally and scoped to a device (must specify `device_id` and at least one authorized server ID), supporting:

| Format | Content | Entry chain support |
| --- | --- | --- |
| **Mihomo YAML** | Complete configuration: `mixed-port: 7890`, `allow-lan: false`, `mode: rule`, `dns` (`enable: true`, `ipv6: true`, `enhanced-mode: fake-ip`, `fake-ip-range: 198.18.0.1/16`, auto-generated `fake-ip-filter`, `default-nameserver` / `nameserver` / `proxy-server-nameserver`), SS nodes (`udp: true`, auto-detected `ip-version`, `serverPSK:userPSK` or existing node password), entry policy group, `dialer-proxy`, `proxy-groups: RelayCat`, `MATCH,RelayCat`; when "Output override configuration" is checked, changes to a `[YAML]` incremental patch | ✅ Generates `dialer-proxy` pointing to the entry policy group for landing nodes; override mode automatically generates per-node Transit groups |
| **Surge Profile** | `[General]`, `[Proxy]` (`ss, host, port, encrypt-method=…, password="server:user", udp-relay=true`), `underlying-proxy`, `[Proxy Group]` (entry policy group + `RelayCat`), `[Rule] FINAL,RelayCat` | ✅ Generates `underlying-proxy` pointing to the entry policy group for landing nodes |
| **SIP002 / SIP022 URI** | One line per node; 2022 methods strictly use percent-encoded plaintext `method:serverPSK:userPSK` userinfo (no Base64URL), IPv6 addresses are bracketed, tags are percent-encoded | ❌ Link format cannot express it; returns an explicit compatibility warning |
| **Shadowrocket-compatible links** | One line per node, using URL-safe Base64 userinfo (`base64url(method:serverPSK:userPSK)`), working around some Shadowrocket versions incorrectly parsing `%2B`/`%2F`/`%3D` as literals | ❌ Returns a compatibility warning advising verification after import |

- **Mihomo DNS / fake-ip-filter**: `fake-ip-filter` automatically includes each node's domain host in this export (`PublicHost` preferred, otherwise `Host`), deduplicated and skipping IP literals (including IPv6), plus local filter entries such as `localhost`, `*.lan`, `*.local`, `+.local`, `+.msftconnecttest.com`, `+.msftncsi.com`, preventing proxy server domains from being taken over by fake-IP and causing connection loopback/TUN loops.
- **`ip-version` auto-detection**: each Mihomo node outputs `ip-version`. IPv4 literals output `ipv4` and IPv6 literals output `ipv6`; domains resolve A/AAAA records through the local system DNS, outputting `dual` for dual-stack (both IPv4/IPv6), `ipv4`/`ipv6` for IPv4-only/IPv6-only, and falling back to `dual` on resolution failure, returned fake-IP (`198.18.0.0/15` / `fdfe:dcba:9876::/48`), or unknown. Tests can inject a deterministic resolver.
- **Unified entry policy group**: the export UI can enable and configure the policy group name (default `RelayCat Transit`), landing nodes, and mode. `include_all` uses Cathrix style: generates a standalone `select` group, `include-all: true`, excludes landing nodes with an anchored regex `exclude-filter`, and `proxies: ["DIRECT"]`; `selected` mode explicitly lists the selected entry candidate nodes in the group and appends `DIRECT`. Landing nodes set `dialer-proxy` (Mihomo) or `underlying-proxy` (Surge) to point to this group; the server validates that the name is valid/not reserved/does not conflict with nodes or the primary group, that landing and entry nodes are within this export scope, and that entry and landing nodes do not overlap and cannot form a cycle. One export generates only one shared policy group; if different landing nodes need different entries, export them separately.
- **Existing nodes (unmanaged)**: added the "Existing Nodes" page and `/api/existing-nodes` API (`GET` / `POST` / `DELETE`) to manually enter an external Shadowsocks node's name (≤48 characters), address, port, encryption method, and password. Records are saved in encrypted Vault records; list/responses only return `{managed:false, unmanaged:true}` and address/method, never the password; audit does not record the password. Supports SS2022 `serverPSK:userPSK` or a single Base64 key, as well as common classic SS encryption methods (such as `aes-256-gcm`, `chacha20-ietf-poly1305`). These nodes cannot be deployed, rotated, or revoked, but appear as ordinary nodes in Mihomo YAML / Surge / SIP002 / Shadowrocket exports, and can be landing/entry candidate IDs for entry policy.
- **Output override configuration**: after checking "Output override configuration" in export options (Mihomo YAML only; API fields `output_override: true`, `override_group` default `Proxies`), outputs an incremental patch starting with `[YAML]`:
  - `proxies+`: appends all exported nodes, including `ip-version` and `dialer-proxy: "<node name> Transit"`;
  - `proxy-groups+`: generates an independent `select` group for each node (`include-all: true`, `exclude-filter` excludes itself, `proxies: ["DIRECT"]`);
  - `proxy-groups*`: `where.name` is the user-supplied target primary policy group name (default `Proxies`), and `set.+proxies` appends all node names;
  - `dns.fake-ip-filter+`: appends all node domains (skipping IPs).
  Override mode automatically generates per-node Transit groups; manual entry policy configuration is not applied and is stated in the response warnings.
- **Unicode verbatim output**: exported YAML preserves native UTF-8 characters in node names and policy group names (Chinese, flags/emoji, etc.) and does not escape 4-byte Unicode as `\UXXXXXXXX`; names after YAML parsing match the original names.
- **Single-device API**: `POST /api/exports` accepts `device_id`, `format`, `server_ids` (may be empty, but at least one `existing_node_ids` or server must be selected), `existing_node_ids`, optional `entry_policy` (`{enabled, name, mode, landing_server_ids, entry_server_ids}`), `output_override`, `override_group`, and `confirm: "EXPORT"`, and returns `{format, filename, content_type, content, warnings, entry_applied, node_count}`. Single-device export requires all policy IDs to be within the selected servers/existing nodes scope for this export.
- **Batch export (merged into a single file)**: the UI and `POST /api/exports/batch` write multiple devices' nodes, selected existing nodes, and the shared entry policy into **the same configuration file** (default Mihomo YAML; no longer multiple files or a ZIP). Request fields: `format` (default `mihomo`), `items: [{device_id, server_ids}]` (up to 32 devices, no duplicate devices; may be empty when exporting only existing nodes), `existing_node_ids`, `entry_policy`, `output_override`, `override_group`, `"confirm":"EXPORT"`; the response is identical to single-device. When merging multiple devices, node names use `<device name> - <server name>` to avoid conflicts; the total node limit is 256. Non-chain formats still ignore the entry policy with a warning, and override mode still requires Mihomo YAML.
- Second confirmation before export: a frontend dialog explains that plaintext secrets will be output/merged and requires typing `EXPORT`; both backend single-device and batch endpoints require `"confirm":"EXPORT"`, otherwise returning `400 confirmation_required`.
- The export response contains plaintext configuration, but the API uses `Cache-Control: no-store`, does not write to logs/audit, and does not write to server disk. Audit events only record devices, formats, node/server counts, IDs, and entry policy summary (no content or PSK).
- File permissions: Web downloads have their save location managed by the browser; CLI `relaycat export` enforces creating the target file with `0600` and requires `--force` when overwriting; the frontend reminds users to run `chmod 600` after download.
- Server rename: `PATCH /api/servers/{id}` accepts `{"name":"..."}` (1..64 characters, trims leading/trailing whitespace, rejects control characters), updates only the local record and export display name, and writes audit `server.renamed`, without triggering remote configuration deployment; existing nodes and renamed server names are converted into exported node names according to policy name rules.
- Does not provide any upload to third-party subscription conversion services.

---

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

---

## Security Model and Threat Model

### Trust Boundaries

- **Trusted**: local operating system and current user session, Vault password/hardware token, initial keys loaded in the system SSH Agent, local browser. The test server is explicitly authorized by the user.
- **Protected**: SSH private keys, server PSKs, device user PSKs, server/topology metadata in the Vault database and backups; proxy configurations and backups on remote servers; management API.
- **Not defended by RelayCat**: attackers with local administrator/root privileges or able to ptrace the process, compromised remote server root, compromised client devices, browser extensions, OS/compiler/dependency supply chain, physical memory/swap forensics.

See [SECURITY.md](SECURITY.md) for the full description and vulnerability reporting method.

---

## Backup and Restore

### Backup

```bash
./bin/relaycat backup --data-dir ~/.relaycat --out /secure/path/relaycat-$(date +%Y%m%d).rcbackup
```

- Can be run while `relaycat serve` is running (SQLite WAL consistent snapshot, including the latest writes not yet checkpointed).
- File mode fixed at `0600`, refuses overwrite by default; only `--force` allows overwriting.
- Backup contains: `vault_meta`, `key_slots` (wrapped Master Key for each unlock method), `records` (all ciphertext business records), `audit_events`, `schema_migrations`.
- **Does not contain**: plaintext Master Key, Vault password, recovery code, plaintext PSK, or SSH private key. A small amount of audit event text such as SQLite file headers/table structure and server hostnames is not secret but may reveal metadata.
- Backups must be stored separately from at least one unlock credential (Vault password, recovery code, or hardware key); without an unlock credential the backup cannot be restored.

### Restore

```bash
# Stop the running RelayCat first (restore refuses when serve holds the exclusive lock)
./bin/relaycat restore --data-dir ~/.relaycat --in /secure/path/relaycat-20261217.rcbackup --force
./bin/relaycat serve
```

- `restore` first validates read-only: SQLite file header, `PRAGMA quick_check`, schema version not newer than the current binary, and presence of core tables; any failure leaves the existing database untouched.
- If the target exists, `--force` is required: the old database and its `-wal`/`-shm` are renamed to `*.pre-restore-<UTC timestamp>` and retained rather than deleted, then the validated copy is atomically installed with `0600`.
- After restoring a backup with an older schema version, the next `serve` start performs forward migrations.
- After restore the Vault remains locked and requires the original Vault password/recovery code/hardware slot to unlock. Hardware unlock keys (Secure Enclave token) are bound to the original machine's hardware; YubiKey/recovery code/password can be used across machines.

### Remote Configuration Backups

- Before each successful replacement, the remote configuration is encrypted with AES-256-GCM and stored at `/var/lib/relaycat/backups/backup-<16hex>.rcb` (`root:root 0600`, key `/etc/relaycat/backup.key` `0600` readable only by root), retaining at most 10.
- Automatic rollback on failure uses the previous version in memory and restores the original file; the `config.rollback` operation can restore from a specified encrypted backup and run the full verification/failure-rollback flow.

---

## Service Deployment and Uninstall

### Deployment Artifacts (RelayCat Dedicated Paths/Names Only)

- System accounts: `relaycat` (management account, password locked), `relaycat-sb` (sing-box service account, nologin)
- Directories/files: `/usr/local/libexec/relaycat/{relaycat-helper,relaycat-remote,sing-box}`, `/etc/relaycat/` (`relaycat-owned.json`, `backup.key`, `sing-box/config.json`), `/var/lib/relaycat/` (`.ssh/authorized_keys`, `backups/`)
- `/etc/sudoers.d/relaycat`
- `/etc/systemd/system/relaycat-sing-box.service`
- Does not add public management ports; does not modify sshd, existing Nginx/DNS/other services; does not enable/disable/reset firewalls, only appending TCP/UDP allow rules for the proxy port to an active UFW during deployment.

### Uninstall (Run as Administrator on the Target Server; Confirm the Proxy Is No Longer Needed First)

```bash
# 1. Stop and disable the RelayCat proxy service
sudo systemctl disable --now relaycat-sing-box.service
sudo rm -f /etc/systemd/system/relaycat-sing-box.service
sudo systemctl daemon-reload

# 2. Remove restricted helper / remote handler / management public key / sudoers
sudo rm -f /etc/sudoers.d/relaycat
sudo rm -f /usr/local/libexec/relaycat/relaycat-helper \
           /usr/local/libexec/relaycat/relaycat-remote \
           /usr/local/libexec/relaycat/sing-box

# 3. Remove configuration and encrypted backups if complete cleanup is desired (irreversible; preserve as needed first)
sudo rm -rf /etc/relaycat /var/lib/relaycat

# 4. Delete RelayCat dedicated accounts (only after confirming no other use)
sudo userdel relaycat-sb 2>/dev/null || true
sudo userdel -r relaycat 2>/dev/null || true
sudo rmdir /usr/local/libexec/relaycat 2>/dev/null || true
```

Local uninstall: stop `relaycat serve`, then delete the binary and data directory (`~/.relaycat`). Before deleting, confirm encrypted backups and Vault unlock credentials are available; deleting the data directory permanently loses the Vault. Do not delete accounts, directories, or configurations of other services that do not belong to RelayCat.

---

## Testing

```bash
go test ./...           # unit/integration tests
go test -race ./...     # race detector
go vet ./...            # static checks
make fuzz               # 10 seconds per fuzz target
```

Coverage highlights:

- **Cryptography**: XChaCha20-Poly1305 encrypt/decrypt, random nonce uniqueness, wrong key/AAD, per-region tampering/truncation, Argon2id determinism/parameter bounds/calibration, HKDF, memory-wipe helpers.
- **Vault**: locked by default, wrong password, lock callbacks, ciphertext AAD substitution, no plaintext in database, password change only rewraps (business record ciphertext unchanged), Recovery/YubiKey (simulated HMAC-SHA1 response)/Secure Enclave (real hardware when available; `UserPresence` policy and hardware rejection when interaction is disabled; real Touch ID interactive unlock can be manually enabled via `RELAYCAT_TEST_SE_UNLOCK=1`) slots, last-slot protection, capability-unavailable reasons.
- **Database**: migration from scratch, v1→latest upgrade, idempotency, rejecting newer version/downgrade, audit ordering and cursor, file permissions, backup snapshot.
- **SSH**: pinned Host Key, match/change detection, capture probe fingerprint, auth failure does not leak fingerprint, ECDSA P-521 independent keys, Agent empty/with key, address/port/username injection validation.
- **Bootstrap**: script contains restrict/forced command/exact sudoers rule/sandbox unit and does not touch sshd configuration; invalid input rejected; bootstrap flow test over a real SSH channel.
- **Protocol/Helper**: strict JSON, unknown operations/fields/trailing data, non-allowlisted parameters, non-pinned version rejection, path traversal backup ID, parameter allowlist; simulated automatic rollback for three cases: `sing-box check` failure, restart failure, verification failure; first-deployment failure cleanup; backup encryption/tampering/cleanup; install SHA-256 failure.
- **Configuration generation/export**: Mihomo YAML (`dns.fake-ip-filter` covers all proxy server domains and skips IPs, `ip-version` auto-detection, `dialer-proxy`, `[YAML]` override patch structure, flag/emoji native UTF-8 output), Surge (`underlying-proxy`), unified entry policy group (`include_all` / `selected` + `DIRECT`, exclusion regex escaping), multi-device merged single file, existing-node encrypted CRUD and export, server rename API/UI, per-export secret isolation, SIP002/SIP022, Shadowrocket, IPv6 and encoding, cycle detection, invalid keys/hosts/ports, URI parse errors and fuzzing.
- **SS2022**: 16/32-byte strict lengths, cross-algorithm rejection, invalid Base64, composite password parsing, SIP023 usernames and fuzzing.
- **Provision**: authorization failure cleanup, device key rotation failure preserves old key, server key rotation failure preserves all old keys, multi-server disable failure compensation, enable/revoke, independent single credential revoke failure retains access.
- **Tasks**: queue execution, concurrency limit 2, failed/rolled-back flags, panic capture, interrupted tasks marked failed after restart.
- **Web security**: Host/Origin/DNS rebinding/CSRF/Cookie flags/CSP/security headers/request body limits/rate limiting and 423 after lock/recovery code slot API/export second confirmation and scope/password change session rotation/auto-lock.
- **Backup CLI**: `VACUUM INTO` snapshot (including uncheckpointed WAL), 0600, refuses overwrite by default, rejects corrupted/non-RelayCat files, `--force` preserves the old database, restore validation failure does not modify the target.

---

## Known Limitations

- **YubiKey real-hardware validation not completed**: the Provider performs real hardware HMAC-SHA1 challenge-response + HKDF wrapping via `ykman otp calculate` and is tested with simulated ykman responses; the development environment has no physical YubiKey, so real-hardware acceptance could not be performed. Capability detection truthfully displays `未检测到 YubiKey` (No YubiKey detected).
- **Secure Enclave depends on session state and UserPresence**: the slot uses a real Secure Enclave P-256 key token + ECDH and enforces `UserPresence`: every unlock requires confirmation with Touch ID or the macOS login password (the Touch ID reuse window is disabled). Automated tests verify that the hardware returns `User interaction required` when the interaction context is disabled; real Touch ID/password prompts require human presence, and the interactive test can be run with `RELAYCAT_TEST_SE_UNLOCK=1`. When the macOS login session is locked or the graphical session is inactive, Secure Enclave may return `OSStatus -25308`, and RelayCat truthfully reports it as unavailable. Secure Enclave tokens cannot migrate across machines; old slots registered before the upgrade without UserPresence are rejected and prompt for re-registration.
- **Linux builds do not provide Secure Enclave**: in `CGO_ENABLED=0` static builds this capability explicitly reports that it is available only on macOS + CGO.
- **Single password slot**: changing the password replaces the existing password slot; additional unlock methods are added through YubiKey / Secure Enclave / Recovery slots.
- **The YubiKey slot only supports HMAC-SHA1 challenge-response on OTP slot 2** and does not automatically configure the YubiKey.
- **Manual historical-version rollback is not provided in the UI**: failed deployments automatically roll back to the previous version, and "Redeploy current configuration" rebuilds from the current Vault state; historical versions are display-only, avoiding inconsistency with key/revocation state in the Vault when restoring an old configuration. The `config.rollback` operation is available at the helper layer, but the UI/API does not provide arbitrary old-version rollback.
- **E2E verification of a successful deployment uses only one active SIP023 user by default** (the first user in configuration order) to verify TCP+UDP; actual client acceptance covered multiple devices.
- **UFW and cloud firewall scope**: during deployment, if an active UFW is detected, the helper automatically allows TCP/UDP on the selected proxy port; if UFW is inactive, it only prompts without modifying rules (manually allow the port before enabling UFW). RelayCat does not enable/disable/reset UFW, nor modify cloud security groups, external hardware firewalls, or firewalld/nftables/iptables custom rules; these still need to be allowed by the user. The default proxy port starts at 18443 and does not use 80/443.
- **Upgrading the remote helper**: the `relaycat-helper` installed on the server is a static binary embedded at bootstrap time and is not automatically upgraded online; after updating RelayCat, obtaining new helper behavior (such as UFW automatic allowance) requires re-running bootstrap/re-registering the server or installing the new helper.
- **The manager currently runs one instance at a time** (data directory file lock); high availability with multiple instances sharing the same Vault is not supported.
- **Existing nodes cannot be remotely managed**: manually added external nodes only store credentials and participate in exports, with no deployment, rotation, revocation, or connectivity verification; keep valid credentials yourself.
- **`ip-version` depends on local resolution results**: domain nodes probe A/AAAA records through the local system DNS; on resolution failure `dual` is output for the client to decide. To force a specific protocol family, use IP literals or adjust the client configuration.
- **Backup/export are local single-machine operations only**; no cloud sync is provided.
- **Only systemd Linux servers are supported**; OpenWrt/containers/non-Linux are not managed.
- **Public test endpoint limitations**: the development workstation's network uses fake-IP DNS/transparent proxy, so an external-path test from the local machine directly to the test server's public 18443 via domain name could not be completed; actual acceptance was completed using a real sing-box client on the test server itself connecting to `127.0.0.1:18443`, plus the helper's built-in E2E verification. The server port listens on `*:18443` (TCP+UDP).
- **SS2022 itself does not provide forward secrecy**; see SECURITY.md.

---

## Acceptance Record

Redacted acceptance steps and results for the real test server are recorded in [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md). Unfinished items and limitations are recorded in [TASKS.md](TASKS.md).

## License

MIT License, Copyright (c) 2026 FRANDUSTRY LIMITED. See [LICENSE](LICENSE).
