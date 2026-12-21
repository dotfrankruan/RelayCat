# RelayCat Implementation Tasks

English | [简体中文](TASKS.zh-CN.md)

> Status legend: `[x]` completed and verified; `[ ]` not completed / deferred; `[!]` blocked or constrained by hardware/environment. Features that are unimplemented or not verified on real hardware are not marked complete.

## Phase 1 — Project Skeleton, Vault, Database

- [x] Go module and package structure (`crypto` / `database` / `vault` / `model` / `store`)
- [x] XChaCha20-Poly1305 AEAD: random 192-bit nonce, version byte, AAD
- [x] Argon2id KDF and device calibration; KDF parameters stored in the slot
- [x] Pure-Go SQLite (`modernc.org/sqlite`), WAL, `synchronous=FULL`, `secure_delete=ON`, 0600/0700 permissions
- [x] Schema migration v1→v3 (versioned, idempotent, rejects newer versions/downgrades)
- [x] Envelope Encryption: random 256-bit Master Key + Key Slot wrapping
- [x] Key Slot interface; complete Password Slot implementation; password change only rewraps the Master Key (ciphertext-unchanged test)
- [x] Recovery Slot (random 256-bit recovery code, shown only once)
- [x] YubiKey Slot (`ykman` HMAC-SHA1 challenge-response + HKDF; does not modify YubiKey; capability detection; fake-runner unit tests)
- [x] macOS Secure Enclave Slot (real Secure Enclave P-256 hardware key token + ECDH + HKDF; `UserPresence` access control requires Touch ID/system login password on every unlock; automated verification that the hardware rejects operations when interaction is disabled passes; the real interactive test requires human confirmation)
- [x] Add/revoke/replace unlock methods; deleting the last Key Slot is forbidden
- [x] Vault locked by default, locking clears in-memory keys and sessions, idle auto-lock
- [x] Encryption/tampering/AAD substitution/wrong password/KDF/Vault lock-state/database migration tests

## Phase 2 — SSH, Bootstrap, Remote Privilege System

- [x] System SSH Agent authentication (sign only, never exports private keys, does not enable Agent Forwarding)
- [x] Host Key capture + frontend fingerprint verification/re-paste + server-side comparison; subsequent connections pin the Host Key; any change is rejected, alerted, and audited
- [x] Per-server independent ECDSA P-521 management key; private key stored only encrypted in the Vault
- [x] Structured JSON protocol (operation allowlist, strict decoding, type validation, 1 MiB limit)
- [x] `relaycat-remote` forced-command handler + root-owned `relaycat-helper` + exact single-command sudoers rule
- [x] Bootstrap script: `relaycat`/`relaycat-sb` accounts, authorized_keys `restrict,command=`, sudoers, systemd unit, ownership marker; bootstrap does not modify sshd/firewall/existing administrators
- [x] Strict parameter validation and injection/traversal tests; protocol/helper/ssh/bootstrap tests
- [x] Bootstrap and restricted-privilege verification on a real Linux test server (acceptance record redacted)

## Phase 3 — sing-box Deployment and SS2022 User Management

- [x] sing-box v1.14.9 pinned version/URL/SHA-256/size; safe extraction; no `curl | sh`; does not overwrite system packages
- [x] Strict server configuration generation/validation (SS2022 AES-128/256 only, single inbound, single direct outbound, username/PSK uniqueness)
- [x] `config.apply`: check → when UFW is active, automatically allow the proxy port TCP/UDP (no enable/reset; abort without modifying config on failure) → AES-256-GCM encrypted backup → atomic replacement → restart → listening + real TCP/UDP E2E → automatic rollback on failure; 10 backups retained; `ApplyResult` returns `firewall_status`/`firewall_note`
- [x] `config.rollback` / `backups.list` / `service.*` operations
- [x] SS2022 strict key-length validation/`crypto/rand` generation; SIP023 composite password; fuzzing
- [x] Device / Credential encrypted model; independent user and PSK per device × per server
- [x] Authorize, revoke, disable/enable/revoke devices, device key rotation, server key + all user key rotation
- [x] Failed deployment does not commit local state and preserves old keys; multi-server compensating deployment and tests
- [x] Real-server install, deploy, two devices, real TCP/UDP verification, rotation, independent revocation, automatic rollback, reboot recovery, and independent operation

## Phase 4 — Web Dashboard, Configuration Export, CLI

- [x] Dashboard security: loopback-only, Host allowlist, Origin validation, CSRF, HttpOnly+SameSite=Strict Cookie, high-entropy session, CSP, security headers, request body/timeout limits, unlock rate limiting, Vault lock gate, auto-lock
- [x] Vault unlock/initialization (including password, recovery code, hardware slot unlock entry points and capability-reason display)
- [x] Pages: Vault Unlock, Overview, Servers, Server Detail, Existing Nodes (external/unmanaged), Devices, Proxy Credentials, Configuration Export, Deployment Tasks, Audit Log, Security Settings
- [x] Second confirmation for high-risk operations (fingerprint re-paste, sudo confirmation; disabling/revoking/rotating/stopping service/deleting slot require typing confirmation text)
- [x] SSH private keys/PSKs hidden by default; typing `EXPORT` is required before exporting secret configuration; backend enforces the same
- [x] Mihomo YAML (`dns.fake-ip-filter` covering all proxy server domains, `ip-version` automatic dual-stack/single-stack detection, `dialer-proxy`), Surge Profile (`underlying-proxy`), SIP002/SIP022 URI, Shadowrocket-compatible links; unified transit policy group (`include_all` / `selected` + `DIRECT`), name/scope/cycle validation; compatibility warnings
- [x] Output override configuration option: `output_override` + user-supplied target primary policy group (default `Proxies`) → `[YAML]` patch (`proxies+` / `proxy-groups+` / `proxy-groups*` / `dns.fake-ip-filter+`, automatic per-node Transit group)
- [x] Batch export merged into a single configuration file (multiple devices + existing nodes + entry policy written to the same YAML/conf); `POST /api/exports/batch`; `EXPORT` second confirmation; per-node naming isolation and automatic `ip-version`; audit contains no secrets
- [x] Existing nodes (external/unmanaged): encrypted CRUD, redacted API/UI list, marked unmanaged; usable as ordinary nodes and entry policy candidates in all export formats
- [x] Exported YAML preserves native UTF-8 (Chinese/flag emoji not escaped as `\UXXXXXXXX`); server rename API/UI (`PATCH /api/servers/{id}`, supports Unicode, does not trigger remote deployment, audit `server.renamed`)
- [x] Bilingual Dashboard UI (English / Simplified Chinese): language switch on lock/setup and shell top bar, `?lang=en|zh` / browser-language detection with English fallback, full UI + frontend backend-error translation, no browser storage
- [x] Bilingual documentation: English defaults (`README.md`, `SECURITY.md`, `TASKS.md`, `docs/ACCEPTANCE.md`) with Chinese editions kept as `*.zh-CN.md`
- [x] All frontend assets embedded via `go:embed`; no external CDN/fonts/scripts/telemetry; no innerHTML/localStorage
- [x] Task queue: persistent, concurrency limit 2, failed/rolled-back states, panic recovery, interrupted tasks marked failed on restart
- [x] CLI: `serve`, `version`, `doctor`, `backup`, `restore`, plus `export` (0600 file + EXPORT confirmation + entry policy + `--existing` + `--output-override`); `serve`/`restore` exclusive data directory lock
- [x] Real-browser acceptance of Dashboard page rendering, unlock, export dialogs, and no JS errors
- [x] Optional simultaneous registration of Secure Enclave / YubiKey hardware slots during first-time setup (no need to unlock first; registration failure is returned as an explicit warning and does not affect the password slot)

## Phase 5 — Real-Server Integration Testing and Failure Rollback

- [x] All real deployment acceptance steps 1–14 (see `docs/ACCEPTANCE.md`)
- [x] Proxy runs independently after RelayCat is closed; proxy automatically recovers after the test server is rebooted
- [x] Backup file is 0600 with no plaintext keys; restored copy starts on an independent port, unlocks, and reads data successfully

## Phase 6 — Documentation, Hardening, and Wrap-up

- [x] README.md (introduction, architecture, build, usage, platforms, security/threat model, Vault, SSH privileges, backup/restore, deployment/uninstall, known limitations)
- [x] SECURITY.md (local administrator attacker boundary, compromised remote server, SS2022 lacks forward secrecy, runtime memory reads, exported plaintext protection, vulnerability reporting)
- [x] `go test ./...`, `go test -race ./...`, `go vet ./...`, fuzz seeds and short-duration fuzzing (see final verification)
- [ ] [!] YubiKey real-device unlock acceptance: requires the user to touch a YubiKey for real registration + unlock; code, capability detection, and simulated-ykman tests are complete, and YubiKey configuration is not modified
- [ ] [!] Manual interactive acceptance of the Secure Enclave real Touch ID / system password prompt: automated verification that hardware `UserPresence` rejects silent operations has passed; `RELAYCAT_TEST_SE_UNLOCK=1 go test ./internal/vault -run TestSecureEnclave -v` can verify it while an operator is present. Returning OSStatus -25308 when the screen is locked or the GUI session is inactive is a system limitation
- [ ] Manual historical-version rollback UI/API: currently only automatic rollback of failed deployments and "redeploy current configuration" from the Vault's current state are provided; `config.rollback` is implemented at the helper layer. Arbitrary old-version rollback is not provided to avoid inconsistency between keys/revocation state and the Vault
- [ ] E2E verification covering all active SIP023 users (currently verifies the first active user in sorted order; real acceptance independently verified two devices)
- [ ] Release build signing/reproducible builds and GitHub Release process (currently only local `make build`)
- [ ] Manager multi-instance/high availability (currently single instance with an exclusive data directory lock)
- [ ] Non-systemd Linux / OpenWrt server management (out of scope for Phase 1)
