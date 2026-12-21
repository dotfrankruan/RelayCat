# 🛠️ Operations

English | [简体中文](OPERATIONS.zh-CN.md)

[← Back to README](../README.md) · Related: [Architecture](ARCHITECTURE.md) · [Building](BUILDING.md) · [CLI](CLI.md) · [Export](EXPORT.md) · [Security Policy](../SECURITY.md)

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
- **SS2022 itself does not provide forward secrecy**; see [SECURITY.md](../SECURITY.md).

## Acceptance Record

Redacted acceptance steps and results for the real test server are recorded in [docs/ACCEPTANCE.md](ACCEPTANCE.md). Unfinished items and limitations are recorded in [TASKS.md](../TASKS.md).
