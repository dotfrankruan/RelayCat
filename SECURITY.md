# Security Policy

English | [简体中文](SECURITY.zh-CN.md)

RelayCat is initiated by **FRANDUSTRY LIMITED**. This document describes the security model, risks explicitly outside the protection scope, cryptographic assumptions, and how to report vulnerabilities.

## Reporting Security Issues

Please contact the maintainers through the project hosting platform's **private vulnerability reporting channel** (for example, GitHub Security Advisories). Do not disclose exploit details, real server addresses, PSKs, SSH private keys, or Vault backups in public issues. Include the affected version, reproduction steps, and impact assessment in the report; maintainers will publicly acknowledge contributors after a fix is released.

## Explicit Security Boundaries

RelayCat is designed to protect remotely stored credentials and proxy keys at rest while keeping remote management privileges as small as possible, under the assumption that **the local user account and session are trusted**. The following cases are **not fully protected**:

### 1. Local Administrator / root / Same-User Malware

- An attacker who obtains local administrator (root) privileges, or who can execute code as the current user, read process memory, attach a debugger (ptrace), inject a shell/browser extension, log keystrokes, or tamper with the `relaycat` binary/Go toolchain can:
  - Read the unlocked Master Key and plaintext secrets;
  - Steal signing capability from the SSH Agent (not the private key itself) or forge the Agent;
  - Replace the `relaycat` executable, read exported plaintext files, or hijack Dashboard sessions;
  - Perform forensic recovery from physical memory/swap/core dumps even while locked.
- **A local administrator attacker is not within the full protection scope.** RelayCat does not attempt to defend against a fully compromised local operating system.
- The Go runtime may copy keys in the heap, stack, or GC internals; `Lock()` only best-effort overwrites its own slices and cannot guarantee that no copies exist in physical memory or swap. The same applies to core dumps and hibernation files.

### 2. Compromised Remote Server

- The proxy server runs sing-box and holds that server's current server PSK and user PSKs (configuration `root:relaycat-sb 0640`, service process runs as `relaycat-sb`). An attacker with root privileges, memory read, or physical access on that server can read these keys and impersonate or decrypt traffic using them.
- **A compromised remote server may leak that server's proxy keys.** RelayCat does not distribute other servers' keys or a user's SSH private key to that server; each server has an independent management key and independent proxy keys to limit lateral movement, but this cannot prevent leakage of a single server's keys.
- Encrypted configuration backups on the server are protected with AES-256-GCM using `/etc/relaycat/backup.key` (`root:root 0600`), solely to avoid plaintext keys scattered in the backup directory; the server root can read that file, so this protection does not defend against root.
- If the server root modifies `relaycat-helper`/`relaycat-remote`/the systemd unit, RelayCat cannot detect every tampering. Host Key changes are rejected by pinned validation; malicious tampering by root while retaining the original Host Key is beyond this tool's threat model.
- The remote host's initial administrator account (such as `deploy`) and its sudo privileges are not modified by RelayCat; compromise of that account is equivalent to server compromise. RelayCat can only restrict the `relaycat` management account it creates.

### 3. Limitations of Cryptographic Properties

- **Shadowsocks 2022 (SIP022) does not provide forward secrecy.** Session subkeys are derived from a long-term PSK and salt via the BLAKE3 KDF; once a server/device PSK leaks, an attacker can decrypt historical traffic recorded with that PSK (still subject to replay protection windows and similar constraints). If forward secrecy is required, use a protocol that provides it; RelayCat Phase 1 does not introduce other proxy protocols.
- SS2022 does not masquerade as TLS/HTTPS; it only provides passive-detection resistance that looks like a stream of random bytes. In some network environments it may be blocked by traffic analysis, port blocking, or active probing. RelayCat provides no anti-censorship guarantee.
- SS2022 requires the client and server clocks to be within approximately 30 seconds of each other; clock desynchronization causes connection failures.
- The **Vault password** derives the KEK through Argon2id. The Vault database/backups store the KDF parameters, salt, and wrapped Master Key for each password slot; an offline attacker can perform dictionary/brute-force guessing against weak passwords. Use a high-entropy passphrase (≥12 characters, preferably 5 or more random words) or a hardware slot/recovery code. Argon2id parameters are calibrated and recorded when the Vault is first created or the password is changed on each device; cross-device unlock uses the parameters recorded in that slot.
- The **YubiKey slot** uses HMAC-SHA1 challenge-response as a hardware PRF, then expands it to a KEK via HKDF-SHA256. HMAC-SHA1 is used here only as a PRF (not for collision resistance/signing); its 160-bit output provides sufficient entropy against offline guessing, but the scheme depends on YubiKey firmware not leaking slot secrets and on the physical device not being compromised. RelayCat does not modify YubiKey configuration.
- The **Secure Enclave slot** relies on the Apple platform Secure Enclave, Security.framework, and LocalAuthentication. The private key token is non-exportable and bound to the current Mac's Secure Enclave. The slot enables `kSecAccessControlUserPresence`; each unlock requires Touch ID or macOS login password confirmation through `LAContext` (Touch ID reuse is disabled), and the hardware rejects private-key operations without authorized interaction. RelayCat stores only the hardware-wrapped key token and ECDH ciphertext. This slot cannot be backed up or migrated to other devices; if the Secure Enclave hardware fails, it can only be unlocked via other registered slots. After the user is present and completes system verification, malicious programs in an unlocked local session may still initiate operations afterward (local malware is outside the protection scope).
- The **Recovery code** is a random 256-bit value that provides unlock capability equivalent to the password slot (but bypasses the slow Argon2id hash); store it offline and do not keep it in the same location as the Vault backup.
- **Exported configuration** is a plaintext secret (PSK). Any client that obtains the exported file can connect to the proxy server until the server/device key is rotated or that authorization is revoked.

### 4. Memory Reads During Runtime

- **An encrypted database cannot fully prevent runtime memory reads.** Once the Vault is unlocked, the Master Key, server PSK, user PSK, SSH private key PEM, and similar secrets appear in the `relaycat` process memory (for building configurations, SSH handshakes, exports, and so on). An attacker able to read this process's memory (root, debugger, /proc/pid/mem, core dumps, malicious injection, root certificate/OS backdoor) can obtain these secrets.
- Mitigations RelayCat applies: the Master Key is kept only in memory and never written to disk; records are decrypted only when read; exported content attempts to clear the DOM after the dialog closes; after locking, its own slices are zeroed; secrets are kept out of logs/audit/URLs/command-line arguments where possible. The Go language and operating system cannot provide strong guarantees of memory erasure.
- After unlocking in the browser, the Vault password input is cleared; the CSRF Token and exported plaintext configuration exist only in the current page's JS memory and do not use `localStorage`/`sessionStorage`. However, browser extensions, XSS (RelayCat uses strict CSP and pure DOM API writes, with no `innerHTML`), screen recording, or malicious input methods may still steal screen/memory content.

### 5. Exported Plaintext Configuration

- **Exported plaintext configuration must be protected by the user.** Web single-device and merged exports generate download files in the local browser, with permissions determined by the browser/operating system; downloaded content exists only in the export response and page memory, is not written to disk on the server, the API uses `Cache-Control: no-store`, and audit does not record configuration content. CLI `relaycat export` creates files with `0600` by default and does not print secrets to stdout. Do not commit exported files to Git, upload them to cloud drives, or paste them into online subscription converters/chat tools; `chmod 600` is recommended, along with storing them on a full-disk-encrypted volume and deleting them after use.
- **Existing node passwords** are plaintext proxy secrets stored in encrypted Vault records; API list/detail only returns a redacted view (no password), audit does not record passwords, and they are written to plaintext configuration only in confirmed export responses. Deleting an existing node only removes local credentials and does not affect the external service.
- **`ip-version` probing** calls the local system DNS resolver for A/AAAA records of node domains, only to determine `ipv4`/`ipv6`/`dual`, and does not send configuration or keys to third parties; results depend on the local DNS/network environment and fall back to `dual` on failure.
- PSKs in the configuration can be used to connect directly to the proxy server (it is not a "read-only configuration"). If a client device is used by someone else, the configuration may leak; authorize independently per device and revoke when a device is lost or disabled.

### 6. Supply Chain and Platform

- RelayCat depends on the Go standard library and open-source components such as `golang.org/x/crypto`, `golang.org/x/term`, `modernc.org/sqlite`, and `gopkg.in/yaml.v3`; backdoors in these components or the compiler are outside the protection scope.
- sing-box is pinned to official v1.14.9, and installation verifies the official GitHub Release archive using the SHA-256 and size embedded in the source. Upstream provides no separately signed checksum file for this version; **digest pinning itself depends on the integrity of the source/release channel**. Reproducible builds and signing are recommended for released binaries (the current development build provides no release signature).
- System packages, `sudo`, `systemd`, `sshd`, the kernel, the cloud platform, and network man-in-the-middle on managed servers are outside RelayCat's control.

## Key Security Mechanisms Summary

| Risk | Mechanism |
| --- | --- |
| At-rest leak of database/backups | Random 256-bit Master Key; wrapped respectively by Argon2id (password)/hardware P-256 ECDH (Secure Enclave)/YubiKey HMAC-SHA1+HKDF/random recovery code; business records use XChaCha20-Poly1305 + 192-bit random nonce + type/ID/version AAD; DB/WAL/files 0600, directory 0700 |
| Record/slot ciphertext substitution | AAD binds `vault format version + record type + record ID` / `slot ID`; tampering any byte or replacing a record fails authentication |
| Offline password guessing | Argon2id device-calibrated parameters (default 64 MiB, 4 lanes, time≥2, development machine time=10) recorded in the slot; not weakened to a fast KDF |
| DNS Rebinding / cross-site requests | Loopback-only listener; exact Host allowlist + port; enforced Origin validation; `SameSite=Strict` + `HttpOnly` Cookie; per-session CSRF Token (constant-time comparison); no CORS; CSP and other security headers |
| Unlock brute-force attempts | Global unlock rate limit (30s after 5 failures, then exponential doubling up to 5 minutes); HTTP 429 + Retry-After |
| Residual access after lock | All business APIs first check Vault unlock state and return 423; on lock, clear session table, zero in-memory master key, cancel activity timer; background auto-lock |
| First-connection man-in-the-middle | Probe only captures Host Key fingerprint; registration requires explicit user confirmation and re-pasting the fingerprint; all subsequent connections use pinned Host Key validation, and changes are rejected, alerted, and audited |
| Abuse of initial SSH credentials | Only sign via the system SSH Agent; never read/export private keys; no Agent Forwarding; never appears in command line/logs |
| Excessive remote privileges / arbitrary commands | Per-server independent ECDSA P-521 key; `authorized_keys` uses `restrict,command=`; management account password locked; sudoers allows only one command, the root-owned helper; helper has a fixed operation allowlist and strict type/value validation; no path/URL/command parameters |
| Compromised unprivileged proxy process | sing-box runs under the separate `relaycat-sb` account with a strict systemd sandbox; cannot read or write the root-only backup key; configuration `0640 root:relaycat-sb` |
| Misconfiguration causing proxy outage | Candidate `sing-box check` → encrypted backup → atomic replacement → restart → listening + real TCP/UDP verification; on failure, automatically restore the previous version and verify; first-deployment failure cleans up configuration/stops the service |
| Key rotation failure causing loss of access | Deploy and verify remotely first; update the Vault only after success; on failure, the helper automatically rolls back and the Vault keeps the old keys |
| Partial multi-server failure | Device disable/enable/revoke is deployed in server order; if a later server fails, compensating deployments restore the previous configuration on earlier servers, then an error is returned; local state is not committed |
| UFW firewall blocking the public proxy port | `config.apply` runs read-only `ufw status` after `sing-box check` and before modifying configuration; only when `Status: active` does it run fixed-argument `ufw allow <port>/tcp` and `ufw allow <port>/udp` for the candidate proxy port, idempotently, accepting no arbitrary rules/Shell; if `ufw` is inactive or absent, nothing is modified; `ufw` failure returns `firewall_failed` and does not change the current deployment; never runs `ufw enable/disable/reset` |
| Secrets entering logs/audit/frontend storage | Structured logs record only method/path/status/duration; audit details are deeply redacted; error messages replace PSKs; frontend has no localStorage; existing-node lists return no passwords; single-device/merged exports and override output all require `EXPORT` confirmation on the backend and are never written to disk; recovery codes are shown only once |
| Backup/restore corrupting data | SQLite `VACUUM INTO` consistent snapshot; read-only integrity/schema/table validation before restore; refuses overwrite by default; `--force` preserves the old database and WAL/SHM as `.pre-restore-*`; `serve` holds an exclusive lock on the data directory |

## Secure Defaults Checklist

- The Vault is locked by default on every start; passwords are not saved; initial setup requires ≥12 characters.
- The Dashboard can only bind to loopback; `0.0.0.0`/LAN/public addresses are rejected.
- No public management ports are added; only the existing SSH service is used; sshd/Nginx/DNS are not modified; the firewall is not enabled/disabled/reset, and TCP/UDP allow rules for the proxy port are appended during deployment only when UFW is active.
- New Host Keys are never automatically trusted; pinned Host Key validation is used; absolutely no `InsecureIgnoreHostKey`.
- SSH Agent Forwarding is not enabled; Agent private keys are not exported.
- Independent ECDSA P-521 management key per server; independent SIP023 user key per device × per server; no network-wide key reuse.
- Only official sing-box with a fixed version and fixed digest is accepted; `curl | sh` is never run; system package manager files are not overwritten.
- 80/443 are not used as default proxy ports; the firewall is not automatically enabled/disabled/reset; UFW only allows the configured single proxy port's TCP/UDP and does not modify SSH or other existing rules; cloud security groups and other firewalls are the user's responsibility.
- No CDN, external fonts, third-party JS, analytics, or telemetry are loaded; configurations are not uploaded to third-party subscription conversion services.
- Single-device/merged exports and override patch output all require second confirmation; CLI export files are `0600`; existing node passwords are stored encrypted and lists are redacted; backups are `0600`; database/key files are `0600`; data directory is `0700`.
- When hardware unlock is unavailable, the reason is stated honestly; it is not faked or downgraded to "verify identity only, then read the key from an ordinary file".

## Vulnerability Severity Reference

- **High**: unauthenticated remote management operations, Host Key validation bypass, management API access while the Vault is locked, CSRF/Origin/Host validation bypass leading to state modification, plaintext secrets written to logs/audit/ordinary database fields, SSH forced-command/sudo restriction bypass, auto-update/download verification bypass.
- **Medium**: local information disclosure (for example, accidentally displaying a PSK that should be hidden by default in an unlocked and authenticated Dashboard), residual sessions after locking, auto-lock failure, backup/restore permission or atomicity problems, key rotation failure leaving local and remote state inconsistent without rollback.
- **Low**: issues that require local root or physical access to exploit, UI-only denial of service, inaccurate documentation, etc.

## Version and Support

Currently in development (`version=0.1.0-dev`). Security fixes land on the main branch first; before a formal release, evaluate only on test servers. The real deployment acceptance record is in [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md).
