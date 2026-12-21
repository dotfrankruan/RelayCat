# Real-Server Acceptance Record (Redacted)

English | [简体中文](ACCEPTANCE.zh-CN.md)

- Acceptance dates: 2026-12-16 / 2026-12-17 (UTC+8)
- Management client: macOS arm64 (Darwin 27.3.0), `relaycat 0.1.0-dev`
- Test server: one dedicated Linux test server (Debian GNU/Linux 13 trixie, linux/amd64, systemd), explicitly authorized by its owner for acceptance testing; this document does not record its hostname, domain, IP, SSH port, account names, fingerprints, or key identifiers.
- Initial authentication: used an ECDSA key loaded in the system SSH Agent; RelayCat itself only requests Agent signatures and does not read or export the private key.
- This document contains no passwords, PSKs, SSH private keys, exported plaintext configuration, or recovery codes.

## Acceptance Results Overview

| # | Acceptance step | Result | Key evidence (redacted) |
| --- | --- | --- | --- |
| 1 | Initial SSH Agent connection | ✅ | Probe API returns 200; successfully retrieves Host Key type and SHA-256 fingerprint, operating system, CPU architecture, sudo, systemd, disk, tools, and TCP/UDP listening ports |
| 2 | Register server | ✅ | Creates server record and enqueues bootstrap task; registration requires explicit confirmation of the Host Key fingerprint and re-pasting the fingerprint, plus confirmation of sudo bootstrap |
| 3 | Create RelayCat dedicated management user and key | ✅ | Creates `relaycat` (password-locked) and `relaycat-sb` (nologin); generates an independent ECDSA P-521 management key for each server; the private key is stored only in an encrypted Vault record |
| 4 | Verify restricted privileges and the new SSH key | ✅ | The new key successfully invokes `system.info` through the forced command; `authorized_keys` contains `restrict,command="/usr/local/libexec/relaycat/relaycat-remote"`; sudoers only allows `/usr/local/libexec/relaycat/relaycat-helper`; `relaycat` running `sudo -n id` is denied; valid JSON calling the helper via sudo returns `relaycat_helper_ok=true` |
| 5 | Install sing-box | ✅ | Pinned version `1.14.9` installed to RelayCat's dedicated path; official amd64 archive SHA-256 matches; `sing-box version` outputs 1.14.9; service enabled. During this step, found and fixed a missing `AF_NETLINK` in the systemd sandbox that caused sing-box network initialization to fail |
| 6 | Deploy SS2022 service | ✅ | `config.apply` succeeds; `relaycat-sing-box.service` active; `*:18443` listening on TCP+UDP; configuration `0640 root:relaycat-sb`; first deployment version v1 (0 users, listening verification only) |
| 7 | Create at least two independent Devices | ✅ | Creates two independent devices (laptop and phone); after authorization, each receives a distinct SIP023 username, with independently generated user PSKs and no reuse |
| 8 | Verify TCP and UDP proxy functionality | ✅ | Both authorization deployments were verified on the remote server by the helper using real TCP echo + SOCKS5 UDP Associate echo (`proxy_verified=true`); additionally, on the test server itself, a real sing-box 1.14.9 client loaded the composite password corresponding to the exported credentials and connected to `127.0.0.1:18443`; both devices obtained `TCP_OK UDP_OK` |
| 9 | Export client configurations and verify formats | ✅ | Exported Mihomo YAML, Surge Profile, SIP002 URI, and Shadowrocket-compatible links; all files are `0600`; Mihomo YAML parses correctly; the Surge composite password matches Mihomo; SIP002 uses percent-encoded plaintext userinfo; Shadowrocket uses URL-safe Base64 userinfo and decodes to the same composite password; missing `EXPORT` confirmation is rejected with `400 confirmation_required`; an empty server scope is rejected with `400 invalid_servers` |
| 10 | Key rotation and independent device revocation | ✅ | ① Rotating a single device key succeeds; ② rotating the server key succeeds (server PSK and all active user PSKs switch atomically); ③ independently revoking one device succeeds while the other remains effective. Real sing-box client verification matrix: both pre-rotation and post-rotation invalidated configurations are rejected; the latest configuration and the configuration still valid after server rotation succeed over TCP/UDP |
| 11 | Simulate a bad configuration and verify automatic rollback | ✅ | On the test server, a temporary TCP listener occupied the candidate port to construct a candidate configuration that passes `sing-box check` but fails verification, then `relaycat-helper config.apply` was invoked directly. It returned `ok=false, code=apply_failed_rolled_back, rolled_back=true, previous_restored=true`; configuration SHA-256 exactly matches pre-rollback, and port and service state are restored; one new encrypted backup was added (no plaintext PSK) |
| 12 | Reboot the test server and verify proxy service recovery | ✅ | After reboot, SSH recovers; `relaycat-sing-box.service` is active and enabled; the TCP/UDP proxy ports listen automatically; after reboot, the real sing-box client verification matrix was run again: the latest configuration succeeds over TCP/UDP, and invalidated configurations remain rejected |
| 13 | Shut down RelayCat and verify the proxy service runs independently | ✅ | After stopping the local `relaycat serve` process, the test server proxy is unaffected; the latest configuration was verified again over TCP/UDP |
| 14 | Reopen RelayCat and verify Vault unlock | ✅ | After restart, `/api/status` returns `initialized=true, locked=true`; while locked, `/api/servers` returns `423 vault_locked`; wrong password returns `401`; correct password unlocks successfully; server/device/credential/task/audit data is intact; CLI backup/restore and independent unlock verification of the restored copy pass |

## Issues Found and Fixed During Acceptance

1. **Bootstrap script public-key newline count**: `base64 -d` output had no trailing newline, causing line count to be 0; fixed by appending a newline before validating a single line.
2. **`/etc/relaycat` directory permissions**: initially `root:root 0750`, which prevented `relaycat-sb` from traversing and reading the configuration; fixed to `root:relaycat-sb 0750`.
3. **Missing `AF_NETLINK` in the systemd sandbox**: `RestrictAddressFamilies` blocked sing-box from creating a netlink socket; after adding `AF_NETLINK` to the template, deployment/verification succeeded. On initial deployment failure, the helper stopped the service and removed the failed configuration as designed.
4. **Retry install entry point**: after the first deployment failure, the server state became `error`; added support for retrying install/deploy from the `error` state.
5. **Web static file routing**: fixed the index.html redirect loop and `/assets/*` path mapping.
6. **Frontend empty-node rendering**: fixed `replaceChildren(null)` displaying the literal `null` and nested table brackets on the server detail page.
7. **CLI export**: added `relaycat export`, hidden terminal password input, `EXPORT` confirmation, mandatory `0600` file creation, and no plaintext printing.
8. **Data directory lock**: `serve` and `restore` acquire an exclusive file lock to avoid multiple processes concurrently using the same data directory.
9. **Backup retention ordering**: backup cleanup sorting now uses full-precision modification time, preventing backups created within the same second from mistakenly deleting the newest backup due to ID sorting.

## RelayCat Artifacts on the Test Server at Acceptance Time (Left Running)

- Accounts: `relaycat`, `relaycat-sb`
- Files: `/usr/local/libexec/relaycat/{relaycat-helper,relaycat-remote,sing-box}`, `/etc/relaycat/{relaycat-owned.json,backup.key,sing-box/config.json}`, `/var/lib/relaycat/.ssh/authorized_keys`, `/var/lib/relaycat/backups/` (encrypted backups)
- `/etc/sudoers.d/relaycat`, `/etc/systemd/system/relaycat-sing-box.service` (enabled + active)
- Service: `relaycat-sing-box.service` listens on `*:18443` TCP+UDP and contains only the device users still effective at acceptance time
- Not modified: `sshd_config`, SSH port, existing administrator accounts, firewall, Nginx, DNS, Tailscale, and other services
- Temporary TCP/UDP echo services started during acceptance (bound only to `127.0.0.1` high ports), the port-occupying listener, and `/tmp` temporary files have all been cleaned up; the exported plaintext configurations and temporary scripts used for acceptance have been deleted.

## Acceptance Environment Notes and Limitations

- **External-path testing of the public proxy port was restricted**: the development machine's network environment has a transparent proxy/DNS interception, so a real end-to-end test from the development machine directly to the test server's public proxy port could not be completed; therefore the real sing-box client TCP/UDP verification in step 8 was performed locally on the test server against `127.0.0.1:18443`, while also relying on the helper's independent E2E verification through the running SS2022 inbound on each deployment. The test server confirmed that the proxy port listens correctly on TCP/UDP. Earlier acceptance versions did not handle UFW automatically; the current version automatically allows the proxy port's TCP/UDP when an active UFW is detected during deployment (see subsequent local verification), while cloud security groups and other firewalls still need to be opened by the user.
- **Secure Enclave**: the slot uses a real Secure Enclave P-256 hardware key token + ECDH and enables `UserPresence` access control; automated tests verify that the hardware rejects silent operations when the interaction context is disabled (`User interaction required`). A real Touch ID / system password prompt requires a human present to confirm; on unlock, the UI prompts `请在 Touch ID 或系统密码提示中确认…` (Please confirm in the Touch ID or system password prompt…).
- **YubiKey**: the Provider uses HMAC-SHA1 challenge-response on OTP slot 2 + HKDF; if the development environment has no physical YubiKey, runtime detection honestly shows the reason for unavailability; before use, the user must confirm that slot 2 is configured for touch-enabled challenge-response; RelayCat does not modify YubiKey configuration.
- **Local Vault**: the acceptance data directory and unlock credentials are kept only on the local machine and are not committed to the repository; after acceptance, a personal Vault can be re-initialized as needed.

## Subsequent Local Automated Verification (No Real Server Used)

- 2026-12-19: configuration export enhancements passed local Go unit/integration tests, `go vet`, frontend static checks, and headless Chrome page smoke tests, without touching a real server or real keys:
  - Mihomo YAML outputs `dns.fake-ip-filter` covering all proxy/existing-node domains (deduplicated and skipping IP literals); `ip-version` automatically determines `dual`/`ipv4`/`ipv6` via an injectable resolver;
  - Unified transit policy group (`include_all` / `selected` + `DIRECT`) and `dialer-proxy` / `underlying-proxy`, name/scope/cycle validation;
  - Existing/unmanaged nodes: encrypted Vault storage, redacted API/UI list responses, headless browser add/delete interaction, and inclusion in YAML/Surge/URI exports;
  - Output override configuration: `[YAML]` patch format (`proxies+` / `proxy-groups+` / `proxy-groups*` / `dns.fake-ip-filter+`, user-supplied target primary policy group, per-node Transit group) verified in single-device export, batch export, and CLI/API/UI;
  - Unicode output and server rename: flag emoji/Chinese remain native UTF-8 in YAML override patches and full configurations (parse round-trip consistent), `PATCH /api/servers/{id}` rename (supports Unicode, rejects invalid names, does not modify remote configuration, credential views reflect the renamed server, audit contains no keys);
  - Batch export merges multiple devices and existing nodes into a single YAML/conf (no longer packaged as ZIP), `EXPORT` second confirmation, audit contains no plaintext;
  - UFW automatic handling: when UFW is active, the helper only calls fixed `ufw allow <port>/tcp` and `<port>/udp` (idempotent, does not modify SSH/other rules, does not enable/reset UFW); inactive/not-installed UFW leaves rules untouched; `ufw status`/`ufw allow` failure returns `firewall_failed` without changing current configuration/service/backups; tests cover success, inactive, not installed, failure abort, and status parsing.
  - Bilingual Dashboard (2026-12-22): headless Chrome smoke verified English/Chinese lock screens, language switch updates `?lang=`, document language and preserves route/session; all main authenticated routes and existing-node modal render in English with no leftover Chinese UI text (except the `中文` autonym); `go test ./...`, `node --check` and forbidden-API checks pass.
  - This document contains no real server identifiers or plaintext keys.
