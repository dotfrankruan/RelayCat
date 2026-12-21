<p align="center">
  <img src="docs/assets/logo.svg" width="150" alt="RelayCat logo">
</p>

<h1 align="center">🐱 RelayCat</h1>

<p align="center">
  <strong>Local-first, agentless proxy server management — one binary, zero cloud.</strong><br>
  Manage Linux servers over their existing SSH service and deploy sing-box + Shadowsocks 2022 (SIP023) from a local Dashboard.
</p>

<p align="center">
  English | <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  🔐 Local-first &nbsp;·&nbsp; 🛰️ Agentless SSH &nbsp;·&nbsp; 🧳 Single Go binary &nbsp;·&nbsp; 🌍 English / 简体中文 &nbsp;·&nbsp; 🚫 No cloud, no telemetry
</p>

RelayCat is an open-source proxy server management tool by **FRANDUSTRY LIMITED** for individuals and small teams. A single local Go executable with an embedded vanilla JS Dashboard manages multiple Linux servers through their existing OpenSSH service, with no remote agent, no extra public management port, and no external CDN. Sensitive data lives in an encrypted local Vault, and remote sing-box services keep running independently under systemd even when your laptop is offline.

> 🎯 **Scope (Phase 1–5):** `2022-blake3-aes-128-gcm` and `2022-blake3-aes-256-gcm`, TCP + UDP relay, SIP023 multi-user. No other proxy protocols are introduced.

## ✨ Key Features

- 🔐 **Encrypted Vault** — Envelope Encryption (Argon2id + XChaCha20-Poly1305) in local SQLite; unlock with password, YubiKey, macOS Secure Enclave (Touch ID / login password), or one-time recovery code. Locked by default on every start.
- 🛰️ **Agentless SSH management** — Uses your system SSH Agent and pinned Host Key verification; each server gets its own ECDSA P-521 management key and a restricted forced-command handler.
- 🧩 **Per-device SIP023 keys** — Every device × server pair receives an independent SIP023 username and user PSK; rotate device/server keys or revoke a single credential safely.
- 🔄 **Transactional deploy & rollback** — Check → encrypted backup → atomic replace → restart → real TCP/UDP E2E verification → automatic rollback on failure.
- 📤 **Flexible client exports** — Mihomo YAML, Surge Profile, SIP002/SIP022 URI, and Shadowrocket-compatible links, with `fake-ip-filter`, `ip-version`, unified entry policy, existing/unmanaged nodes, batch merged export, and `[YAML]` override patches.
- 🧱 **UFW automation** — When UFW is active, the root helper adds TCP/UDP allow rules only for the RelayCat proxy port; it never enables, disables, or resets UFW.
- 🌍 **Bilingual Dashboard** — English / 简体中文 with a language switcher; English docs are the default, with Chinese editions kept alongside.
- 💻 **Handy CLI** — `serve`, `version`, `doctor`, `backup`, `restore`, and `export` — all in one binary.
- 📦 **Single binary & offline-friendly** — Embedded frontend assets and static Linux helper/remote binaries; pinned sing-box v1.14.9 with SHA-256 verification and no `curl | sh`.

## 🚀 Quick Start

```bash
make build            # build bin/relaycat (CGO on macOS enables Secure Enclave)
./bin/relaycat serve  # http://127.0.0.1:8787 , data directory ~/.relaycat
```

Open **http://127.0.0.1:8787/** and follow five steps:

1. 🔐 **Create your Vault** — set an emergency password (≥12 characters) and optionally register Secure Enclave and/or YubiKey.
2. 🖥️ **Add a server** — authenticate via your SSH Agent, verify and re-paste the Host Key fingerprint, confirm sudo bootstrap.
3. 📦 **Install & deploy** — install pinned sing-box v1.14.9 and deploy your first SS2022 configuration.
4. 📱 **Add devices** — create devices, authorize servers, and let each device receive its own SIP023 credentials.
5. 📤 **Export configs** — pick Mihomo/Surge/URI/Shadowrocket, choose nodes and optional entry policy, type `EXPORT` to confirm.

Need the full walkthrough, flags, or troubleshooting? See the [CLI guide](docs/CLI.md#first-run-walkthrough-dashboard) and [Building guide](docs/BUILDING.md).

## 📚 Documentation

| 📖 Document | What's inside |
| --- | --- |
| 🏗️ [Architecture](docs/ARCHITECTURE.md) | Architecture diagram, Vault design, SSH privilege model, remote protocol & restricted helper, provisioning, SS2022 device model, Dashboard security |
| 🔨 [Building](docs/BUILDING.md) | Supported platforms, Makefile targets, CGO/Secure Enclave notes, embedded artifacts, pinned sing-box digests |
| 💻 [CLI](docs/CLI.md) | All commands and flags, backup/restore/export behavior, first-run Dashboard walkthrough |
| 📤 [Export](docs/EXPORT.md) | Format comparison, `fake-ip-filter`, `ip-version`, entry policy, existing nodes, `[YAML]` override, single/batch export APIs, server rename |
| 🛠️ [Operations](docs/OPERATIONS.md) | Backup & restore, deployment & uninstall, testing, known limitations |
| 🛡️ [Security Policy](SECURITY.md) | Full security model, threat boundaries, cryptographic notes, vulnerability reporting |
| 📋 [Tasks](TASKS.md) | Implementation checklist and unfinished/deferred items |
| ✅ [Acceptance Record](docs/ACCEPTANCE.md) | Redacted real-server acceptance steps and results |

## ⚠️ Good to Know

- 🏠 **Local-first, no telemetry** — No FRANDUSTRY cloud service, cloud accounts, telemetry, or external CDN. Exports never upload to third-party subscription converters.
- 🔒 **Vault locked by default** — Every start begins locked; the Master Key lives only in process memory while unlocked, and idle auto-lock defaults to 15 minutes.
- 🖧 **Loopback-only Dashboard** — `serve` accepts only `127.0.0.1`, `::1`, or `localhost`; `0.0.0.0` and other addresses are rejected.
- 🧱 **UFW scope & helper upgrades** — RelayCat only appends TCP/UDP allow rules for the proxy port to an active UFW; cloud security groups, firewalld/nftables/iptables rules, and SSH/firewall configuration are untouched. The remote `relaycat-helper` is not auto-upgraded online — re-run bootstrap or re-register the server to pick up new helper behavior. See [Known Limitations](docs/OPERATIONS.md#known-limitations).
- 🔑 **Secure Enclave needs an unlocked macOS session** — Available only on macOS arm64 with CGO; every unlock requires Touch ID or your macOS login password. Linux builds report it as unavailable.
- 🧪 **YubiKey** — Real-hardware validation was not completed in the development environment (simulated `ykman` responses are tested); capability detection reports when no YubiKey is found.

## 📄 License

RelayCat is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.

Copyright (c) 2026 FRANDUSTRY LIMITED.

See [LICENSE](LICENSE) for the full license text. This program is distributed **without any warranty**, to the extent permitted by applicable law.
