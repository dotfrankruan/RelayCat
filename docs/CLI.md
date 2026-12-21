# 💻 CLI

English | [简体中文](CLI.zh-CN.md)

[← Back to README](../README.md) · Related: [Architecture](ARCHITECTURE.md) · [Building](BUILDING.md) · [Export](EXPORT.md) · [Operations](OPERATIONS.md) · [Security Policy](../SECURITY.md)

## Usage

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

See [EXPORT.md](EXPORT.md) for export formats, entry policy details, existing nodes, output override, and API fields.

## First-Run Walkthrough (Dashboard)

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

See [OPERATIONS.md](OPERATIONS.md) for backup/restore, deployment/uninstall, testing, and known limitations.
