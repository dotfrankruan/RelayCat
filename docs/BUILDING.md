# 🔨 Building

English | [简体中文](BUILDING.zh-CN.md)

[← Back to README](../README.md) · Related: [Architecture](ARCHITECTURE.md) · [CLI](CLI.md) · [Export](EXPORT.md) · [Operations](OPERATIONS.md) · [Security Policy](../SECURITY.md)

## Supported Platforms

| Role | Platform | Notes |
| --- | --- | --- |
| Management client | macOS arm64 | Primary platform; Secure Enclave Slot is available when CGO is enabled (the default), requiring a logged-in, unlocked local graphical session; each unlock requires Touch ID or system login password confirmation |
| Management client | Linux amd64 / arm64 | Pure-Go static build (`CGO_ENABLED=0`); Secure Enclave is shown as unavailable with the reason |
| Managed server | Linux amd64 / arm64 + systemd + OpenSSH | Primarily supports modern systemd distributions such as Debian/Ubuntu; requires `base64`, `gzip`, `systemctl`, `visudo`, `sudo`, `useradd`, `groupadd` |

Phase 1 does not manage OpenWrt, containers without systemd, or non-Linux servers.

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

### Makefile Targets

| Target | Description |
| --- | --- |
| `make artifacts` | Regenerates `internal/artifacts/bin/linux_{amd64,arm64}/relaycat-{helper,remote}.gz` |
| `make build` | Builds `bin/relaycat` for the current platform; CGO is used on macOS for Secure Enclave |
| `make build-linux` | Builds `bin/relaycat-linux-amd64` and `bin/relaycat-linux-arm64` with `CGO_ENABLED=0` |
| `make test` | Runs `go test ./...` |
| `make race` | Runs `go test -race ./...` |
| `make vet` | Runs `go vet ./...` |
| `make fuzz` | Runs each Fuzz target for 10 seconds |

### Embedded Artifacts and Pinned sing-box

`bin/relaycat` embeds frontend assets and helper/remote binaries for Linux amd64/arm64. The `sing-box` version is pinned in source to **v1.14.9**, and the corresponding official release package SHA-256 is pinned in `internal/singbox/release.go`:

| Architecture | Official release package | SHA-256 |
| --- | --- | --- |
| linux/amd64 | `sing-box-1.14.9-linux-amd64.tar.gz` | `24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33` |
| linux/arm64 | `sing-box-1.14.9-linux-arm64.tar.gz` | `4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505` |

The upstream release has no separate signature or checksum asset for this version, so RelayCat pins manually reviewed and computed digests in the source; installation only accepts official GitHub Release archives that exactly match the pinned version, size, and SHA-256, and safely extracts the single `sing-box` executable. It does not run `curl | sh` and does not overwrite sing-box at any other path.

For CGO and Secure Enclave notes:

- The default macOS build enables CGO so the macOS Secure Enclave Slot is available (requires a logged-in, unlocked local graphical session; each unlock requires Touch ID or system login password confirmation).
- Linux builds use `CGO_ENABLED=0`; Secure Enclave is shown as unavailable with the reason.
- Cross-compiling the Linux helper/remote does not require CGO; the resulting static binaries are embedded in the main executable as gzip artifacts.

See [OPERATIONS.md](OPERATIONS.md#testing) for testing coverage and commands.
