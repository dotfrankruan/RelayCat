# 🔨 编译

[English](BUILDING.md) | 简体中文

[← 返回 README](../README.zh-CN.md) · 相关文档：[架构](ARCHITECTURE.zh-CN.md) · [CLI](CLI.zh-CN.md) · [导出](EXPORT.zh-CN.md) · [运维](OPERATIONS.zh-CN.md) · [安全说明](../SECURITY.zh-CN.md)

## 支持平台

| 角色 | 平台 | 说明 |
| --- | --- | --- |
| 管理客户端 | macOS arm64 | 主要平台；默认 CGO 开启时 Secure Enclave Slot 可用（需要已登录且未锁屏的本地图形会话；每次解锁需要 Touch ID 或系统登录密码确认） |
| 管理客户端 | Linux amd64 / arm64 | 纯 Go 静态构建（`CGO_ENABLED=0`），Secure Enclave 显示为不可用并说明原因 |
| 被管理服务器 | Linux amd64 / arm64 + systemd + OpenSSH | 主要支持 Debian/Ubuntu 等现代 systemd 发行版；需要 `base64`、`gzip`、`systemctl`、`visudo`、`sudo`、`useradd`、`groupadd` |

第一阶段不管理 OpenWrt、容器内无 systemd 系统、非 Linux 服务器。

## 编译方法

要求 Go 1.26+（开发使用 Go 1.27）、`make`、`gzip`。交叉编译 Linux helper 不需要 CGO。

```bash
make artifacts   # 重新生成 internal/artifacts/bin/linux_{amd64,arm64}/relaycat-{helper,remote}.gz
make build       # 生成 bin/relaycat（当前平台，macOS 上 CGO 用于 Secure Enclave）
make build-linux # 生成 bin/relaycat-linux-amd64 与 bin/relaycat-linux-arm64（CGO_ENABLED=0）
make test        # go test ./...
make race        # go test -race ./...
make vet         # go vet ./...
make fuzz        # 各 Fuzz 目标各运行 10 秒
```

### Makefile 目标

| 目标 | 说明 |
| --- | --- |
| `make artifacts` | 重新生成 `internal/artifacts/bin/linux_{amd64,arm64}/relaycat-{helper,remote}.gz` |
| `make build` | 生成当前平台的 `bin/relaycat`；macOS 上 CGO 用于 Secure Enclave |
| `make build-linux` | 以 `CGO_ENABLED=0` 生成 `bin/relaycat-linux-amd64` 与 `bin/relaycat-linux-arm64` |
| `make test` | 运行 `go test ./...` |
| `make race` | 运行 `go test -race ./...` |
| `make vet` | 运行 `go vet ./...` |
| `make fuzz` | 各 Fuzz 目标各运行 10 秒 |

### 内嵌产物与固定 sing-box

`bin/relaycat` 内嵌前端资产与用于 Linux amd64/arm64 的 helper/remote。`sing-box` 版本在源码中固定为 **v1.14.9**，对应官方发行包 SHA-256 固定在 `internal/singbox/release.go`：

| 架构 | 官方发行包 | SHA-256 |
| --- | --- | --- |
| linux/amd64 | `sing-box-1.14.9-linux-amd64.tar.gz` | `24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33` |
| linux/arm64 | `sing-box-1.14.9-linux-arm64.tar.gz` | `4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505` |

上游该版本没有单独的签名或 checksum 附件，因此 RelayCat 将人工审核后计算的摘要固定在源码中；安装时只接受与固定版本、固定大小、固定 SHA-256 完全匹配的官方 GitHub Release 归档，并安全解包单个 `sing-box` 可执行文件。不执行 `curl | sh`，不覆盖其他路径下的 sing-box。

CGO 与 Secure Enclave 说明：

- 默认 macOS 构建开启 CGO，因此 macOS Secure Enclave Slot 可用（需要已登录且未锁屏的本地图形会话；每次解锁需要 Touch ID 或系统登录密码确认）。
- Linux 构建使用 `CGO_ENABLED=0`，Secure Enclave 显示为不可用并说明原因。
- 交叉编译 Linux helper/remote 不需要 CGO；生成的静态二进制以 gzip 产物形式嵌入主程序。

测试覆盖与命令见 [OPERATIONS.zh-CN.md](OPERATIONS.zh-CN.md#测试)。
