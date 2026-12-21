<p align="center">
  <img src="docs/assets/logo.svg" width="150" alt="RelayCat logo">
</p>

<h1 align="center">🐱 RelayCat</h1>

<p align="center">
  <strong>Local-first、无 Agent 的代理服务器管理工具 —— 单一二进制，零云端。</strong><br>
  通过服务器现有的 SSH 服务管理多台 Linux 主机，在本地 Dashboard 部署 sing-box + Shadowsocks 2022（SIP023）。
</p>

<p align="center">
  <a href="README.md">English</a> | 简体中文
</p>

<p align="center">
  🔐 Local-first &nbsp;·&nbsp; 🛰️ 无 Agent SSH &nbsp;·&nbsp; 🧳 单一 Go 二进制 &nbsp;·&nbsp; 🌍 English / 简体中文 &nbsp;·&nbsp; 🚫 无云端、无遥测
</p>

RelayCat 是 **FRANDUSTRY LIMITED** 旗下的开源代理服务器管理工具，面向个人与小团队。它用一个本地 Go 单一可执行文件（内嵌原生 JS Dashboard）管理多台通过现有 OpenSSH 服务接入的 Linux 服务器；远端无需常驻 Agent、不新增公网管理端口、不依赖外部 CDN。敏感数据保存在本地加密 Vault 中；即使本机关机，远端 sing-box 代理服务仍由 systemd 独立运行。

> 🎯 **当前范围（Phase 1–5）：** 仅支持 `2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm`、TCP + UDP relay、SIP023 多用户。不引入其他代理协议。

## ✨ 核心特性

- 🔐 **加密 Vault** — 本地 SQLite 中的 Envelope Encryption（Argon2id + XChaCha20-Poly1305）；支持密码、YubiKey、macOS Secure Enclave（Touch ID / 登录密码）或一次性恢复码解锁。每次启动默认锁定。
- 🛰️ **无 Agent SSH 管理** — 使用系统 SSH Agent 与固定 Host Key 校验；每台服务器拥有独立的 ECDSA P-521 管理密钥和受限强制命令处理程序。
- 🧩 **按设备独立的 SIP023 密钥** — 每个「设备 × 服务器」组合都有独立的 SIP023 用户名与用户 PSK；可安全轮换设备/服务器密钥或单独撤销某条凭据。
- 🔄 **事务化部署与回滚** — check → 加密备份 → 原子替换 → 重启 → 真实 TCP/UDP E2E 验证 → 失败自动回滚。
- 📤 **灵活的客户端导出** — 支持 Mihomo YAML、Surge Profile、SIP002/SIP022 URI 与 Shadowrocket 兼容链接；包含 `fake-ip-filter`、`ip-version`、统一入口策略、已有/外部节点、多设备合并导出以及 `[YAML]` 覆写补丁。
- 🧱 **UFW 自动化** — 当 UFW 已启用时，root helper 仅为 RelayCat 代理端口追加 TCP/UDP allow 规则；不会启用、禁用或重置 UFW。
- 🌍 **双语 Dashboard** — 支持 English / 简体中文 并带语言切换；文档默认英文，同时保留中文版本。
- 💻 **实用 CLI** — 一个二进制包含 `serve`、`version`、`doctor`、`backup`、`restore` 与 `export`。
- 📦 **单一二进制、离线友好** — 内嵌前端资源与 Linux 静态 helper/remote 二进制；固定 sing-box v1.14.9 并校验 SHA-256，不执行 `curl | sh`。

## 🚀 快速开始

```bash
make build            # 生成 bin/relaycat（macOS 上 CGO 启用 Secure Enclave）
./bin/relaycat serve  # 监听 http://127.0.0.1:8787 ，数据目录 ~/.relaycat
```

打开 **http://127.0.0.1:8787/**，按五步完成：

1. 🔐 **创建 Vault** — 设置应急密码（至少 12 个字符），可按需同时注册 Secure Enclave 和/或 YubiKey。
2. 🖥️ **添加服务器** — 通过 SSH Agent 认证，核对并重新粘贴 Host Key 指纹，确认 sudo 引导。
3. 📦 **安装并部署** — 安装固定版本 sing-box v1.14.9，部署首份 SS2022 配置。
4. 📱 **添加设备** — 创建设备并授权服务器，每台设备获得独立的 SIP023 凭据。
5. 📤 **导出配置** — 选择 Mihomo/Surge/URI/Shadowrocket、节点与可选入口策略，输入 `EXPORT` 二次确认后导出。

需要完整流程、参数或排查说明？请看 [CLI 指南](docs/CLI.zh-CN.md#首次启动流程dashboard) 与 [编译指南](docs/BUILDING.zh-CN.md)。

## 📚 文档

| 📖 文档 | 内容 |
| --- | --- |
| 🏗️ [架构](docs/ARCHITECTURE.zh-CN.md) | 架构图、Vault 设计、SSH 权限模型、远程协议与受限 Helper、Provisioning、SS2022 设备模型、Dashboard 安全 |
| 🔨 [编译](docs/BUILDING.zh-CN.md) | 支持平台、Makefile 目标、CGO/Secure Enclave 说明、内嵌产物、固定 sing-box 摘要 |
| 💻 [CLI](docs/CLI.zh-CN.md) | 全部命令与参数、备份/恢复/导出行为、首次启动 Dashboard 流程 |
| 📤 [导出](docs/EXPORT.zh-CN.md) | 格式对比、`fake-ip-filter`、`ip-version`、入口策略、已有节点、`[YAML]` 覆写、单设备/批量导出 API、服务器重命名 |
| 🛠️ [运维](docs/OPERATIONS.zh-CN.md) | 备份与恢复、部署与卸载、测试、已知限制 |
| 🛡️ [安全说明](SECURITY.zh-CN.md) | 完整安全模型、威胁边界、密码学说明、漏洞报告方式 |
| 📋 [任务清单](TASKS.zh-CN.md) | 实现清单与未完成/延后事项 |
| ✅ [验收记录](docs/ACCEPTANCE.zh-CN.md) | 真实测试服务器的脱敏验收步骤与结果 |

## ⚠️ 注意事项

- 🏠 **Local-first、无遥测** — 不依赖任何 FRANDUSTRY 云端服务，没有云端账户、遥测或外部 CDN；导出不会上传到第三方订阅转换服务。
- 🔒 **Vault 默认锁定** — 每次启动都处于锁定状态；解锁后 Master Key 只存在于进程内存，空闲自动锁定默认 15 分钟。
- 🖧 **Dashboard 仅限 loopback** — `serve` 只接受 `127.0.0.1`、`::1` 或 `localhost`；`0.0.0.0` 等其他地址会被拒绝。
- 🧱 **UFW 范围与 helper 升级** — RelayCat 仅对已启用的 UFW 追加代理端口 TCP/UDP allow 规则；不会触碰云安全组、firewalld/nftables/iptables 规则或 SSH/防火墙配置。远端 `relaycat-helper` 不会自动在线升级 —— 需重新执行引导流程或重新注册服务器以获取新的 helper 行为。详见 [已知限制](docs/OPERATIONS.zh-CN.md#已知限制)。
- 🔑 **Secure Enclave 需要未锁定的 macOS 会话** — 仅在 macOS arm64 + CGO 构建中可用；每次解锁都需要 Touch ID 或 macOS 登录密码确认。Linux 构建会如实显示不可用。
- 🧪 **YubiKey** — 开发环境未完成真实硬件验收（使用模拟 `ykman` 响应测试）；能力检测会在未检测到 YubiKey 时明确提示。

## 📄 许可证

RelayCat 采用 **GNU Affero General Public License v3.0（AGPL-3.0）** 授权。

Copyright (c) 2026 FRANDUSTRY LIMITED。

完整许可证文本见 [LICENSE](LICENSE)。在适用法律允许的范围内，本程序按「现状」提供，**不附带任何担保**。
