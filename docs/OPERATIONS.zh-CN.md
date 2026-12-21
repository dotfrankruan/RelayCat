# 🛠️ 运维

[English](OPERATIONS.md) | 简体中文

[← 返回 README](../README.zh-CN.md) · 相关文档：[架构](ARCHITECTURE.zh-CN.md) · [编译](BUILDING.zh-CN.md) · [CLI](CLI.zh-CN.md) · [导出](EXPORT.zh-CN.md) · [安全说明](../SECURITY.zh-CN.md)

## 备份与恢复

### 备份

```bash
./bin/relaycat backup --data-dir ~/.relaycat --out /secure/path/relaycat-$(date +%Y%m%d).rcbackup
```

- 可在 `relaycat serve` 运行时执行（SQLite WAL 一致快照，包含尚未 checkpoint 的最新写入）。
- 文件模式固定 `0600`，默认拒绝覆盖；`--force` 才允许覆盖。
- 备份包含：`vault_meta`、`key_slots`（各解锁方式的包装后 Master Key）、`records`（全部密文业务记录）、`audit_events`、`schema_migrations`。
- **不包含**：明文 Master Key、Vault 密码、恢复码、明文 PSK 或 SSH 私钥。SQLite 文件头/表结构、服务器主机名等少量审计事件文本不是秘密，但可能透露元数据。
- 备份必须与至少一个解锁凭据（Vault 密码、恢复码或硬件密钥）分开保存；没有解锁凭据备份无法恢复。

### 恢复

```bash
# 先停止正在运行的 RelayCat（serve 持有排他锁时 restore 会拒绝）
./bin/relaycat restore --data-dir ~/.relaycat --in /secure/path/relaycat-20261217.rcbackup --force
./bin/relaycat serve
```

- `restore` 先只读校验：SQLite 文件头、`PRAGMA quick_check`、Schema 版本不高于当前二进制、核心表存在；任何失败都不会触碰现有数据库。
- 目标已存在时必须 `--force`：旧数据库及其 `-wal`/`-shm` 会被重命名为 `*.pre-restore-<UTC timestamp>` 保留而非删除，然后将通过校验的副本以 `0600` 原子安装。
- 恢复旧 Schema 版本的备份后，下次 `serve` 启动会执行前向 migration。
- 恢复后 Vault 仍保持锁定，需要使用原 Vault 密码/恢复码/硬件槽位解锁。解锁方式的硬件密钥（Secure Enclave 令牌）绑定原机器硬件；YubiKey/恢复码/密码可跨机器使用。

### 远端配置备份

- 每次成功替换前的远端配置以 AES-256-GCM 加密保存于 `/var/lib/relaycat/backups/backup-<16hex>.rcb`（`root:root 0600`，密钥 `/etc/relaycat/backup.key` `0600` 仅 root 可读），最多 10 份。
- 失败自动回滚使用内存中的上一版本配置并恢复原文件；`config.rollback` 操作可从指定加密备份恢复并走完整验证/失败回滚流程。

## 服务部署与卸载

### 部署产物（仅限 RelayCat 专属路径/名称）

- 系统账户：`relaycat`（管理账户，密码锁定）、`relaycat-sb`（sing-box 服务账户，nologin）
- 目录/文件：`/usr/local/libexec/relaycat/{relaycat-helper,relaycat-remote,sing-box}`、`/etc/relaycat/`（`relaycat-owned.json`、`backup.key`、`sing-box/config.json`）、`/var/lib/relaycat/`（`.ssh/authorized_keys`、`backups/`）
- `/etc/sudoers.d/relaycat`
- `/etc/systemd/system/relaycat-sing-box.service`
- 不新增公网管理端口；不修改 sshd、现有 Nginx/DNS/其他服务；不启用/禁用/重置防火墙，仅在部署时对已启用的 UFW 追加代理端口 TCP/UDP allow 规则。

### 卸载（在目标服务器上以管理员执行；先确认不再需要代理）

```bash
# 1. 停止并禁用 RelayCat 代理服务
sudo systemctl disable --now relaycat-sing-box.service
sudo rm -f /etc/systemd/system/relaycat-sing-box.service
sudo systemctl daemon-reload

# 2. 移除受限 helper / 远程处理程序 / 管理公钥 / sudoers
sudo rm -f /etc/sudoers.d/relaycat
sudo rm -f /usr/local/libexec/relaycat/relaycat-helper \
           /usr/local/libexec/relaycat/relaycat-remote \
           /usr/local/libexec/relaycat/sing-box

# 3. 如需彻底清除配置与加密备份（不可恢复，请先按需保留）
sudo rm -rf /etc/relaycat /var/lib/relaycat

# 4. 删除 RelayCat 专用账户（仅当确认无其他用途）
sudo userdel relaycat-sb 2>/dev/null || true
sudo userdel -r relaycat 2>/dev/null || true
sudo rmdir /usr/local/libexec/relaycat 2>/dev/null || true
```

本机卸载：停止 `relaycat serve`，删除二进制与数据目录（`~/.relaycat`）。删除前先确认已有加密备份和 Vault 解锁凭据；删除数据目录将永久丢失 Vault。不要删除不属于 RelayCat 的账户、目录或其他服务的配置。

## 测试

```bash
go test ./...           # 单元/集成测试
go test -race ./...     # 竞态检测
go vet ./...            # 静态检查
make fuzz               # 各 Fuzz 目标 10 秒
```

覆盖要点：

- **加密**：XChaCha20-Poly1305 加解密、随机 nonce 唯一性、错误密钥/AAD、逐区域篡改截断、Argon2id 确定性/参数边界/标定、HKDF、内存擦除辅助函数。
- **Vault**：默认锁定、错误密码、锁定回调、密文 AAD 替换、数据库不出现明文、修改密码只重包装（业务记录密文不变）、Recovery/YubiKey（HMAC-SHA1 响应模拟）/Secure Enclave（可用时真实硬件；`UserPresence` 策略与关闭交互时被硬件拒绝的验证；真实 Touch ID 交互解锁可通过 `RELAYCAT_TEST_SE_UNLOCK=1` 手动启用）槽位、最后槽位保护、能力不可用原因。
- **数据库**：从零迁移、v1→最新升级、幂等、拒绝新版本/降级、审计排序与游标、文件权限、备份快照。
- **SSH**：固定 Host Key、匹配/变化检测、捕获探测指纹、认证失败不泄露指纹、ECDSA P-521 独立密钥、Agent 空/有密钥、地址/端口/用户名注入校验。
- **引导**：脚本包含 restrict/forced command/sudoers 精确规则/沙箱单元且不触碰 sshd 配置；非法输入拒绝；通过真实 SSH 通道的引导流程测试。
- **协议/Helper**：严格 JSON、未知操作/字段/尾随数据、非白名单参数、非固定版本拒绝、路径穿越备份 ID、参数白名单；模拟 `sing-box check` 失败、重启失败、验证失败三类自动回滚；首次部署失败清理；备份加密/篡改/清理；安装 SHA-256 失败。
- **配置生成/导出**：Mihomo YAML（`dns.fake-ip-filter` 覆盖所有代理服务器域名且跳过 IP、`ip-version` 自动判断、`dialer-proxy`、`[YAML]` 覆写补丁结构、国旗/emoji 原样 UTF-8 输出）、Surge（`underlying-proxy`）、统一入口策略组（`include_all` / `selected` + `DIRECT`、排除正则转义）、多设备合并单文件、已有节点加密 CRUD 与导出、服务器重命名 API/UI、逐个导出秘密隔离、SIP002/SIP022、Shadowrocket、IPv6 与编码、环检测、非法密钥/主机/端口、URI 解析错误与 Fuzz。
- **SS2022**：16/32 字节严格长度、跨算法拒绝、非法 Base64、组合密码解析、SIP023 用户名与 Fuzz。
- **Provision**：授权失败清理、设备密钥轮换失败保留旧密钥、服务器密钥轮换失败保留全部旧密钥、多服务器停用失败补偿、启用/撤销、独立撤销单凭据失败保留访问。
- **任务**：队列执行、并发上限 2、失败/回滚标记、Panic 捕获、重启后中断任务标记失败。
- **Web 安全**：Host/Origin/DNS Rebinding/CSRF/Cookie 标志/CSP/安全头/请求体限制/限速与锁定后 423/恢复码槽位 API/导出二次确认与作用域/修改密码会话轮换/自动锁定。
- **备份 CLI**：`VACUUM INTO` 快照（含未 checkpoint 的 WAL）、0600、默认拒绝覆盖、拒绝损坏/非 RelayCat 文件、`--force` 保留旧库、恢复验证失败不改动目标。

## 已知限制

- **YubiKey 硬件实机验证未完成**：Provider 通过 `ykman otp calculate` 完成真实硬件 HMAC-SHA1 challenge-response + HKDF 包装，并用模拟 ykman 响应测试；开发环境没有物理 YubiKey，无法做硬件实机验收。能力检测会如实显示 `未检测到 YubiKey`。
- **Secure Enclave 依赖会话状态与 UserPresence**：槽位使用真实 Secure Enclave P-256 密钥令牌 + ECDH，并强制 `UserPresence`：每次解锁都会要求 Touch ID 或 macOS 登录密码确认（禁用 Touch ID 复用窗口）。自动化测试在关闭交互上下文时验证硬件返回 `User interaction required`；真实 Touch ID/密码弹窗需要人工在场确认，可通过 `RELAYCAT_TEST_SE_UNLOCK=1` 运行交互测试。当 macOS 登录会话锁屏/未激活图形会话时，Secure Enclave 可能返回 `OSStatus -25308`，RelayCat 会如实显示不可用。Secure Enclave 令牌不可跨机器迁移；升级前注册的未启用 UserPresence 的旧槽位会被拒绝并提示重新注册。
- **Linux 构建不提供 Secure Enclave**：`CGO_ENABLED=0` 静态构建中该能力明确报告仅 macOS + CGO 可用。
- **单个密码槽位**：密码修改是替换现有密码槽位；额外解锁方式通过 YubiKey / Secure Enclave / Recovery 槽位添加。
- **YubiKey 槽位仅支持 OTP 槽位 2 的 HMAC-SHA1 challenge-response**，不自动配置 YubiKey。
- **手动历史版本回滚未在 UI 提供**：部署失败时自动回滚到上一版本，并提供「重新部署当前配置」按 Vault 当前状态重建；历史版本仅展示，避免恢复旧配置时与 Vault 中密钥/撤销状态不一致。`config.rollback` 操作在 helper 层可用，但 UI/API 不提供任意旧版本回滚。
- **成功部署的 E2E 验证默认只使用一个活跃 SIP023 用户**（配置中排序最前用户）验证 TCP+UDP；实际客户端验收覆盖了多设备。
- **UFW 与云防火墙范围**：部署时若检测到已启用的 UFW，helper 会自动放行所选代理端口的 TCP/UDP；若 UFW 未启用则只做提示不修改规则（启用 UFW 前需手动放行端口）。RelayCat 不会启用/禁用/重置 UFW，也不会修改云安全组、外部硬件防火墙或 firewalld/nftables/iptables 自定义规则；这些仍需用户自行放行。默认代理端口从 18443 起，不使用 80/443。
- **升级远端 helper**：服务器上已安装的 `relaycat-helper` 是引导时嵌入的静态二进制，不会自动在线升级；更新 RelayCat 后若需获得新的 helper 行为（例如 UFW 自动放行），需重新执行引导流程/重新注册该服务器或安装新 helper。
- **管理端当前一次运行一个实例**（数据目录文件锁）；不支持多实例共享同一 Vault 的高可用。
- **已有节点无法远程管理**：手动添加的外部节点仅保存凭据并参与导出，不提供部署、轮换、撤销或连通性验证；请自行保管有效凭据。
- **`ip-version` 依赖本机解析结果**：域名节点由本机系统 DNS 探测 A/AAAA 记录；解析失败时输出 `dual` 由客户端决定。若需要强制特定协议族，请使用 IP 字面量或在客户端配置中调整。
- **备份/导出仅面向单机本地操作**；不提供云同步。
- **仅支持 systemd Linux 服务器**，不管理 OpenWrt/容器/非 Linux。
- **公网测试端点限制**：开发工作机所在网络使用 fake-IP DNS/透明代理，未能在本机直接通过域名直连测试服务器公网 18443 完成外部链路测试；实际验收通过在测试服务器本机使用真实 sing-box 客户端连接 `127.0.0.1:18443` 以及 helper 内建 E2E 验证完成。服务器上端口监听于 `*:18443`（TCP+UDP）。
- **SS2022 本身不提供前向保密性**；详见 [SECURITY.zh-CN.md](../SECURITY.zh-CN.md)。

## 验收记录

真实测试服务器的脱敏验收步骤与结果记录在 [docs/ACCEPTANCE.zh-CN.md](ACCEPTANCE.zh-CN.md)。未完成事项与限制记录在 [TASKS.zh-CN.md](../TASKS.zh-CN.md)。
