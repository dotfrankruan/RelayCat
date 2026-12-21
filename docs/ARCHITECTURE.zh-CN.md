# 🏗️ 架构

[English](ARCHITECTURE.md) | 简体中文

[← 返回 README](../README.zh-CN.md) · 相关文档：[编译](BUILDING.zh-CN.md) · [CLI](CLI.zh-CN.md) · [导出](EXPORT.zh-CN.md) · [运维](OPERATIONS.zh-CN.md) · [安全说明](../SECURITY.zh-CN.md)

本文介绍 RelayCat 的架构、Vault 设计、SSH 权限模型、远程执行协议、Proxy Provisioning、SS2022 密钥与设备模型、Web Dashboard 安全以及安全/威胁模型摘要。

## 架构

```text
┌──────────────────────────── 本机（macOS / Linux） ────────────────────────────┐
│  relaycat 单一可执行文件                                                      │
│                                                                              │
│  ┌──────────────┐   loopback HTTP    ┌────────────────────────────────────┐  │
│  │ Web Dashboard│◄──── 127.0.0.1 ───►│ internal/server                    │  │
│  │ go:embed 静态资源│                  │ Host/Origin/CSRF/CSP/限速/自动锁定 │  │
│  └──────────────┘                    └───────────────┬────────────────────┘  │
│                                                      │                       │
│  ┌──────────────┐  ┌───────────────┐  ┌──────────────▼─────────────┐         │
│  │ Vault        │◄─┤ SQLite (WAL)  │  │ Provision / Tasks          │         │
│  │ Argon2id +   │  │ 仅存密文记录   │  │ 部署、回滚、轮换、撤销、补偿  │         │
│  │ XChaCha20    │  └───────────────┘  └──────────────┬─────────────┘         │
│  │ Key Slots    │                                    │                       │
│  └──────────────┘                    ┌───────────────▼────────────────────┐  │
│                                      │ Export（Mihomo/Surge/SIP002/SR）     │  │
│                                      └───────────────┬────────────────────┘  │
└──────────────────────────────────────────────────────┼───────────────────────┘
                                                       │ 已有 SSH 服务（唯一管理传输层）
                              ┌────────────────────────▼───────────────────────┐
                              │ 被管理 Linux 服务器（systemd）                  │
                              │                                                │
                              │  sshd :22（或既有自定义端口）                 │
                              │   └─ relaycat 账户（密码锁定，仅允许该专用密钥）   │
                              │       authorized_keys:                         │
                              │       restrict,command="/usr/local/libexec/    │
                              │         relaycat/relaycat-remote"              │
                              │       └─ sudo -n relaycat-helper（唯一 sudo 权限）│
                              │           └─ /usr/local/libexec/relaycat/       │
                              │              relaycat-helper（root:root 0755）   │
                              │              · 固定允许操作、严格类型校验          │
                              │              · sing-box 固定版本 + SHA-256 校验   │
                              │              · AES-256-GCM 加密配置备份           │
                              │              · check → 备份 → 原子替换 → 重启     │
                              │                → E2E TCP/UDP 验证 → 失败自动回滚  │
                              │                                                │
                              │  relaycat-sing-box.service（独立 systemd 服务）   │
                              │   User=relaycat-sb, 最小权限沙箱                   │
                              │   sing-box :18443 (TCP+UDP, SS2022 SIP023)     │
                              └────────────────────────────────────────────────┘
```

代码结构：

| 路径 | 职责 |
| --- | --- |
| `cmd/relaycat` | CLI：`serve` / `version` / `doctor` / `backup` / `restore` / `export` |
| `cmd/relaycat-helper` | 远端 root 持有的受限 helper（静态交叉编译并嵌入主程序） |
| `cmd/relaycat-remote` | 远端 forced command 处理程序（非特权，转发已校验 JSON 给 helper） |
| `internal/crypto` | XChaCha20-Poly1305、Argon2id 标定、HKDF-SHA256；不自创密码学协议 |
| `internal/database` | 纯 Go SQLite（`modernc.org/sqlite`）、版本化 migration、WAL/secure_delete |
| `internal/vault` | Master Key、Key Slots、Password / YubiKey / Secure Enclave / Recovery |
| `internal/ssh` | 系统 SSH Agent、Host Key 捕获/固定校验、ECDSA P-521 管理密钥、固定命令 |
| `internal/bootstrap` | 静态审计的引导脚本模板、账户/helper/sudoers/systemd 引导 |
| `internal/protocol` | manager ↔ remote ↔ helper 的结构化 JSON 协议（操作白名单） |
| `internal/remotehelper` | helper 实现：系统信息、安装、部署、回滚、服务操作、E2E 验证、加密备份 |
| `internal/singbox` | 固定版本 `1.14.9` 元数据/SHA-256、严格服务端配置生成与校验、安全解包 |
| `internal/ss2022` | 密钥长度校验、`crypto/rand` 生成、SIP023 用户名与组合密码 |
| `internal/provision` | 引导、安装、部署、授权、轮换、撤销、多服务器补偿事务 |
| `internal/tasks` | 持久化任务队列，并发上限 2，失败/回滚状态 |
| `internal/export` | Mihomo YAML、Surge Profile、SIP002/SIP022 URI、Shadowrocket 兼容链接 |
| `internal/auth` | 高熵会话、CSRF Token、解锁速率限制 |
| `internal/server` | Loopback Dashboard HTTP API 与全部安全中间件 |
| `internal/audit` | 只追加、自动脱敏的非敏感审计日志 |
| `internal/web/assets` | 独立前端目录（原生 JS + CSS），通过 `go:embed` 嵌入，无任何外部资源 |
| `internal/artifacts` | 嵌入的 Linux amd64/arm64 静态 helper/remote 二进制（gzip） |

## Vault 设计

### Envelope Encryption

- **Master Key**：`crypto/rand` 生成的 256-bit 随机密钥，只存在于进程内存中。
- **Key Slots**：每个解锁方式独立包装同一个 Master Key，存储于 `key_slots` 表：
  - **Password Slot（完整实现）**：Argon2id 派生 256-bit KEK（每次新建/修改密码都使用新鲜 16 字节盐），`XChaCha20-Poly1305` 包装 Master Key。启动时由 `crypto/calibrate` 测量设备性能选择 time cost（内存 64 MiB、4 lanes、time 2..10，当前开发机记录为 time=10），并将算法、time、memory、threads、key_len、salt 存入槽位 JSON，便于审计与跨设备解锁。
  - **YubiKey Slot**：使用 YubiKey OTP 槽位 2 的 HMAC-SHA1 challenge-response 作为硬件 PRF。随机 32 字节 challenge 经 `ykman otp calculate 2` 在 YubiKey 内计算，160-bit 响应经 HKDF-SHA256 扩展为 KEK 再包装 Master Key。**RelayCat 不会写入或修改 YubiKey 配置**；用户需预先配置 `ykman otp chalresp --generate --touch 2`。运行时能力检测检查 `ykman` 与设备是否存在，缺失时明确显示原因。
  - **macOS Secure Enclave Slot（UserPresence）**：在 Secure Enclave 内创建不可导出的 P-256 密钥（非持久化硬件密钥令牌 `toid` 只保存在槽位参数中，不依赖钥匙串授权/描述文件），访问控制为 `kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence`。包装时以临时软件 P-256 密钥与 Enclave 公钥做 ECDH，HKDF-SHA256 派生 KEK 包装 Master Key；**每次解锁**时通过 `LAContext`（`kSecUseAuthenticationContext`，禁用 Touch ID 复用窗口）恢复硬件密钥并调用 `SecKeyCopyKeyExchangeResult` 在 Secure Enclave 内完成 ECDH，系统会要求 **Touch ID 或 macOS 登录密码**确认。关闭交互的自动化测试可证明硬件拒绝静默操作（`User interaction required`）。**不依赖、也不要求存储 ECDSA P-521 SSH 私钥**。若当前 Mac 无 Secure Enclave 或登录会话锁定（例如 `OSStatus -25308`）、或二进制不是 macOS + CGO 构建，能力检测会如实返回不可用及原因（能力探测使用不带 UserPresence 的一次性探测密钥，不会弹出验证框）。
  - **Recovery Slot（可选）**：生成随机 256-bit 恢复码（`RC1-XXXX-…`），仅在注册时显示一次；HKDF-SHA256 派生 KEK 包装 Master Key。
- **记录加密**：所有实体（`server`、`ssh_key`、`device`、`credential`、`config_version`、`task`、`setting`）以 `XChaCha20-Poly1305` 加密后存入 `records` 表。每次加密使用 `crypto/rand` 生成的 192-bit 新鲜 nonce；密文布局 `version(1) || nonce(24) || ciphertext || tag(16)`。
- **AAD 绑定**：记录 AAD 为 `relaycat:record:v1:<record_type>:<record_id>`，槽位包装 AAD 为 `relaycat:vault:slot:v1:<slot_id>`，防止跨记录/跨类型/跨槽位密文替换。记录 ID 只允许 `[A-Za-z0-9_.-]`，类型只允许 `[a-z_]`。
- **修改密码**：重新派生 KEK 并只重新包装 Master Key（同一槽位 ID、新盐、新 KDF 参数），**不重新加密业务记录**；测试断言修改前后业务记录密文字节完全相同。修改后当前会话轮换、其他会话全部失效。
- **锁状态**：`vault.Manager` 初始默认锁定；`Lock()` 清零内存中的 Master Key 并触发回调清除所有 Dashboard 会话与活动计时。所有 API 在任何业务逻辑前检查 Vault 是否解锁。
- **空闲自动锁定**：后台定时器默认 15 分钟（可配置 60–86400 秒）无活动自动锁定；存在部署任务时推迟。空闲时间在每次已认证请求与任务状态变化时刷新。手动锁定时若有任务运行则返回 409，避免中断远端配置事务。
- **内存擦除限制**：锁定后 RelayCat 会覆写自己持有的密钥切片，但 Go 运行时/GC 可能已复制密钥到堆、栈或交换区，无法保证物理内存中不存在残留；详见 [SECURITY.zh-CN.md](../SECURITY.zh-CN.md)。

### Key Slot 管理

- 支持添加/撤销/替换解锁方式；**禁止删除最后一个有效 Key Slot**（返回 `last_slot`）。
- 槽位列表只返回元数据（类型、标签、创建/最近使用时间、密码槽位 KDF 摘要），不返回包装密文或密钥。
- 每次解锁都会把使用记录写入 `last_used_at`。

### 数据库

- Schema 版本由 `PRAGMA user_version` 与 `schema_migrations` 共同记录；当前为 v3（v1 核心表，v2 审计表，v3 索引）。迁移事务化、前向、幂等；拒绝打开比当前二进制更新的数据库。
- 纯 Go 驱动 `modernc.org/sqlite`；单连接避免 `SQLITE_BUSY`；开启 `journal_mode=WAL`、`synchronous=FULL`、`secure_delete=ON`、`foreign_keys=ON`、`busy_timeout=5000`。
- 数据库文件预创建为 `0600`，数据目录 `0700`；WAL/SHM 继承 owner-only 权限。WAL 与备份中只有密文记录；审计事件明确只包含非敏感字段并经过防御性脱敏。

## SSH 权限模型与首次注册

### 初次探测与 Host Key 确认

1. `POST /api/servers/probe` 校验地址、端口、用户名后，使用系统 SSH Agent 认证（只请求 Agent 签名，不读取/导出私钥，不启用 Agent Forwarding）。
2. 探测连接捕获服务器提供的 Host Key（支持普通公钥与 OpenSSH Host Certificate），只运行固定的只读 shell 脚本获取系统信息。此时 Host Key **尚未被信任**，不发送任何写入请求。
3. 前端显示 Host Key 类型与 SHA-256 指纹；用户必须明确勾选确认并**再次粘贴指纹**，同时明确确认 sudo 权限。服务端再次比对指纹。探测结果 10 分钟过期、一次性使用、最多保留 32 条。
4. 所有后续管理连接使用固定 Host Key 校验（绝不使用 `InsecureIgnoreHostKey`）；Host Key 变化时立即拒绝连接并返回 `HostKeyChangedError`，任务失败、审计 `ssh.host_key_changed`，服务器记录 `last_error` 供 UI 提示。

### 每服务器独立管理密钥

- 注册时为该服务器单独生成 **ECDSA P-521** 密钥对（OpenSSH PEM 私钥），私钥立即加密存入 Vault 的 `ssh_key` 记录，永不显示在 UI/日志/API 列表中。
- 远端仅安装该服务器对应的单条 `authorized_keys`：

```text
restrict,command="/usr/local/libexec/relaycat/relaycat-remote" ecdsa-sha2-nistp521 AAAA... relaycat@xxxxxxxx
```

`restrict` 禁用 PTY、端口转发、Agent 转发、X11 转发；`command=` 强制所有 SSH 会话只能执行 `relaycat-remote`。

### 引导脚本

引导脚本是源码中静态审计的模板，只嵌入经过校验的 ECDSA P-521 公钥与 base64 编码的 helper/remote 二进制，不拼接用户输入：

- 创建系统账户 `relaycat`（home `/var/lib/relaycat`，shell `/bin/sh`，密码字段锁定 `usermod -L`）与无登录服务账户 `relaycat-sb`（`/usr/sbin/nologin`）；如发现不属于 RelayCat 的同名 `relaycat` 账户且无 RelayCat ownership marker，则拒绝继续。
- 创建 `/usr/local/libexec/relaycat/{relaycat-remote,relaycat-helper}`（`root:root 0755`）、`/etc/relaycat`（`root:relaycat-sb 0750`）、`/etc/relaycat/sing-box`（`root:relaycat-sb 0750`）、`/var/lib/relaycat` 与 `.ssh`（`relaycat:relaycat`）、`/var/lib/relaycat/backups`（`root:root 0700`）、`/etc/relaycat/backup.key`（`root:root 0600`，32 字节随机，仅当不存在时创建）。
- 写入 `/etc/sudoers.d/relaycat`（`root:root 0440`，先经 `visudo -cf` 校验）：

```text
relaycat ALL=(root) NOPASSWD: /usr/local/libexec/relaycat/relaycat-helper
```

- 写入 `relaycat-sing-box.service` 并 `systemctl daemon-reload`；引导脚本本身不修改 SSH 端口、`sshd_config`、防火墙或任何现有管理员账户/密钥。后续部署配置时的 UFW 放行由 root helper 在 `config.apply` 中处理（见下文）。

## 远程执行协议与受限 Helper

`relaycat-remote`（普通用户 `relaycat`）只做三件事：校验请求信封、通过固定 sudo 命令转发给 `relaycat-helper`、原样返回 JSON 响应。它不接受任意 Shell 命令。

协议版本 1，请求格式 `{"version":1,"op":"...","params":{...}}`，允许操作仅限：

| 操作 | 参数 | 说明 |
| --- | --- | --- |
| `system.info` | `{}` | 返回 OS、架构、内核、systemd、服务状态、sing-box 版本、配置摘要、备份数量、活动服务/防火墙工具（不修改任何东西，不含秘密） |
| `singbox.install` | `{"version":"1.14.9"}` | 仅接受固定版本；下载官方归档、校验 SHA-256/大小、安全解包、原子安装、校验 `version`、enable 服务 |
| `config.apply` | `{"config":{...},"version_id":"<16 hex>"}` | 严格校验 RelayCat SS2022 服务端配置；check → UFW 放行（若已启用）→ 加密备份 → 原子替换 → 重启 → E2E 验证 → 失败自动回滚 |
| `config.rollback` | `{"backup_id":"<16 hex>"}` | 从 AES-256-GCM 加密备份恢复配置并执行同一验证/失败回滚流程 |
| `backups.list` | `{}` | 列出加密备份的 ID、时间、大小 |
| `service.status/start/stop/restart` | `{}` | 仅操作 `relaycat-sing-box.service`（start/restart 需要已部署配置） |

安全约束：

- 所有请求始终经 JSON 严格解码（`DisallowUnknownFields`、单文档、最大 1 MiB），每个操作再严格校验类型、ID 正则、版本白名单。
- 没有任何操作接受路径、URL、命令或 Shell 字符串参数；文件位置全部固定。
- 服务端配置只允许一个 `shadowsocks` inbound、tag 必须为 `relaycat-ss`、listen 必须为 `::`、端口 1024–65535（不允许 80/443）、仅允许两种 SS2022 AES 方法、PSK 严格匹配标准 Base64 与长度、用户名严格 `[a-z][a-z0-9_]{2,31}`、最多 256 用户、重复用户名/PSK/复用服务器 PSK 全部拒绝、outbound 仅允许单个 `direct`、未知字段与额外 inbound 一律拒绝。
- 检查来自 `sing-box check` 或外部命令的输出在返回前会替换所有 PSK 并截断；错误响应不含密钥。
- helper 是 root 持有且 `relaycat` 不可修改；`relaycat-sb` 是独立无特权服务账户；即使代理进程被攻陷也不能读取 `/etc/relaycat/backup.key`、不能修改 helper、不能 sudo。
- 远端 helper 强制校验 `/etc/relaycat/relaycat-owned.json`（`managed_by=relaycat`, `schema=1`）后才执行写操作/服务操作。

## Proxy Provisioning

### 安装

- 只接受固定版本官方归档：`https://github.com/SagerNet/sing-box/releases/download/v1.14.9/...`；校验固定 SHA-256 与大小后，用 `archive/tar` + `compress/gzip` 安全提取**唯一一个**名为 `sing-box` 的普通文件（拒绝符号链接、硬链接、路径穿越、绝对路径、多文件、超大文件）。
- 安装到 RelayCat 专属路径 `/usr/local/libexec/relaycat/sing-box`（`root:root 0755`），不触碰 `/usr/bin/sing-box` 或其他服务的 sing-box。
- 安装后执行 `sing-box version` 验证版本为 `1.14.9`，然后 enable 服务。重复执行幂等（已安装时直接返回 `already_installed: true`）。

### 幂等部署流程（`config.apply`）

1. 严格校验候选配置对象并规范化 JSON。
2. 将候选写入 `0600` 临时文件，执行 `sing-box check -c <candidate>`；失败则当前配置不被修改，返回 `config_check_failed`。
3. **UFW 防火墙处理**：helper 查找 `ufw` 命令并执行只读的 `ufw status`。若检测到 `Status: active`，仅对候选配置的代理端口执行 `ufw allow <port>/tcp` 与 `ufw allow <port>/udp`（幂等、无 Shell 拼接、仅 TCP/UDP 两族端口），然后继续部署；`ApplyResult` 返回 `firewall_status`（`ufw-allowed` / `ufw-inactive` / `no-ufw`）与 `firewall_note`。若 UFW 未启用，则不修改任何防火墙规则并提示启用前手动放行；若 helper 未找到 ufw，则记录 `no-ufw`。若 `ufw status` 或 `ufw allow` 失败，返回 `firewall_failed` 且**不修改当前配置/服务/备份**。RelayCat 不会执行 `ufw enable/disable/reset`，不会修改 SSH 规则或其他既有规则；云安全组、firewalld/nftables/iptables 自定义规则仍需用户自行处理。
4. 读取当前有效配置并严格校验；使用 root-only AES-256-GCM 密钥加密备份到 `/var/lib/relaycat/backups/backup-<id>.rcb`（AAD 绑定备份 ID，`0600`），最多保留 10 份（自动清理最旧）。
5. 以 `root:relaycat-sb 0640` 原子替换 `/etc/relaycat/sing-box/config.json`（同目录临时文件 `fsync` + `rename` + 目录 `fsync`）。
6. `systemctl restart relaycat-sing-box.service`，等待 active，再等待本地监听端口就绪。
7. **代理连通性验证**：当配置中存在活跃用户时，helper 在 `/run/relaycat-verify-*`（`0700`）写入临时 sing-box 客户端配置（`0600`），启动本地临时 SOCKS 客户端，通过正在运行的服务器 SS2022 入站认证，依次完成真实 TCP echo 与 SOCKS5 UDP Associate echo 测试；结束后终止进程并删除临时目录。无用户时仅验证服务状态与监听端口。
8. 任意一步（重启、监听、TCP/UDP 验证）失败：
   - 存在上一版本：原子恢复上一配置 → 重启 → 重新验证；返回 `apply_failed_rolled_back`，`rolled_back=true`、`previous_restored=true`。
   - 首次部署：停止服务、移除失败配置并返回 `apply_failed_no_previous`。
   - 回滚本身失败：返回 `apply_failed_rollback_failed` 并保留明确错误信息。
9. 只有远端返回部署与验证成功后，Provision Service 才会写入 Vault（新配置版本、密钥轮换、授权状态等）。

> 说明：当前 helper 的 E2E 验证使用配置中排序最前的一个活跃 SIP023 用户来验证 TCP 与 UDP；其他用户的独立连通性由实际客户端验收覆盖。`sing-box check` 与严格 schema 校验覆盖所有用户密钥。

### 首次部署前检查

探测阶段检查操作系统、CPU 架构（仅 amd64/arm64）、systemd、sudo 可用性、可用磁盘（引导要求 ≥50 MiB）、工具（base64/gzip/systemctl/visudo 等）、TCP/UDP 监听端口、已有 RelayCat 路径。系统信息接口还检测常见活动服务（nginx/caddy/apache/haproxy/bind/named/dnsmasq/coredns/unbound/sing-box/xray/v2ray/tailscaled/docker/ssh 等）与已安装的防火墙工具名称，但 **RelayCat 不修改现有 Nginx/SSH/DNS 配置、不启用/禁用/重置防火墙、不改 SSH 端口、不自动占用 80/443；仅在代理部署时对已启用的 UFW 追加 RelayCat 代理端口的 TCP/UDP allow 规则**。

### systemd 单元

`relaycat-sing-box.service` 使用 `User=relaycat-sb`、`Group=relaycat-sb`，并启用 `NoNewPrivileges`、`PrivateTmp`、`PrivateDevices`、`ProtectSystem=strict`、`ProtectHome`、`ProtectKernelTunables/Modules`、`ProtectControlGroups`、`RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`、`RestrictNamespaces`、`LockPersonality`、`MemoryDenyWriteExecute`、空 `CapabilityBoundingSet`、`SystemCallFilter=@system-service`、`RestrictSUIDSGID`、`RemoveIPC`、`LimitNOFILE=65535`、`Restart=on-failure`、`RestartSec=3s`。`WantedBy=multi-user.target`，重启后自动恢复。

## SS2022 密钥与设备模型

- 支持方法及严格密钥长度：`2022-blake3-aes-128-gcm` = **16 字节**；`2022-blake3-aes-256-gcm` = **32 字节**。全部由 `crypto/rand` 生成，采用标准带填充 Base64；校验使用严格 canonical 解码，拒绝 URL-safe、截断、空白、错误长度。
- 实体关系：
  - `Device`：名称、类型（laptop/phone/tablet/router/desktop/other）、备注、状态（`active` / `disabled` / `revoked`）。
  - `Credential`：device × server 的独立授权，包含唯一 SIP023 用户名（`d<device前5位>_<凭据前6位>`）与独立用户 PSK（与服务器 PSK 同长度，且永不等于服务器 PSK 或其他用户 PSK）。客户端密码为 `服务器PSK:用户PSK`（SIP023）。
  - `Server`：保存服务器 PSK、方法、端口、公钥、Host Key 指纹、配置版本等，整条记录加密。
  - `ConfigVersion`：成功部署后的加密快照（服务器 PSK 与生效用户列表），历史列表只返回用户数、验证标记、备份 ID 等脱敏视图。
- 状态语义：凭据只有在 `Credential.State=active` 且所属设备 `active` 时才进入运行配置。停用设备会把其用户从所有相关服务器配置中移除并验证，凭据保留但不可用；启用后重新部署；撤销设备会不可逆地撤销全部凭据。
- 失败安全：
  - 授权新设备：先以 `pending` 记录保存，部署验证成功后改为 `active`；失败删除 pending 记录，不留半成品。
  - 轮换设备密钥：仅生成并部署目标用户的新 PSK；失败时 helper 自动回滚，Vault 保留旧 PSK。成功后旧导出配置失效。
  - 轮换服务器密钥：在同一候选配置中生成新的服务器 PSK 并为所有未撤销用户生成新 PSK；只有整体部署验证成功后才一次性写回 Vault；失败则全部保持旧值。
  - 撤销凭据/停用/撤销设备：只有远端部署验证成功才提交本地状态；跨多台服务器时若后续服务器失败，会对已成功服务器执行补偿部署恢复原配置。如果补偿本身失败会返回明确错误，提示立即检查。

## Web Dashboard 安全

- 默认且只能绑定 loopback（`127.0.0.1:8787`、`::1` 或 `localhost`）；`--listen 0.0.0.0:…` 等非 loopback 地址在启动前被拒绝。
- **Host 校验**：所有请求（含静态资源）要求 `Host` 精确匹配 loopback 主机 + 实际监听端口白名单，防御 DNS Rebinding。
- **Origin 校验**：所有非 GET/HEAD/OPTIONS 请求（包括 setup/unlock）必须带 `Origin`，且 scheme 为 `http`、host 精确在白名单中；拒绝 `Origin: null`、缺失、跨站、带路径/userinfo 的 Origin；`Sec-Fetch-Site: cross-site` 直接 403；不支持 CORS 预检（OPTIONS 返回 405，无 `Access-Control-Allow-Origin`）。
- **CSRF**：每个会话拥有独立 256-bit CSRF Token，必须通过 `X-CSRF-Token` 头提交，常量时间比较；仅 GET/HEAD 免 CSRF。
- **会话**：登录/解锁后签发 256-bit 随机 token，仅以 SHA-256 哈希保存在内存；Cookie 名 `relaycat_session`，`HttpOnly`、`SameSite=Strict`、`Path=/`，绝对有效期 12 小时；TLS 请求才设置 `Secure`（默认本机 HTTP loopback）。
- **Vault 锁定门禁**：所有受保护 API 在 Vault 锁定时首先返回 `423 vault_locked`，与前端是否隐藏按钮无关；锁定即刻清空会话表与活动时间。
- **解锁限速**：密码/硬件/恢复码解锁共享速率限制器；每 5 次失败锁定 30 秒，随后每次触发翻倍至最多 5 分钟；成功解锁重置。锁定期间返回 `429` 与 `Retry-After`。
- **安全响应头**：严格 CSP（`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy`、COOP/CORP；API 全部 `Cache-Control: no-store`。
- **输入与请求限制**：JSON 严格解码（拒绝未知字段/尾随数据）、`Content-Type: application/json` 强制、按路由限制请求体（认证 8 KiB、一般 32/128 KiB、导出/批量导出 256 KiB，超限 413）、HTTP Server 设置 `ReadHeaderTimeout 5s`、`ReadTimeout 30s`、`WriteTimeout 65s`、`IdleTimeout 90s`、`MaxHeaderBytes 16 KiB`。所有远程操作有独立 context 超时；任务队列并发上限 2、单任务超时 8 分钟；Panic 恢复并记录结构化日志。
- **XSS 防护**：前端为原生 JS，不使用 `innerHTML`、`eval`、`new Function`，所有动态文本经 `textContent`/DOM API 写入；不引用任何外部脚本、字体、CDN、统计脚本或图片；CSP 禁止内联脚本/样式。
- **秘密显示**：API 列表与详情不返回 SSH 私钥、PSK、Server PSK；PSK 只在确认后的导出响应中返回；恢复码只在注册响应中返回一次；一次性秘密弹窗关闭时清除 DOM 文本；前端不使用 `localStorage`/`sessionStorage`，CSRF Token 仅保存在 JS 内存。
- **静态资源**：`go:embed` 嵌入，仅显式允许 `/`、`/assets/app.js`、`/assets/styles.css`，其余 404。

## 安全模型与威胁模型

### 信任边界

- **受信任**：本机操作系统与当前用户会话、Vault 密码/硬件令牌、系统 SSH Agent 中已加载的初始密钥、本机浏览器。测试服务器由用户明确授权。
- **被保护**：Vault 数据库及其备份中的 SSH 私钥、服务器 PSK、设备用户 PSK、服务器/拓扑元数据；远端服务器上的代理配置与备份；管理 API。
- **不受 RelayCat 防护**：已取得本机管理员/root 权限或可 ptrace 本进程的攻击者、被攻陷的远端服务器 root、被攻陷的客户端设备、浏览器扩展、操作系统/编译器/依赖供应链、物理内存/交换区取证。

完整说明与漏洞报告方式见 [SECURITY.zh-CN.md](../SECURITY.zh-CN.md)。
