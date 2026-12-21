# RelayCat

[English](README.md) | 简体中文

**RelayCat** 是 **FRANDUSTRY LIMITED** 旗下的开源、Local-first 代理服务器管理工具，面向个人与小团队。它用一个本地单一可执行文件管理多台通过现有 OpenSSH 服务接入的 Linux 服务器，并在远端部署 [sing-box](https://github.com/SagerNet/sing-box) + **Shadowsocks 2022（SIP022 / SIP023 多用户）**。

- 不依赖任何 FRANDUSTRY 云端服务；没有云端账户、没有遥测、没有外部 CDN。
- 不新增公网管理端口：远端唯一管理通道是服务器上已有的 SSH 服务。
- Agentless：远端不运行 RelayCat 常驻 Agent，只有受限的强制命令处理程序与 root 持有的受限 helper。
- 管理应用关闭或本机关机后，远端 sing-box 代理服务继续由 systemd 独立运行。
- 每次启动 Vault 默认锁定；所有敏感记录使用 Envelope Encryption 存入本地 SQLite。

> 当前版本（Phase 1–5）只支持 `2022-blake3-aes-128-gcm` 与 `2022-blake3-aes-256-gcm`，TCP + UDP relay，SIP023 多用户。不引入其他代理协议。

---

## 目录

- [架构](#架构)
- [支持平台](#支持平台)
- [编译方法](#编译方法)
- [快速开始](#快速开始)
- [CLI](#cli)
- [Vault 设计](#vault-设计)
- [SSH 权限模型与首次注册](#ssh-权限模型与首次注册)
- [远程执行协议与受限 Helper](#远程执行协议与受限-helper)
- [Proxy Provisioning](#proxy-provisioning)
- [SS2022 密钥与设备模型](#ss2022-密钥与设备模型)
- [客户端配置导出](#客户端配置导出)
- [Web Dashboard 安全](#web-dashboard-安全)
- [安全模型与威胁模型](#安全模型与威胁模型)
- [备份与恢复](#备份与恢复)
- [服务部署与卸载](#服务部署与卸载)
- [测试](#测试)
- [已知限制](#已知限制)
- [验收记录](#验收记录)

---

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

---

## 支持平台

| 角色 | 平台 | 说明 |
| --- | --- | --- |
| 管理客户端 | macOS arm64 | 主要平台；默认 CGO 开启时 Secure Enclave Slot 可用（需要已登录且未锁屏的本地图形会话；每次解锁需要 Touch ID 或系统登录密码确认） |
| 管理客户端 | Linux amd64 / arm64 | 纯 Go 静态构建（`CGO_ENABLED=0`），Secure Enclave 显示为不可用并说明原因 |
| 被管理服务器 | Linux amd64 / arm64 + systemd + OpenSSH | 主要支持 Debian/Ubuntu 等现代 systemd 发行版；需要 `base64`、`gzip`、`systemctl`、`visudo`、`sudo`、`useradd`、`groupadd` |

第一阶段不管理 OpenWrt、容器内无 systemd 系统、非 Linux 服务器。

---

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

`bin/relaycat` 内嵌前端资产与用于 Linux amd64/arm64 的 helper/remote。`sing-box` 版本在源码中固定为 **v1.14.9**，对应官方发行包 SHA-256 固定在 `internal/singbox/release.go`：

| 架构 | 官方发行包 | SHA-256 |
| --- | --- | --- |
| linux/amd64 | `sing-box-1.14.9-linux-amd64.tar.gz` | `24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33` |
| linux/arm64 | `sing-box-1.14.9-linux-arm64.tar.gz` | `4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505` |

上游该版本没有单独的签名或 checksum 附件，因此 RelayCat 将人工审核后计算的摘要固定在源码中；安装时只接受与固定版本、固定大小、固定 SHA-256 完全匹配的官方 GitHub Release 归档，并安全解包单个 `sing-box` 可执行文件。不执行 `curl | sh`，不覆盖其他路径下的 sing-box。

---

## 快速开始

```bash
./bin/relaycat doctor            # 可选：检查平台、内嵌产物、SSH Agent、数据目录与 Vault
./bin/relaycat serve             # 默认监听 http://127.0.0.1:8787 ，数据目录 ~/.relaycat
```

1. 浏览器打开 `http://127.0.0.1:8787/`。首次启动会要求设置 **至少 12 个字符** 的应急密码；同一页面会检测并允许**同时勾选注册 Secure Enclave（默认勾选，若可用）和/或 YubiKey**（需触摸并已在 OTP 槽位 2 配置 HMAC-SHA1 challenge-response）。创建后自动解锁一次，之后每次启动默认锁定。注册硬件槽位后，可在「安全设置」中删除密码槽位，仅保留硬件解锁（始终必须保留至少一个有效槽位）。
2. 在「服务器 → 添加服务器」中填写服务器地址、SSH 端口和用户名。RelayCat 通过系统 SSH Agent（`SSH_AUTH_SOCK`）完成初始认证，显示服务器提供的 **Host Key 指纹**、系统、架构、sudo、systemd、磁盘、工具与已监听端口。若 Agent 未加载初始密钥，先执行 `ssh-add <key>`。
3. 通过独立可信渠道核对 Host Key 指纹，重新粘贴指纹确认，明确勾选允许 sudo 引导；选择服务器名称、SS2022 方法（默认 AES-128-GCM）与代理端口（默认从 `18443` 起选择空闲端口，要求 `≥1024`，不使用 80/443）。提交后生成任务并异步引导。
4. 引导完成后，在服务器卡片点击「安装 sing-box」，下载/校验/安装固定版本并首次部署。服务器卡片与详情页支持「重命名」（支持中文、国旗 emoji 等 Unicode 名称；只修改本地显示/导出名称，不触发远程部署）。
5. 在「设备」中添加设备（如 MacBook、iPhone、iPad、OpenWrt Router），再「授权服务器」。每个设备在每个服务器上获得独立的 SIP023 用户名与独立 SS2022 用户 PSK；只有部署并验证成功后才写入 Vault。
6. 在「配置导出」选择单设备导出或批量导出（多台设备/已有节点合并写入同一个配置文件），按需勾选「输出覆写配置」生成 `[YAML]` 增量补丁，选择节点与可选入口策略，输入 `EXPORT` 二次确认后导出。页面默认不显示任何明文 PSK 或 SSH 私钥。
6.1 已有外部节点可在「已有节点」页手动添加；它们会被标注为「无法管理」，RelayCat 仅加密保存凭据并在导出时照常写入配置。
7. 测试密钥轮换与独立撤销：「代理凭据」页可轮换设备密钥或撤销单条凭据；服务器详情页可轮换服务器密钥（同时轮换全部未撤销用户密钥）或做服务启停；「设备」页可停用/启用/撤销设备。
8. Dashboard 支持双语（**English / 简体中文**）：根据 `?lang=en` / `?lang=zh` 或浏览器语言选择初始语言（默认回退英文），并在锁定/初始化页面与顶部栏提供语言切换按钮。文档默认英文，中文版本保留为 `*.zh-CN.md`。

`serve` 只接受 loopback 监听地址（`127.0.0.1`、`::1`、`localhost`），传入 `0.0.0.0` 或其他地址会被拒绝。

---

## CLI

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

- `doctor` 不修改 Vault、不打印秘密；检查数据目录/数据库权限、Schema、SQLite 完整性、Vault 槽位、内嵌产物与运行时硬件解锁能力。
- `backup` 使用 SQLite `VACUUM INTO` 生成一致快照，输出文件模式固定 `0600`；默认不覆盖已有文件。备份只包含加密记录，不含明文凭据、Vault 密码或 Master Key。
- `restore` 先只读校验备份（SQLite 完整性、Schema 版本、核心表），默认拒绝覆盖已有数据库；`--force` 会把旧数据库及 `-wal`/`-shm` 保留为 `.pre-restore-<timestamp>` 再原子替换。`serve` 持有数据目录排他锁时 `restore` 会拒绝执行，请先停止服务。
- `export` 在终端中隐藏读取 Vault 密码，要求输入 `EXPORT` 二次确认，只写文件、不向 stdout 打印明文；目标文件默认 `0600`，默认不覆盖已有文件，拒绝导出停用/撤销设备或未授权服务器。
- `export` 的 `--transit-name` / `--transit-mode` / `--transit-landing` / `--transit-entry` 生成统一入口策略组；旧的 `--entry landing=entry` 作为 `selected` 模式简写保留（多个落地节点共享同一入口候选集合）；对 SIP002 / Shadowrocket 等不支持链式代理的格式会给出警告并忽略入口策略。
- `export --existing` 可将手动添加的已有/外部节点与托管节点一起写入 YAML/conf/URI；`--output-override`（仅 Mihomo YAML）输出 `[YAML]` 增量覆写补丁，`--override-group` 指定目标主策略组名称（默认 `Proxies`）。

---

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
- **内存擦除限制**：锁定后 RelayCat 会覆写自己持有的密钥切片，但 Go 运行时/GC 可能已复制密钥到堆、栈或交换区，无法保证物理内存中不存在残留；详见 [SECURITY.zh-CN.md](SECURITY.zh-CN.md)。

### Key Slot 管理

- 支持添加/撤销/替换解锁方式；**禁止删除最后一个有效 Key Slot**（返回 `last_slot`）。
- 槽位列表只返回元数据（类型、标签、创建/最近使用时间、密码槽位 KDF 摘要），不返回包装密文或密钥。
- 每次解锁都会把使用记录写入 `last_used_at`。

### 数据库

- Schema 版本由 `PRAGMA user_version` 与 `schema_migrations` 共同记录；当前为 v3（v1 核心表，v2 审计表，v3 索引）。迁移事务化、前向、幂等；拒绝打开比当前二进制更新的数据库。
- 纯 Go 驱动 `modernc.org/sqlite`；单连接避免 `SQLITE_BUSY`；开启 `journal_mode=WAL`、`synchronous=FULL`、`secure_delete=ON`、`foreign_keys=ON`、`busy_timeout=5000`。
- 数据库文件预创建为 `0600`，数据目录 `0700`；WAL/SHM 继承 owner-only 权限。WAL 与备份中只有密文记录；审计事件明确只包含非敏感字段并经过防御性脱敏。

---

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

---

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

---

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

---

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

---

## 客户端配置导出

所有导出在本机生成，按设备作用域（必须指定 `device_id` 与至少一个已授权服务器 ID），支持：

| 格式 | 内容 | 入口链支持 |
| --- | --- | --- |
| **Mihomo YAML** | 完整配置：`mixed-port: 7890`、`allow-lan: false`、`mode: rule`、`dns`（`enable: true`、`ipv6: true`、`enhanced-mode: fake-ip`、`fake-ip-range: 198.18.0.1/16`、自动生成的 `fake-ip-filter`、`default-nameserver` / `nameserver` / `proxy-server-nameserver`）、SS 节点（`udp: true`、`ip-version` 自动判断、`serverPSK:userPSK` 或已有节点密码）、入口策略组、`dialer-proxy`、`proxy-groups: RelayCat`、`MATCH,RelayCat`；勾选「输出覆写配置」时改为 `[YAML]` 增量补丁 | ✅ 为落地节点生成 `dialer-proxy` 指向入口策略组；覆写模式自动逐节点生成 Transit 组 |
| **Surge Profile** | `[General]`、`[Proxy]`（`ss, host, port, encrypt-method=…, password="server:user", udp-relay=true`）、`underlying-proxy`、`[Proxy Group]`（入口策略组 + `RelayCat`）、`[Rule] FINAL,RelayCat` | ✅ 为落地节点生成 `underlying-proxy` 指向入口策略组 |
| **SIP002 / SIP022 URI** | 每节点一行；2022 方法严格使用百分号编码的明文 `method:serverPSK:userPSK` userinfo（不做 Base64URL），IPv6 地址加括号，tag 百分号编码 | ❌ 链接格式无法表达，返回明确兼容性警告 |
| **Shadowrocket 兼容链接** | 每节点一行，使用 URL-safe Base64 userinfo（`base64url(method:serverPSK:userPSK)`），绕过部分 Shadowrocket 版本错误地把 `%2B`/`%2F`/`%3D` 当字面量解析的问题 | ❌ 返回兼容性警告，提示导入后验证 |

- **Mihomo DNS / fake-ip-filter**：`fake-ip-filter` 自动包含本次导出中每个节点的域名 host（`PublicHost` 优先，否则 `Host`），去重并跳过 IP 字面量（含 IPv6），另附 `localhost`、`*.lan`、`*.local`、`+.local`、`+.msftconnecttest.com`、`+.msftncsi.com` 等本地过滤项，避免代理服务器域名被 fake-IP 接管后造成连接回流/TUN 环。
- **`ip-version` 自动判断**：每个 Mihomo 节点输出 `ip-version`。IP 字面量 IPv4 输出 `ipv4`、IPv6 输出 `ipv6`；域名通过本机系统 DNS 解析 A/AAAA 记录，双栈（同时有 IPv4/IPv6）输出 `dual`，仅 IPv4/IPv6 分别输出 `ipv4`/`ipv6`，解析失败、返回 fake-IP（`198.18.0.0/15` / `fdfe:dcba:9876::/48`）或未知时回退 `dual`。测试可注入确定性解析器。
- **统一入口策略组**：导出界面可启用并配置策略组名称（默认 `RelayCat Transit`）、落地节点与模式。`include_all` 采用 Cathrix 风格：生成独立 `select` 组，`include-all: true`、以锚定正则 `exclude-filter` 排除落地节点、`proxies: ["DIRECT"]`；`selected` 模式在组中显式列出选定的入口候选节点并追加 `DIRECT`。落地节点写入 `dialer-proxy`（Mihomo）或 `underlying-proxy`（Surge）指向该组；服务端校验名称合法/非保留/不与节点或主组冲突、落地与入口节点均在本次导出范围内、入口与落地不重合且不会形成环。一次导出只生成一个共享策略组；不同落地节点需要不同入口时请分别导出。
- **已有节点（无法管理）**：新增「已有节点」页面与 `/api/existing-nodes` API（`GET` / `POST` / `DELETE`），可手动录入外部 Shadowsocks 节点的名称（≤48 字符）、地址、端口、加密方式与密码。记录保存在 Vault 加密记录中，列表/响应只返回 `{managed:false, unmanaged:true}` 与地址/方法，不返回密码；审计不记录密码。支持 SS2022 的 `serverPSK:userPSK` 或单个 Base64 密钥，也支持常见经典 SS 加密方式（如 `aes-256-gcm`、`chacha20-ietf-poly1305`）。这些节点无法部署、轮换或撤销，但会在 Mihomo YAML / Surge / SIP002 / Shadowrocket 导出中作为普通节点出现，也可作为入口策略的落地/入口候选 ID。
- **输出覆写配置**：导出选项勾选「输出覆写配置」后（仅 Mihomo YAML，API 字段 `output_override: true`、`override_group` 默认 `Proxies`），输出以 `[YAML]` 开头的增量补丁：
  - `proxies+`：追加所有导出节点，包含 `ip-version` 与 `dialer-proxy: "<节点名> Transit"`；
  - `proxy-groups+`：为每个节点生成独立 `select` 组（`include-all: true`、`exclude-filter` 排除自身、`proxies: ["DIRECT"]`）；
  - `proxy-groups*`：`where.name` 为用户输入的目标主策略组名称（默认 `Proxies`），`set.+proxies` 追加所有节点名；
  - `dns.fake-ip-filter+`：追加所有节点域名（跳过 IP）。
  覆写模式自动生成逐节点 Transit 组，手动入口策略配置不会应用并会在响应警告中说明。
- **Unicode 原样输出**：导出 YAML 保留节点名、策略组名中的原生 UTF-8 字符（中文、国旗/emoji 等），不会把 4 字节 Unicode 转义为 `\UXXXXXXXX`；YAML 解析后名称与原始名称一致。
- **单设备 API**：`POST /api/exports` 接收 `device_id`、`format`、`server_ids`（可空，但需至少选中一个 `existing_node_ids` 或服务器）、`existing_node_ids`、可选 `entry_policy`（`{enabled, name, mode, landing_server_ids, entry_server_ids}`）、`output_override`、`override_group` 与 `confirm: "EXPORT"`，返回 `{format, filename, content_type, content, warnings, entry_applied, node_count}`。单设备导出要求策略 ID 都在本次选中的服务器/已有节点范围内。
- **批量导出（合并为单个文件）**：界面与 `POST /api/exports/batch` 将多台设备的节点、所选已有节点与共享入口策略写入**同一个配置文件**（默认 Mihomo YAML，不再生成多文件或 ZIP）。请求字段：`format`（默认 `mihomo`）、`items: [{device_id, server_ids}]`（最多 32 台设备，设备不得重复；若只导出已有节点可为空）、`existing_node_ids`、`entry_policy`、`output_override`、`override_group`、`"confirm":"EXPORT"`；响应与单设备一致。多设备合并时节点名使用 `<设备名> - <服务器名>` 以避免冲突；总节点数上限 256。非链式格式仍忽略入口策略并警告，覆写模式仍要求 Mihomo YAML。
- 导出前二次确认：前端弹窗说明将输出/合并明文秘密并要求输入 `EXPORT`；后端单设备与批量接口都要求 `"confirm":"EXPORT"`，否则返回 `400 confirmation_required`。
- 导出响应包含明文配置，但接口 `Cache-Control: no-store`，不写入日志/审计，也不在服务端落盘。审计事件只记录设备、格式、节点/服务器数量、ID 与入口策略摘要（不记录内容或 PSK）。
- 文件权限：Web 下载由浏览器管理保存位置；CLI `relaycat export` 强制以 `0600` 创建目标文件并在覆盖时要求 `--force`；前端提醒下载后执行 `chmod 600`。
- 重命名服务器：`PATCH /api/servers/{id}` 接收 `{"name":"..."}`（1..64 字符、去首尾空白、拒绝控制字符），仅更新本地记录与导出显示名称并写审计 `server.renamed`，不触发远程配置部署；已有节点与重命名后的服务器名称均按策略名规则转化为导出节点名。
- 不提供任何上传到第三方订阅转换服务的功能。
---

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

---

## 安全模型与威胁模型

### 信任边界

- **受信任**：本机操作系统与当前用户会话、Vault 密码/硬件令牌、系统 SSH Agent 中已加载的初始密钥、本机浏览器。测试服务器由用户明确授权。
- **被保护**：Vault 数据库及其备份中的 SSH 私钥、服务器 PSK、设备用户 PSK、服务器/拓扑元数据；远端服务器上的代理配置与备份；管理 API。
- **不受 RelayCat 防护**：已取得本机管理员/root 权限或可 ptrace 本进程的攻击者、被攻陷的远端服务器 root、被攻陷的客户端设备、浏览器扩展、操作系统/编译器/依赖供应链、物理内存/交换区取证。

完整说明与漏洞报告方式见 [SECURITY.zh-CN.md](SECURITY.zh-CN.md)。

---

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

---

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

---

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

---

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
- **SS2022 本身不提供前向保密性**；详见 SECURITY.zh-CN.md。

---

## 验收记录

真实测试服务器的脱敏验收步骤与结果记录在 [docs/ACCEPTANCE.zh-CN.md](docs/ACCEPTANCE.zh-CN.md)。未完成事项与限制记录在 [TASKS.zh-CN.md](TASKS.zh-CN.md)。

## 许可证

MIT License，Copyright (c) 2026 FRANDUSTRY LIMITED。详见 [LICENSE](LICENSE)。
