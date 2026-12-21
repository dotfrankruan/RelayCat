# Security Policy / 安全说明

[English](SECURITY.md) | 简体中文

RelayCat 由 **FRANDUSTRY LIMITED** 发起。本文说明安全模型、明确不在防护范围内的风险、密码学假设以及漏洞报告方式。

## 报告安全问题

请通过项目代码托管平台的**私有漏洞报告渠道**（例如 GitHub Security Advisories）联系维护者，不要在公开 Issue 中披露可利用细节、真实服务器地址、PSK、SSH 私钥或 Vault 备份。请在报告中包含受影响版本、复现步骤与影响评估；维护者会在修复发布后再公开致谢。

## 明确的安全边界

RelayCat 的设计目标是：在**本机用户账户与会话可信**的前提下，保护静态存储的远程凭据和代理密钥，并让远程管理权限尽可能小。以下情况**不在完整防护范围内**：

### 1. 本地管理员 / root / 同用户恶意软件

- 取得本机管理员（root）权限或能够以当前用户身份执行代码、读取进程内存、附加调试器（ptrace）、注入 shell/浏览器扩展、记录键盘或篡改 `relaycat` 二进制/Go 工具链的攻击者，可以：
  - 读取解锁状态下的 Master Key 与明文秘密；
  - 窃取 SSH Agent 中的签名能力（不是私钥本身）或伪造 Agent；
  - 替换 `relaycat` 可执行文件、读取导出的明文文件、劫持 Dashboard 会话；
  - 在锁定时依然通过物理内存/交换区/核心转储取证。
- **本地管理员权限攻击者不在完整防护范围内。** RelayCat 不会尝试防御已被完全控制的本机操作系统。
- Go 运行时可能在堆、栈或 GC 内部复制密钥；`Lock()` 只对自己的切片做尽力覆写，不保证物理内存或 swap 中不存在副本。核心转储/休眠文件同理。

### 2. 被攻陷的远程服务器

- 代理服务器运行 sing-box 并持有该服务器当前的服务器 PSK 与用户 PSK（配置为 `root:relaycat-sb 0640`，服务进程以 `relaycat-sb` 运行）。拥有该服务器 root 权限、内存读取或物理访问的攻击者可以读取这些密钥，并冒充/解密使用它们的流量。
- **被攻陷的远程服务器可能泄露该服务器的代理密钥。** RelayCat 不会将其他服务器的密钥或用户的 SSH 私钥下发到该服务器；每个服务器拥有独立管理密钥与独立代理密钥，以限制横向移动，但不能阻止单台服务器密钥泄露。
- 服务器上的加密配置备份使用 `/etc/relaycat/backup.key`（`root:root 0600`）做 AES-256-GCM 保护，仅用于避免明文密钥散落在备份目录；服务器 root 可读取该文件，因此该保护不防御 root。
- 如果服务器 root 修改了 `relaycat-helper`/`relaycat-remote`/systemd 单元，RelayCat 无法检测所有篡改。Host Key 变化会被固定校验拒绝；但 root 保留原 Host Key 的恶意篡改超出本工具威胁模型。
- 远端主机初始管理员账户（如 `deploy`）及其 sudo 权限不被 RelayCat 修改；该账户被攻陷等同服务器被攻陷。RelayCat 只能限制自己创建的 `relaycat` 管理账户。

### 3. 密码学属性限制

- **Shadowsocks 2022（SIP022）不提供前向保密性（forward secrecy）。** 会话子密钥由长期 PSK 与 salt 经 BLAKE3 KDF 派生；一旦某服务器/设备的 PSK 泄露，攻击者可以对使用该 PSK 记录的历史流量进行解密（仍需考虑重放保护窗口等）。若需要前向保密，请使用提供该属性的协议；RelayCat 第一阶段不引入其他代理协议。
- SS2022 不伪装成 TLS/HTTPS，只提供“看起来像随机字节流”的抗被动检测属性；在某些网络环境下可能被流量分析、端口封锁或主动探测阻断。RelayCat 不提供反审查保证。
- SS2022 要求客户端与服务器时间差约在 30 秒内；时间不同步会导致连接失败。
- **Vault 密码**通过 Argon2id 派生 KEK。Vault 数据库/备份中保存了每个密码槽位的 KDF 参数、盐和包装后的 Master Key；离线攻击者可以对弱密码进行字典/暴力猜测。请使用高熵口令短语（≥12 字符，推荐 5 个以上随机单词）或硬件槽位/恢复码。Argon2id 参数在每台设备首次创建 Vault/修改密码时标定并记录；跨设备解锁使用该槽位记录的参数。
- **YubiKey 槽位**使用 HMAC-SHA1 challenge-response 作为硬件 PRF，再经 HKDF-SHA256 扩展为 KEK。HMAC-SHA1 在此仅作为 PRF 使用（不用于碰撞抗性/签名）；其 160-bit 输出提供了足够对抗离线猜测的熵，但该方案依赖 YubiKey 固件不自泄露槽位密钥且物理设备不被攻陷。RelayCat 不修改 YubiKey 配置。
- **Secure Enclave 槽位**依赖 Apple 平台的 Secure Enclave、Security.framework 与 LocalAuthentication 实现；私钥令牌不可导出且绑定当前 Mac 的 Secure Enclave。槽位启用 `kSecAccessControlUserPresence`，每次解锁通过 `LAContext` 要求 Touch ID 或 macOS 登录密码确认（禁用 Touch ID 复用），硬件会拒绝未授权交互的私钥操作。RelayCat 仅存储硬件包装的密钥令牌与 ECDH 密文。该槽位无法备份/迁移到其他设备；若 Secure Enclave 硬件损坏，只能通过其他已注册槽位解锁。用户在场并完成系统验证后，本机已解锁会话中的恶意程序仍可能在其后发起操作（本地恶意软件不在防护范围内）。
- **Recovery 码**为随机 256-bit 值，提供与密码槽位等价（但绕过 Argon2id 慢哈希）的解锁能力；请离线保存，不要与 Vault 备份放在同一位置。
- **导出配置**是明文秘密（PSK）。任何获得导出文件的客户端都可以连接代理服务器，直到服务器/设备密钥被轮换或该授权被撤销。

### 4. 运行期间的内存读取

- **加密数据库不能完全防止运行期间的内存读取。** Vault 解锁后，Master Key、服务器 PSK、用户 PSK、SSH 私钥 PEM 等会出现在 `relaycat` 进程内存中（用于构建配置、SSH 握手、导出等）。能够读取本进程内存（root、调试器、/proc/pid/mem、核心转储、恶意注入、根证书/OS 后门）的攻击者可以获取这些秘密。
- RelayCat 采取的限制：Master Key 只保存在内存、不写入磁盘；记录读取时才解密；导出内容在弹窗关闭后尝试清空 DOM；锁定后清零自有切片；避免把秘密放入日志/审计/URL/命令行参数。Go 语言与操作系统无法提供强保证的内存擦除。
- 浏览器中解锁后，Vault 密码输入框会清空；CSRF Token 与导出的明文配置仅存在于当前页面 JS 内存，不使用 `localStorage`/`sessionStorage`。但浏览器扩展、XSS（RelayCat 使用严格 CSP 与纯 DOM API 写入、无 `innerHTML`）、屏幕录制或恶意输入法仍可能窃取屏幕/内存内容。

### 5. 导出的明文配置

- **导出的明文配置需要用户自行保护。** Web 单设备与合并导出均由本机浏览器生成下载文件，权限由浏览器/操作系统决定；下载内容只存在于导出响应与页面内存，不在服务端落盘，接口 `Cache-Control: no-store`，审计不记录配置内容。CLI `relaycat export` 默认以 `0600` 创建且不向 stdout 打印秘密。请勿将导出文件提交到 Git、上传网盘、粘贴到在线订阅转换器/聊天工具；建议 `chmod 600`、放在全盘加密卷中、使用后删除。
- **已有节点密码**属于明文代理秘密，保存于 Vault 加密记录中；API 列表/详情只返回脱敏视图（无密码），审计不记录密码，仅在确认后的导出响应中写入明文配置。删除已有节点只移除本地凭据，不影响外部服务。
- **`ip-version` 探测**会对节点域名调用本机系统 DNS 解析 A/AAAA 记录，仅用于判断 `ipv4`/`ipv6`/`dual`，不会把配置或密钥发送到第三方；解析结果受本机 DNS/网络环境影响，失败时回退为 `dual`。
- 配置中的 PSK 可用于直接连接代理服务器（不是“只读配置”）。客户端设备被他人使用时可能泄露配置；请按设备独立授权并在设备丢失/停用时撤销。

### 6. 供应链与平台

- RelayCat 依赖 Go 标准库、`golang.org/x/crypto`、`golang.org/x/term`、`modernc.org/sqlite`、`gopkg.in/yaml.v3` 等开源组件；这些组件或编译器的后门不在防护范围内。
- sing-box 固定为官方 v1.14.9，安装时以源码内置 SHA-256 与大小校验官方 GitHub Release 归档。上游该版本没有单独签名的 checksum 文件；**摘要固定本身依赖源码/发布渠道的完整性**。建议发布二进制时使用可复现构建与签名（当前开发构建未提供发布签名）。
- 被管理服务器上的系统包、`sudo`、`systemd`、`sshd`、内核、云平台与网络中间人不在 RelayCat 控制范围内。

## 关键安全机制摘要

| 风险 | 机制 |
| --- | --- |
| 数据库/备份静态泄露 | 随机 256-bit Master Key；Argon2id（密码）/硬件 P-256 ECDH（Secure Enclave）/YubiKey HMAC-SHA1+HKDF/随机恢复码分别包装；业务记录 XChaCha20-Poly1305 + 192-bit 随机 nonce + 类型/ID/版本 AAD；DB/WAL/文件 0600，目录 0700 |
| 记录/槽位密文替换 | AAD 绑定 `vault format version + record type + record ID` / `slot ID`；篡改任意字节或替换记录均认证失败 |
| 离线密码猜测 | Argon2id 设备标定参数（默认 64 MiB、4 lanes、time≥2，开发机 time=10）并记录在槽位；不削弱为快速 KDF |
| DNS Rebinding / 跨站请求 | 仅 loopback 监听；Host 精确白名单 + 端口；Origin 强制校验；`SameSite=Strict` + `HttpOnly` Cookie；每会话 CSRF Token（常量时间比较）；无 CORS；CSP 等安全头 |
| 解锁暴力尝试 | 全局解锁限速（5 次失败后 30s 起、指数翻倍至 5 分钟）；HTTP 429 + Retry-After |
| 锁定后残留访问 | 所有业务 API 先检查 Vault 解锁状态返回 423；锁定时清空会话表、清零内存主密钥、取消活动计时；后台自动锁定 |
| 首次连接中间人 | 探测仅捕获 Host Key 指纹；必须用户明确确认并重新粘贴指纹后才能注册；之后所有连接使用固定 Host Key 校验，变化即拒绝并告警/审计 |
| 初始 SSH 凭据滥用 | 仅通过系统 SSH Agent 签名；不读取/导出私钥；不启用 Agent Forwarding；不在命令行/日志中出现 |
| 远程权限过大/任意命令 | 每服务器独立 ECDSA P-521 密钥；`authorized_keys` 使用 `restrict,command=`；管理账户密码锁定；sudoers 仅允许 root 持有的 helper 一条命令；helper 固定操作白名单与严格类型/值校验；无路径/URL/命令参数 |
| 非特权代理进程被攻陷 | sing-box 以独立 `relaycat-sb` 账户和 systemd 严格沙箱运行；不能读写 root-only 备份密钥；配置 `0640 root:relaycat-sb` |
| 错误配置导致代理中断 | 候选 `sing-box check` → 加密备份 → 原子替换 → 重启 → 监听 + 真实 TCP/UDP 验证；失败自动恢复上一版本并验证；首次部署失败清理配置/停止服务 |
| 密钥轮换失败导致失联 | 先远端部署验证，成功后才更新 Vault；失败时 helper 自动回滚且 Vault 保留旧密钥 |
| 多服务器部分失败 | 设备停用/启用/撤销按服务器顺序部署，后续失败会对先前服务器执行补偿部署恢复旧配置，再返回错误；本地状态不提交 |
| UFW 防火墙阻断公网代理端口 | `config.apply` 在 `sing-box check` 后、修改配置前运行只读 `ufw status`；仅当 `Status: active` 时对候选代理端口执行固定参数 `ufw allow <port>/tcp` 与 `ufw allow <port>/udp`，幂等、不接受任意规则/Shell；`ufw` 未启用或不存在则不修改；`ufw` 失败返回 `firewall_failed` 且不改变当前部署；不执行 `ufw enable/disable/reset` |
| 秘密进入日志/审计/前端存储 | 结构化日志只记录 method/path/status/duration；审计 details 深度脱敏；错误信息替换 PSK；前端无 localStorage；已有节点列表不返回密码；单设备/合并导出及覆写输出后端均要求 `EXPORT` 确认且不落盘；恢复码仅一次显示 |
| 备份/恢复破坏数据 | SQLite `VACUUM INTO` 一致快照；恢复前只读完整性/Schema/表校验；默认拒绝覆盖；`--force` 保留旧库与 WAL/SHM 为 `.pre-restore-*`；`serve` 持数据目录排他锁 |

## 安全默认值清单

- Vault 每次启动默认锁定；不保存密码；首次设置要求 ≥12 字符。
- Dashboard 只能绑定 loopback；拒绝 `0.0.0.0`/LAN/公网地址。
- 不添加公网管理端口；只使用已有 SSH 服务；不修改 sshd/Nginx/DNS；不启用/禁用/重置防火墙，仅在部署且 UFW 已启用时追加代理端口 TCP/UDP allow 规则。
- 不自动信任新 Host Key；使用固定 Host Key 校验；绝无 `InsecureIgnoreHostKey`。
- 不启用 SSH Agent Forwarding；不导出 Agent 私钥。
- 每服务器独立 ECDSA P-521 管理密钥；每设备 × 每服务器独立 SIP023 用户密钥；不复用全网密钥。
- 只接受固定版本、固定摘要的官方 sing-box；不运行 `curl | sh`；不覆盖系统包管理器文件。
- 不使用 80/443 作为默认代理端口；不自动启用/关闭/重置防火墙；UFW 仅允许配置的单个代理端口 TCP/UDP，不修改 SSH 或其他既有规则；云安全组与其他防火墙由用户负责。
- 不加载任何 CDN、外部字体、第三方 JS、统计或遥测；不向第三方订阅转换服务上传配置。
- 单设备/合并导出与覆写补丁输出均需二次确认；CLI 导出文件 `0600`；已有节点密码加密保存且列表脱敏；备份 `0600`；数据库/密钥文件 `0600`；数据目录 `0700`。
- 硬件解锁不可用时如实说明原因，不伪装、不降级为“只验证身份再从普通文件读取密钥”。

## 漏洞分级参考

- **高危**：未认证的远程管理操作、Host Key 校验绕过、Vault 未解锁时的管理 API 访问、CSRF/Origin/Host 校验绕过导致状态修改、明文秘密写入日志/审计/数据库普通字段、SSH 强制命令/sudo 限制绕过、自动更新/下载校验绕过。
- **中危**：本地信息泄露（例如在已解锁且已认证的 Dashboard 中意外显示默认应隐藏的 PSK）、锁定后会话残留、自动锁定失效、备份/恢复权限或原子性问题、密钥轮换失败导致本地与远端状态不一致且未回滚。
- **低危**：需要本地 root 或物理访问才能利用的问题、仅影响 UI 的拒绝服务、文档不准确等。

## 版本与支持

当前为开发阶段（`version=0.1.0-dev`）。安全修复会首先进入主分支；在正式版本发布前请仅在测试服务器上评估使用。真实部署验收记录见 [docs/ACCEPTANCE.zh-CN.md](docs/ACCEPTANCE.zh-CN.md)。
