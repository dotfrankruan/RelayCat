# RelayCat 实施任务

[English](TASKS.md) | 简体中文

> 状态说明：`[x]` 已完成并验证；`[ ]` 未完成/待后续；`[!]` 阻塞或受硬件/环境限制。未实现或未实机验证的功能不会标记为完成。

## Phase 1 — 项目骨架、Vault、数据库

- [x] Go module 与包结构（`crypto` / `database` / `vault` / `model` / `store`）
- [x] XChaCha20-Poly1305 AEAD：随机 192-bit nonce、版本字节、AAD
- [x] Argon2id KDF 与设备标定、KDF 参数写入槽位
- [x] 纯 Go SQLite（`modernc.org/sqlite`）、WAL、`synchronous=FULL`、`secure_delete=ON`、0600/0700 权限
- [x] Schema migration v1→v3（版本化、幂等、拒绝新版本/降级）
- [x] Envelope Encryption：随机 256-bit Master Key + Key Slot 包装
- [x] Key Slot 接口；Password Slot 完整实现；修改密码仅重包装 Master Key（密文不变测试）
- [x] Recovery Slot（随机 256-bit 恢复码，仅显示一次）
- [x] YubiKey Slot（`ykman` HMAC-SHA1 challenge-response + HKDF；不修改 YubiKey；能力检测；fake runner 单元测试）
- [x] macOS Secure Enclave Slot（真实 Secure Enclave P-256 硬件密钥令牌 + ECDH + HKDF；`UserPresence` 访问控制要求每次解锁 Touch ID/系统登录密码；关闭交互时硬件拒绝的自动化验证通过；真实交互测试需人工确认）
- [x] 添加/撤销/替换解锁方式；禁止删除最后一个 Key Slot
- [x] Vault 默认锁定、锁定清除内存密钥与会话、空闲自动锁定
- [x] 加密/篡改/AAD 替换/错误密码/KDF/Vault 锁状态/数据库迁移测试

## Phase 2 — SSH、Bootstrap、远程权限体系

- [x] 系统 SSH Agent 认证（只签名，不导出私钥，不开启 Agent Forwarding）
- [x] Host Key 捕获 + 前端指纹核对/重新粘贴 + 服务端比对；后续连接固定 Host Key；变化即拒绝并告警/审计
- [x] 每服务器独立 ECDSA P-521 管理密钥，私钥仅加密存 Vault
- [x] 结构化 JSON 协议（操作白名单、严格解码、类型校验、1 MiB 限制）
- [x] `relaycat-remote` forced command 处理程序 + root 持有 `relaycat-helper` + sudoers 精确单命令规则
- [x] 引导脚本：`relaycat`/`relaycat-sb` 账户、authorized_keys `restrict,command=`、sudoers、systemd 单元、ownership marker；引导阶段不修改 sshd/防火墙/现有管理员
- [x] 参数严格校验与注入/穿越测试；protocol/helper/ssh/bootstrap 测试
- [x] 真实 Linux 测试服务器引导与受限权限验证（验收记录已脱敏）

## Phase 3 — sing-box 部署与 SS2022 用户管理

- [x] sing-box v1.14.9 固定版本/URL/SHA-256/大小；安全解包；不运行 `curl | sh`；不覆盖系统包
- [x] 严格服务端配置生成/校验（仅 SS2022 AES-128/256、单 inbound、单 direct outbound、用户名/PSK 唯一性）
- [x] `config.apply`：check → UFW 已启用时自动放行代理端口 TCP/UDP（不 enable/reset，失败则中止且不改配置）→ AES-256-GCM 加密备份 → 原子替换 → 重启 → 监听 + 真实 TCP/UDP E2E → 失败自动回滚；备份保留 10 份；`ApplyResult` 返回 `firewall_status`/`firewall_note`
- [x] `config.rollback` / `backups.list` / `service.*` 操作
- [x] SS2022 密钥严格长度校验/`crypto/rand` 生成；SIP023 组合密码；Fuzz
- [x] Device / Credential 加密模型；每设备×每服务器独立用户与 PSK
- [x] 授权、撤销、停用/启用/撤销设备、设备密钥轮换、服务器密钥+全部用户密钥轮换
- [x] 部署失败不提交本地状态、失败保留旧密钥；多服务器补偿部署与测试
- [x] 真实服务器安装、部署、两设备、真实 TCP/UDP 验证、轮换、独立撤销、自动回滚、重启恢复、独立运行

## Phase 4 — Web Dashboard、配置导出、CLI

- [x] Dashboard 安全：loopback-only、Host 白名单、Origin 校验、CSRF、HttpOnly+SameSite=Strict Cookie、高熵 Session、CSP、安全头、请求体/超时限制、解锁限速、Vault 锁门禁、自动锁定
- [x] Vault 解锁/初始化（含密码、恢复码、硬件槽位解锁入口与能力原因显示）
- [x] 页面：Vault Unlock、Overview、Servers、Server Detail、已有节点（外部/不可管理）、Devices、Proxy Credentials、Configuration Export、Deployment Tasks、Audit Log、Security Settings
- [x] 高风险操作二次确认（指纹重新粘贴、sudo 确认、停用/撤销/轮换/服务停止/删除槽位要求输入确认文本）
- [x] 默认不显示 SSH 私钥/PSK；导出秘密配置前输入 `EXPORT` 二次确认；后端同样校验
- [x] Mihomo YAML（`dns.fake-ip-filter` 覆盖全部代理服务器域名、`ip-version` 自动双栈/单栈判断、`dialer-proxy`）、Surge Profile（`underlying-proxy`）、SIP002/SIP022 URI、Shadowrocket 兼容链接；统一入口策略组（`include_all` / `selected` + `DIRECT`）、名称/范围/环检测；兼容性提示
- [x] 输出覆写配置选项：`output_override` + 用户输入目标主策略组（默认 `Proxies`）→ `[YAML]` 补丁（`proxies+` / `proxy-groups+` / `proxy-groups*` / `dns.fake-ip-filter+`，逐节点自动 Transit 组）
- [x] 批量导出合并为单个配置文件（多设备 + 已有节点 + 入口策略写入同一 YAML/conf）；`POST /api/exports/batch`；`EXPORT` 二次确认；逐节点命名隔离与自动 `ip-version`；审计不含秘密
- [x] 已有节点（外部/不可管理）：加密 CRUD、API/UI 列表脱敏、标注无法管理；可作为普通节点和入口策略候选参与全部导出格式
- [x] 导出 YAML 保留原生 UTF-8（中文/国旗 emoji 不转义为 `\UXXXXXXXX`）；服务器重命名 API/UI（`PATCH /api/servers/{id}`，支持 Unicode，不触发远程部署，审计 `server.renamed`）
- [x] Dashboard 双语界面（English / 简体中文）：锁定/初始化页面与顶部栏语言切换、`?lang=en|zh` / 浏览器语言检测（默认回退英文）、完整 UI 与前端后端错误文案翻译，不使用浏览器存储
- [x] 文档双语化：默认英文（`README.md`、`SECURITY.md`、`TASKS.md`、`docs/ACCEPTANCE.md`），中文版本保留为 `*.zh-CN.md`
- [x] 前端全部资源 `go:embed` 嵌入；无外部 CDN/字体/脚本/遥测；无 innerHTML/localStorage
- [x] 任务队列：持久化、并发上限 2、失败/回滚状态、Panic 捕获、重启中断标记
- [x] CLI：`serve`、`version`、`doctor`、`backup`、`restore`，另实现 `export`（0600 文件 + EXPORT 确认 + 入口策略 + `--existing` + `--output-override`）；`serve`/`restore` 数据目录排他锁
- [x] 真实浏览器验收 Dashboard 页面渲染、解锁、导出弹窗与无 JS 错误
- [x] 首次初始化时可选同时注册 Secure Enclave / YubiKey 硬件槽位（无需先解锁再配置；注册失败作为显式警告返回且不影响密码槽位）

## Phase 5 — 实际服务器集成测试与故障回滚

- [x] 真实部署验收 1–14 全部步骤（见 `docs/ACCEPTANCE.zh-CN.md`）
- [x] 关闭 RelayCat 后代理独立运行；重启测试服务器后代理自动恢复
- [x] 备份文件 0600、无明文密钥；恢复副本在独立端口启动、解锁并读取数据成功

## Phase 6 — 文档、加固与收尾

- [x] README.md（介绍、架构、编译、使用、平台、安全/威胁模型、Vault、SSH 权限、备份恢复、部署卸载、已知限制）
- [x] SECURITY.md（本地管理员攻击者边界、被攻陷远程服务器、SS2022 无前向保密、运行期内存读取、导出明文保护、漏洞报告）
- [x] `go test ./...`、`go test -race ./...`、`go vet ./...`、Fuzz 种子与短时 Fuzz（见最终验证）
- [ ] [!] YubiKey 实机解锁验收：需要用户触摸 YubiKey 完成真实注册 + 解锁；代码、能力检测与模拟 ykman 测试完成，未修改 YubiKey 配置
- [ ] [!] Secure Enclave 真实 Touch ID / 系统密码弹窗的人工交互验收：硬件 `UserPresence` 拒绝静默操作的自动化验证已通过；可用 `RELAYCAT_TEST_SE_UNLOCK=1 go test ./internal/vault -run TestSecureEnclave -v` 在有人值守时验证。锁屏/未激活 GUI 会话时返回 OSStatus -25308 属系统限制
- [ ] 手动历史版本回滚 UI/API：当前仅自动回滚失败部署，并提供按 Vault 当前状态「重新部署」；`config.rollback` 在 helper 层实现。未提供任意旧版本回滚以避免密钥/撤销状态与 Vault 不一致
- [ ] E2E 验证覆盖所有活跃 SIP023 用户（当前验证排序最前的活跃用户；真实验收已独立验证两设备）
- [ ] 发布构建签名/可复现构建与 GitHub Release 流程（当前只有本地 `make build`）
- [ ] 管理器多实例/高可用（当前单实例数据目录排他锁）
- [ ] 非 systemd Linux / OpenWrt 服务器管理（不在第一阶段范围）
