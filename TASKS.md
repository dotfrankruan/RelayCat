# RelayCat 实施任务

> 状态说明：`[x]` 已完成并测试；`[ ]` 待完成；`[!]` 阻塞/需外部条件。未实现的功能不会标记为完成。

## Phase 1 — 项目骨架、Vault、数据库

- [x] Go module 与包结构规划（`internal/crypto`, `database`, `vault`）
- [x] XChaCha20-Poly1305 AEAD（随机 192-bit nonce、版本字节、AAD）
- [x] Argon2id KDF 与设备参数标定、参数持久化
- [x] SQLite 纯 Go 驱动（`modernc.org/sqlite`），0600 文件权限、WAL、`secure_delete`、`synchronous=FULL`
- [x] 版本化 Schema migration（v1 核心表、v2 审计、v3 索引）
- [x] Envelope Encryption：随机 256-bit Master Key + Key Slot 包装
- [x] Key Slot 接口与 Password Slot（完整实现）
- [x] Recovery Slot（随机 256-bit 恢复码）
- [x] YubiKey Slot（ykman HMAC-SHA1 challenge-response + HKDF；不修改 YubiKey 配置；运行时能力检测）
- [x] macOS Secure Enclave Slot（真实 Secure Enclave P-256 密钥令牌 + ECDH + HKDF；本机测试通过）
- [x] 修改密码仅重包装 Master Key，不重新加密业务记录（测试验证密文不变）
- [x] 撤销/替换解锁方式、禁止删除最后一个 Key Slot
- [x] Vault 默认锁定、锁定清除内存密钥、锁定回调
- [x] 加密/解密、错误密码、篡改、AAD 替换、KDF、Vault 锁状态、数据库迁移测试

## Phase 2 — SSH、Bootstrap、远程权限体系

- [ ] SSH Agent 认证、Host Key 显式确认与固定校验
- [ ] 每服务器独立 ECDSA P-521 管理密钥
- [ ] 远程受限命令处理程序与 root 受限 helper 协议
- [ ] Bootstrap：relaycat 账户、authorized_keys forced command、sudoers 最小权限、systemd 单元
- [ ] 参数严格校验与注入/穿越测试

## Phase 3 — sing-box 部署与 SS2022 用户管理

- [ ] sing-box v1.14.9 固定版本下载、SHA-256 校验与安装
- [ ] 配置生成、sing-box check、原子替换、服务重启、代理连通性验证、自动回滚
- [ ] SS2022 密钥生成/校验、SIP023 多用户、Device/Credential 模型
- [ ] 密钥轮换与设备撤销的失败安全流程

## Phase 4 — Web Dashboard、配置导出、CLI

- [ ] Dashboard 安全中间件（Host/Origin/CSRF/CSP/Cookie/限速/超时）
- [ ] 各 API 与内置前端页面
- [ ] Mihomo / Surge / SIP002 / Shadowrocket 导出
- [ ] CLI：serve/version/doctor/backup/restore

## Phase 5 — 实际服务器集成测试与故障回滚

- [ ] 在 `test-server` 执行真实部署、TCP/UDP 验证、轮换、撤销、自动回滚、重启、独立运行、Vault 解锁验收

## Phase 6 — 文档、加固与收尾

- [ ] README.md / SECURITY.md / 验收记录
- [ ] 全量 `go test ./...`、`go test -race ./...`、`go vet ./...`、Fuzz 种子测试
