# 真实服务器验收记录（已脱敏）

[English](ACCEPTANCE.md) | 简体中文

- 验收日期：2026-12-16 / 2026-12-17（UTC+8）
- 管理端：macOS arm64（Darwin 27.3.0），`relaycat 0.1.0-dev`
- 测试服务器：一台专用 Linux 测试服务器（Debian GNU/Linux 13 trixie，linux/amd64，systemd），由所有者明确授权用于验收；本文档不记录其主机名、域名、IP、SSH 端口、账户名、指纹或密钥标识。
- 初始认证：使用系统 SSH Agent 中加载的 ECDSA 密钥；RelayCat 自身只请求 Agent 签名，不读取或导出私钥。
- 本文档不包含任何密码、PSK、SSH 私钥、导出配置明文或恢复码。

## 验收结果总览

| # | 验收步骤 | 结果 | 关键证据（已脱敏） |
| --- | --- | --- | --- |
| 1 | SSH Agent 首次连接 | ✅ | 探测接口返回 200；成功获取 Host Key 类型与 SHA-256 指纹、操作系统、CPU 架构、sudo、systemd、磁盘、工具与 TCP/UDP 监听端口 |
| 2 | 注册服务器 | ✅ | 创建服务器记录并加入引导任务；注册要求显式确认 Host Key 指纹并再次粘贴指纹，同时确认 sudo 引导 |
| 3 | 创建 RelayCat 专用管理用户和密钥 | ✅ | 创建 `relaycat`（密码锁定）与 `relaycat-sb`（nologin）；为每台服务器生成独立 ECDSA P-521 管理密钥，私钥仅存于 Vault 加密记录 |
| 4 | 验证受限权限及新 SSH 密钥 | ✅ | 新密钥经 forced command 成功调用 `system.info`；`authorized_keys` 含 `restrict,command="/usr/local/libexec/relaycat/relaycat-remote"`；sudoers 仅允许 `/usr/local/libexec/relaycat/relaycat-helper`；`relaycat` 执行 `sudo -n id` 被拒绝；合法 JSON 经 sudo 调 helper 返回 `relaycat_helper_ok=true` |
| 5 | 安装 sing-box | ✅ | 固定版本 `1.14.9` 安装到 RelayCat 专属路径；官方 amd64 归档 SHA-256 匹配；`sing-box version` 输出 1.14.9；服务已 enable。期间发现并修复 systemd 沙箱缺少 `AF_NETLINK` 导致 sing-box 初始化网络失败的问题 |
| 6 | 部署 SS2022 服务 | ✅ | `config.apply` 成功；`relaycat-sing-box.service` active；`*:18443` TCP+UDP 监听；配置 `0640 root:relaycat-sb`；首次部署版本 v1（0 用户，仅监听验证） |
| 7 | 创建至少两个独立 Device | ✅ | 创建两个独立设备（笔记本与手机）；授权后分别获得不同 SIP023 用户名，用户 PSK 独立生成且不复用 |
| 8 | 验证 TCP 和 UDP 代理功能 | ✅ | 两次授权部署均由 helper 在远端完成真实 TCP echo + SOCKS5 UDP Associate echo 验证（`proxy_verified=true`）；另外在测试服务器本机使用真实 sing-box 1.14.9 客户端加载导出凭据对应的复合密码连接 `127.0.0.1:18443`，两台设备均得到 `TCP_OK UDP_OK` |
| 9 | 导出客户端配置并验证格式 | ✅ | 导出 Mihomo YAML、Surge Profile、SIP002 URI、Shadowrocket 兼容链接；文件均 `0600`；Mihomo YAML 解析正确；Surge 复合密码与 Mihomo 一致；SIP002 为百分号编码明文 userinfo；Shadowrocket 为 URL-safe Base64 userinfo 且解码后复合密码一致；缺少 `EXPORT` 确认被 `400 confirmation_required` 拒绝；空服务器范围被 `400 invalid_servers` 拒绝 |
| 10 | 密钥轮换和独立设备撤销 | ✅ | ① 轮换单设备密钥成功；② 轮换服务器密钥成功（服务器 PSK 与全部活跃用户 PSK 同事务切换）；③ 独立撤销一台设备成功，另一台设备保持生效。真实 sing-box 客户端验证矩阵：轮换前/轮换后的失效配置均被拒；最新配置与服务器轮换后仍有效的配置 TCP/UDP 成功 |
| 11 | 模拟错误配置并验证自动回滚 | ✅ | 在测试服务器上用临时 TCP 监听占用候选端口，构造通过 `sing-box check` 但验证会失败的候选配置，直接调用 `relaycat-helper config.apply`。返回 `ok=false, code=apply_failed_rolled_back, rolled_back=true, previous_restored=true`；配置 SHA-256 与回滚前完全一致，端口与服务状态恢复；新增一份加密备份（不含明文 PSK） |
| 12 | 重启测试服务器，验证代理服务恢复 | ✅ | 重启后 SSH 恢复；`relaycat-sing-box.service` active 且 enabled，TCP/UDP 代理端口自动监听；重启后再次运行真实 sing-box 客户端验证矩阵，最新配置 TCP/UDP 成功，失效配置继续被拒 |
| 13 | 关闭 RelayCat，验证代理服务独立运行 | ✅ | 停止本机 `relaycat serve` 进程后，测试服务器代理不受影响；再次验证最新配置 TCP/UDP 成功 |
| 14 | 重新打开 RelayCat，验证 Vault 解锁 | ✅ | 重启后 `/api/status` 返回 `initialized=true, locked=true`；未解锁时 `/api/servers` 返回 `423 vault_locked`；错误密码返回 `401`；正确密码解锁成功；服务器/设备/凭据/任务/审计数据完整；CLI backup/restore 及恢复副本独立解锁验证通过 |

## 验收过程中发现并修复的问题

1. **引导脚本公钥换行计数**：`base64 -d` 输出无尾随换行导致行数为 0；修复为追加换行后再校验单行。
2. **`/etc/relaycat` 目录权限**：最初为 `root:root 0750` 导致 `relaycat-sb` 无法遍历读取配置；修复为 `root:relaycat-sb 0750`。
3. **systemd 沙箱缺少 `AF_NETLINK`**：`RestrictAddressFamilies` 阻止 sing-box 创建 netlink socket；模板加入 `AF_NETLINK` 后部署/验证成功。首次部署失败时 helper 按设计停止服务并移除失败配置。
4. **重试安装入口**：首次部署失败后服务器状态变为 `error`，补充允许从 `error` 状态重试安装/部署。
5. **Web 静态文件路由**：修复 index.html 重定向循环与 `/assets/*` 路径映射。
6. **前端空节点渲染**：修复 `replaceChildren(null)` 显示字面量 `null` 及服务器详情页表格括号嵌套问题。
7. **CLI 导出**：新增 `relaycat export`，终端隐藏读取密码、要求 `EXPORT` 确认、强制 `0600` 写文件、不打印明文。
8. **数据目录锁**：`serve` 与 `restore` 获取排他文件锁，避免同一数据目录被多进程并发使用。
9. **备份保留顺序**：备份清理排序改用完整精度修改时间，避免同一秒内创建的备份因按 ID 排序误删最新备份。

## 验收时测试服务器上的 RelayCat 产物（保留运行）

- 账户：`relaycat`、`relaycat-sb`
- 文件：`/usr/local/libexec/relaycat/{relaycat-helper,relaycat-remote,sing-box}`、`/etc/relaycat/{relaycat-owned.json,backup.key,sing-box/config.json}`、`/var/lib/relaycat/.ssh/authorized_keys`、`/var/lib/relaycat/backups/`（加密备份）
- `/etc/sudoers.d/relaycat`、`/etc/systemd/system/relaycat-sing-box.service`（enabled + active）
- 服务：`relaycat-sing-box.service` 监听 `*:18443` TCP+UDP，仅包含验收时仍生效的设备用户
- 未修改：`sshd_config`、SSH 端口、现有管理员账户、防火墙、Nginx、DNS、Tailscale 等服务
- 验收期间启动的临时 TCP/UDP echo 服务（仅绑定 `127.0.0.1` 高端口）、占用端口监听及 `/tmp` 临时文件均已清理；验收用导出明文配置与临时脚本已删除。

## 验收环境说明与限制

- **公网代理端口外部链路测试受限**：开发机所在网络环境存在透明代理/DNS 拦截，无法从开发机直接对测试服务器公网代理端口完成真实链路测试；因此第 8 步的真实 sing-box 客户端 TCP/UDP 验证在测试服务器本机针对 `127.0.0.1:18443` 执行，同时依赖 helper 在每次部署时通过运行中的 SS2022 入站完成独立 E2E 验证。测试服务器上确认代理端口 TCP/UDP 正常监听。历史验收版本未自动处理 UFW；当前版本在部署检测到已启用 UFW 时会自动放行代理端口 TCP/UDP（见后续本地验证），云安全组及其他防火墙仍需用户自行放行。
- **Secure Enclave**：槽位使用真实 Secure Enclave P-256 硬件密钥令牌 + ECDH，并启用 `UserPresence` 访问控制；自动化测试通过关闭交互上下文验证硬件会拒绝静默操作（`User interaction required`）。真实 Touch ID / 系统密码弹窗需要人工在场确认，界面会在解锁时提示「请在 Touch ID 或系统密码提示中确认」。
- **YubiKey**：Provider 使用 OTP 槽位 2 的 HMAC-SHA1 challenge-response + HKDF；开发环境如无物理 YubiKey，运行时检测会如实显示不可用原因；使用前需用户自行确认槽位 2 已配置为带触摸的 challenge-response，RelayCat 不会修改 YubiKey 配置。
- **本地 Vault**：验收用数据目录与解锁凭据仅保存在本机，不进入仓库；验收后可按需重新初始化个人 Vault。

## 后续本地自动化验证（未使用真实服务器）

- 2026-12-19：配置导出增强通过本地 Go 单元/集成测试、`go vet`、前端静态检查与无头 Chrome 页面冒烟测试，未接触真实服务器或真实密钥：
  - Mihomo YAML 输出 `dns.fake-ip-filter`，覆盖全部代理/已有节点域名（去重并跳过 IP 字面量）；`ip-version` 通过可注入解析器自动判断 `dual`/`ipv4`/`ipv6`；
  - 统一入口策略组（`include_all` / `selected` + `DIRECT`）及 `dialer-proxy` / `underlying-proxy`、名称/范围/环校验；
  - 已有/不可管理节点：Vault 加密存储、API/UI 列表脱敏、无头浏览器增删交互与导出纳入 YAML/Surge/URI；
  - 输出覆写配置：`[YAML]` 补丁格式（`proxies+` / `proxy-groups+` / `proxy-groups*` / `dns.fake-ip-filter+`、用户输入目标主策略组、逐节点 Transit 组）在单设备、合并导出与 CLI/API/UI 均通过验证；
  - Unicode 输出与服务器重命名：国旗 emoji/中文在 YAML 覆写补丁与完整配置中保持原样 UTF-8（解析 round-trip 一致），`PATCH /api/servers/{id}` 重命名（支持 Unicode、拒绝非法名称、不改远程配置、凭据视图同步名称、审计无密钥）；
  - 批量导出将多设备与已有节点合并写入同一个 YAML/conf（不再打包 ZIP），`EXPORT` 二次确认，审计无明文；
  - UFW 自动处理：helper 在已启用 UFW 时仅调用固定 `ufw allow <port>/tcp` 与 `<port>/udp`（幂等、不修改 SSH/其他规则、不启用/重置 UFW）；未启用/未安装 UFW 不修改规则；`ufw status`/`ufw allow` 失败返回 `firewall_failed` 且不改变当前配置/服务/备份；测试覆盖成功、未启用、未安装、失败中止与状态解析。
  - Dashboard 双语界面（2026-12-22）：无头 Chrome 冒烟验证英文/中文锁定页面、语言切换会更新 `?lang=` 与文档语言并保留路由/会话；全部主要登录后页面及已有节点弹窗英文模式下无残留中文 UI 文案（仅保留语言切换的「中文」）；`go test ./...`、`node --check` 与禁止 API 检查通过。
  - 本文档不包含任何真实服务器标识或明文密钥。
