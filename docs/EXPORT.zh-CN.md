# 📤 客户端配置导出

[English](EXPORT.md) | 简体中文

[← 返回 README](../README.zh-CN.md) · 相关文档：[架构](ARCHITECTURE.zh-CN.md) · [CLI](CLI.zh-CN.md) · [运维](OPERATIONS.zh-CN.md) · [安全说明](../SECURITY.zh-CN.md)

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

`relaycat export` 命令行参数见 [CLI.zh-CN.md](CLI.zh-CN.md#用法)。
