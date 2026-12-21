# 💻 CLI

[English](CLI.md) | 简体中文

[← 返回 README](../README.zh-CN.md) · 相关文档：[架构](ARCHITECTURE.zh-CN.md) · [编译](BUILDING.zh-CN.md) · [导出](EXPORT.zh-CN.md) · [运维](OPERATIONS.zh-CN.md) · [安全说明](../SECURITY.zh-CN.md)

## 用法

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

导出格式、入口策略、已有节点、输出覆写与 API 字段详见 [EXPORT.zh-CN.md](EXPORT.zh-CN.md)。

## 首次启动流程（Dashboard）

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

备份/恢复、部署与卸载、测试及已知限制见 [OPERATIONS.zh-CN.md](OPERATIONS.zh-CN.md)。
