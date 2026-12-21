/* RelayCat Dashboard — vanilla JS, no external dependencies, no browser storage. */
(() => {
  "use strict";

  // ---------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------
  const state = {
    status: null,
    csrf: null,
    autoLockSeconds: 900,
    appVersion: "dev",
    pinnedVersion: "1.14.9",
    shellActive: false,
    screen: "boot",
    routeSeq: 0,
    routeTimer: null,
    lockEpoch: 0,
    enteringLock: null,
    currentRoute: { name: "overview", id: null },
    activeTasks: new Set(),
    taskFilter: "all",
    auditOutcome: "all",
    auditText: "",
    auditEvents: [],
    auditHasMore: false,
  };

  const appEl = document.getElementById("app");

  // ---------------------------------------------------------------------------
  // Internationalization (English / Simplified Chinese)
  // ---------------------------------------------------------------------------
  function detectLanguage() {
    let queryLang = null;
    try { queryLang = new URLSearchParams(location.search).get("lang"); } catch (e) { queryLang = null; }
    if (queryLang) {
      const v = String(queryLang).trim().toLowerCase();
      if (v === "zh" || v.startsWith("zh-") || v.startsWith("zh_")) return "zh";
      if (v === "en" || v.startsWith("en-") || v.startsWith("en_")) return "en";
    }
    const navLang = (typeof navigator !== "undefined" && (navigator.language || (navigator.languages && navigator.languages[0]))) || "";
    return String(navLang).toLowerCase().startsWith("zh") ? "zh" : "en";
  }
  let currentLang = detectLanguage();

  const EN = {
  "RelayCat 控制台": "RelayCat Dashboard",
  "RelayCat 正在启动…": "RelayCat is starting…",
  "切换到简体中文": "Switch to Simplified Chinese",
  "切换到英文": "Switch to English",
  "语言切换": "Language",
  "中文": "中文",
  "处理中…": "Processing…",
  "提交": "Submit",
  "{n} 秒": "{n} s",
  "{m} 分 {s} 秒": "{m} min {s} s",
  "笔记本": "Laptop",
  "手机": "Phone",
  "平板": "Tablet",
  "路由器": "Router",
  "台式机": "Desktop",
  "其他": "Other",
  "引导服务器": "Bootstrap server",
  "安装 sing-box": "Install sing-box",
  "部署配置": "Deploy config",
  "服务操作": "Service action",
  "授权设备": "Grant access",
  "撤销凭据": "Revoke credential",
  "轮换设备密钥": "Rotate device key",
  "轮换服务器密钥": "Rotate server key",
  "停用设备": "Disable device",
  "启用设备": "Enable device",
  "撤销设备": "Revoke device",
  "引导中": "Bootstrapping",
  "待安装 sing-box": "sing-box pending",
  "部署中": "Deploying",
  "运行就绪": "Ready",
  "异常": "Error",
  "未知": "Unknown",
  "启用": "Enabled",
  "已停用": "Disabled",
  "已撤销": "Revoked",
  "生效中": "Active",
  "设备已停用": "Device disabled",
  "排队中": "Queued",
  "执行中": "Running",
  "成功": "Succeeded",
  "失败": "Failed",
  "拒绝": "Denied",
  "密码": "Password",
  "恢复码": "Recovery code",
  "请求失败": "Request failed",
  "无法连接到本地 RelayCat 服务，请确认 relaycat serve 仍在运行": "Unable to connect to the local RelayCat service. Make sure relaycat serve is still running.",
  "请求失败（HTTP ": "Request failed (HTTP ",
  "）": ")",
  "操作失败": "Operation failed",
  "关闭通知": "Close notification",
  "关闭": "Close",
  "确认": "Confirm",
  "请输入 ": "Enter ",
  " 以确认此操作": " to confirm this action",
  "需要准确输入 ": "Type exactly ",
  "。": ".",
  "取消": "Cancel",
  "确认文本不匹配，请输入 ": "Confirmation text does not match. Enter ",
  "部署任务": "Deployment tasks",
  "任务已排队…": "Task queued…",
  "查看任务": "View tasks",
  "任务记录不存在": "Task record not found",
  "执行中…": "Running…",
  "正在重试获取任务状态…": "Retrying task status…",
  "已完成": "Completed",
  "任务失败": "Task failed",
  "任务完成：": "Task complete: ",
  "（远端配置已自动回滚）": " (remote config automatically rolled back)",
  "任务失败：": "Task failed: ",
  "Vault 默认锁定；主密钥仅存于本机内存，使用 Argon2id + XChaCha20-Poly1305 封装": "Vault is locked by default; the master key exists only in local memory and is wrapped with Argon2id + XChaCha20-Poly1305",
  "通过现有 SSH 服务做 Agentless 管理，不新增公网管理端口、不依赖 FRANDUSTRY 云端": "Agentless management over the existing SSH service; no new public management ports and no FRANDUSTRY cloud dependency",
  "自动生成每服务器、每设备独立的 SS2022 / SIP023 密钥并加密保存": "Generates a dedicated SS2022 / SIP023 key for every server and device, then stores it encrypted",
  "全部前端资源内嵌于单一二进制，不加载任何 CDN、外部字体或遥测脚本": "All frontend assets are embedded in a single binary; no CDNs, external fonts or telemetry scripts are loaded",
  "你的代理服务器，": "Your proxy servers,",
  "由你在本机掌控。": "under your local control.",
  "RelayCat 是一个面向个人与小团队的开源中心化代理服务器管理工具，使用 Shadowsocks 2022 与 sing-box。": "RelayCat is an open-source centralized proxy server manager for individuals and small teams, built on Shadowsocks 2022 and sing-box.",
  "至少 12 个字符": "At least 12 characters",
  "再次输入密码": "Re-enter password",
  "当前构建未报告 Secure Enclave 能力": "This build did not report Secure Enclave capability",
  "当前构建未报告 YubiKey 能力": "This build did not report YubiKey capability",
  "：": ": ",
  "当前环境不可用": "Unavailable in this environment",
  "同时注册硬件解锁方式（推荐）": "Also register hardware unlock methods (recommended)",
  "RelayCat 会先创建密码槽位作为应急后备，并在同一次初始化中把同一个 Master Key 用硬件密钥包装。之后可在「安全设置」中删除密码槽位，只保留硬件解锁。": "RelayCat first creates a password slot as an emergency fallback and wraps the same Master Key with the hardware key during the same initialization. You can later remove the password slot in Security Settings and keep only hardware unlock.",
  "Secure Enclave（本机 Mac 硬件密钥 + Touch ID / 系统密码）": "Secure Enclave (local Mac hardware key + Touch ID / system password)",
  "使用 Secure Enclave 内不可导出的 P-256 密钥；每次解锁都需要 Touch ID 或系统登录密码确认（UserPresence），仅绑定本机。": "Uses a non-exportable P-256 key in Secure Enclave; every unlock requires Touch ID or system password confirmation (UserPresence) and is bound to this Mac only.",
  "不可用": "Unavailable",
  "YubiKey（OTP 槽位 2 的 HMAC-SHA1 challenge-response）": "YubiKey (HMAC-SHA1 challenge-response on OTP slot 2)",
  "提交后请在提示时触摸 YubiKey。RelayCat 不会写入或修改 YubiKey 配置。": "When prompted after submitting, touch your YubiKey. RelayCat never writes to or modifies your YubiKey configuration.",
  "创建本地 Vault 并解锁": "Create local Vault and unlock",
  "Vault 密码至少需要 12 个字符。建议使用较长的口令短语。": "The Vault password must be at least 12 characters. Use a longer passphrase.",
  "两次输入的密码不一致。": "The passwords do not match.",
  "正在创建 Vault 并注册硬件解锁（请在提示时触摸 YubiKey）…": "Creating Vault and registering hardware unlock (touch your YubiKey when prompted)…",
  "正在标定 Argon2id 并创建 Vault…": "Calibrating Argon2id and creating Vault…",
  "已同时注册硬件解锁方式：": "Hardware unlock methods registered: ",
  "、": ", ",
  "。下次锁定后可直接用硬件解锁。": ". You can use hardware unlock directly after the next lock.",
  "初始化失败": "Initialization failed",
  "Vault 应急密码（至少 12 个字符）": "Vault emergency password (at least 12 characters)",
  "密码只用于派生 KEK 以包装随机 Master Key；不会离开本机，也不会上传或写入日志。即使主要使用硬件解锁，也建议先设置密码，成功注册硬件后再在安全设置中决定是否移除密码槽位。": "The password is only used to derive the KEK that wraps the random Master Key; it never leaves this machine and is never uploaded or written to logs. Even if you mainly use hardware unlock, set a password first, then decide in Security Settings whether to remove the password slot after hardware registration succeeds.",
  "确认密码": "Confirm password",
  "遗失所有解锁方式将无法恢复 Vault。硬件注册失败不会影响密码解锁，可稍后在「安全设置」中重试。": "If you lose all unlock methods, the Vault cannot be recovered. A hardware registration failure does not affect password unlock; you can retry later in Security Settings.",
  "初始化本地 Vault": "Initialize local Vault",
  "这是首次启动。RelayCat 会在本机 SQLite 中创建一个使用 Envelope Encryption 的加密 Vault；可同时注册 Secure Enclave / YubiKey 硬件解锁。": "This is the first launch. RelayCat will create an encrypted Vault using Envelope Encryption in local SQLite; you can also register Secure Enclave / YubiKey hardware unlock.",
  "所有数据保存在本机。没有云端账户、没有遥测。": "All data stays on this machine. No cloud accounts, no telemetry.",
  "无法读取 Vault 状态：": "Unable to read Vault status: ",
  "重试": "Retry",
  "输入 Vault 密码": "Enter Vault password",
  "解锁 Vault": "Unlock Vault",
  "正在解锁…": "Unlocking…",
  "解锁失败": "Unlock failed",
  "请输入 Vault 密码。": "Enter the Vault password.",
  "正在派生密钥并解锁…": "Deriving key and unlocking…",
  "解锁": "Unlock",
  "请输入恢复码。": "Enter the recovery code.",
  "恢复码无效": "Invalid recovery code",
  "使用恢复码解锁": "Unlock with recovery code",
  "输入注册该槽位时保存的 256-bit 恢复码（RC1-…）。恢复码区分大小写不敏感，可包含连字符。": "Enter the 256-bit recovery code saved when this slot was registered (RC1-…). Recovery codes are case-insensitive and may contain hyphens.",
  "使用 Secure Enclave 解锁": "Unlock with Secure Enclave",
  "使用 YubiKey 解锁（需触摸）": "Unlock with YubiKey (touch required)",
  "请触摸 YubiKey…": "Touch your YubiKey…",
  "请在 Touch ID 或系统密码提示中确认…": "Confirm in the Touch ID or system password prompt…",
  "可用": "Available",
  "当前环境不支持": "Not supported in this environment",
  "Vault 密码": "Vault password",
  "未注册密码解锁方式": "No password unlock method registered",
  "请使用下方已注册的硬件或恢复码解锁方式。": "Use a registered hardware or recovery-code unlock method below.",
  "已注册的其他解锁方式": "Other registered unlock methods",
  "硬件解锁能力检测": "Hardware unlock capability check",
  "Vault 当前处于锁定状态。解锁前，所有服务器、设备、密钥与配置导出 API 均会拒绝访问。": "The Vault is currently locked. Until it is unlocked, all server, device, key and config export APIs will reject requests.",
  "Alt+Tab 离开后，空闲超时会自动锁定并清除内存中的主密钥与所有 Dashboard 会话。": "After leaving with Alt+Tab, idle timeout will automatically lock the Vault and clear the master key and all Dashboard sessions from memory.",
  "无法启动 RelayCat Dashboard：": "Unable to start RelayCat Dashboard: ",
  "未知错误": "Unknown error",
  "管理": "Manage",
  "概览": "Overview",
  "本地 Vault、服务器与最近活动": "Local Vault, servers and recent activity",
  "服务器": "Servers",
  "通过现有 SSH 服务管理远程 sing-box 节点": "Manage remote sing-box nodes through the existing SSH service",
  "已有节点": "Existing nodes",
  "手动添加的外部节点；可写入导出配置，但无法远程管理": "Manually added external nodes; included in exports, but not remotely managed",
  "设备": "Devices",
  "为每台设备分配独立 SIP023 身份与密钥": "Assign a dedicated SIP023 identity and key to each device",
  "代理凭据": "Proxy credentials",
  "查看和管理每设备 × 每服务器的独立用户密钥": "View and manage per-device × per-server user keys",
  "配置导出": "Config export",
  "按设备生成 Mihomo / Surge / SIP002 / Shadowrocket 配置": "Generate Mihomo / Surge / SIP002 / Shadowrocket configs per device",
  "运维与安全": "Operations & Security",
  "查看部署、轮换与回滚任务的执行状态": "View status of deployment, rotation and rollback tasks",
  "审计日志": "Audit log",
  "只追加的非敏感安全事件记录": "Append-only, non-sensitive security event log",
  "安全设置": "Security settings",
  "Vault、解锁方式、密码与自动锁定": "Vault, unlock methods, password and auto-lock",
  "主导航": "Main navigation",
  "Vault 已解锁 · 自动锁定 ": "Vault unlocked · auto-lock ",
  "锁定 Vault": "Lock Vault",
  "刷新": "Refresh",
  "1 小时": "1 hour",
  "{n} 小时": "{n} hours",
  "1 分钟": "1 minute",
  "{n} 分钟": "{n} minutes",
  "1 秒": "1 second",
  "加载中…": "Loading…",
  "加载失败": "Failed to load",
  "发生未知错误": "An unknown error occurred",
  "服务器详情": "Server details",
  "实时状态、配置版本历史与已授权设备": "Live status, config version history and authorized devices",
  "手动锁定 Vault": "Lock Vault manually",
  "锁定后将立即清除内存中的 Vault 主密钥并注销所有 Dashboard 会话；正在远程运行的 sing-box 代理服务不受影响，会继续运行。": "Locking immediately clears the Vault master key from memory and signs out all Dashboard sessions; remote sing-box proxy services keep running unaffected.",
  "有部署任务正在运行，请等待任务完成后再锁定 Vault。": "Deployment tasks are running. Wait for them to finish before locking the Vault.",
  "Vault 已锁定": "Vault locked",
  "添加服务器": "Add server",
  "通过现有 SSH 服务探测并引导，不新增公网管理端口": "Probe and bootstrap through the existing SSH service without opening new public management ports",
  "例如 server.example.com 或 203.0.113.10": "e.g. server.example.com or 203.0.113.10",
  "例如 deploy": "e.g. deploy",
  "探测服务器": "Probe server",
  "请输入服务器地址。": "Enter the server address.",
  "SSH 端口必须在 1..65535 之间。": "SSH port must be between 1 and 65535.",
  "请输入 SSH 用户名。": "Enter the SSH username.",
  "正在通过系统 SSH Agent 连接并探测…": "Connecting and probing via system SSH Agent…",
  "初次认证使用系统 SSH Agent": "Initial authentication uses the system SSH Agent",
  "RelayCat 通过 SSH_AUTH_SOCK 请求 Agent 签名，不读取、不导出私钥，也不会启用 Agent Forwarding。若 Agent 未加载初始登录密钥，请先执行 ssh-add。": "RelayCat asks the Agent to sign via SSH_AUTH_SOCK without reading or exporting private keys, and never enables Agent Forwarding. If the Agent has not loaded your initial login key, run ssh-add first.",
  "服务器地址（IP 或主机名）": "Server address (IP or hostname)",
  "SSH 端口": "SSH port",
  "SSH 用户名": "SSH username",
  "RelayCat 仅探测系统信息、权限、磁盘、端口与 systemd 状态，不会在确认前写入任何内容。现有 SSH 服务是唯一管理传输层。": "RelayCat only probes system information, permissions, disks, ports and systemd status, and writes nothing before confirmation. The existing SSH service is the only management transport.",
  "粘贴上方 Host Key 指纹以确认": "Paste the Host Key fingerprint above to confirm",
  "例如 Tokyo Exit": "e.g. Tokyo Exit",
  "2022-blake3-aes-128-gcm（16 字节，推荐）": "2022-blake3-aes-128-gcm (16 bytes, recommended)",
  "2022-blake3-aes-256-gcm（32 字节）": "2022-blake3-aes-256-gcm (32 bytes)",
  "客户端连接地址（默认同服务器地址）": "Client connection address (defaults to server address)",
  "确认并开始引导": "Confirm and start bootstrap",
  "此服务器不满足首次引导条件（需要 Linux amd64/arm64、systemd 与免密 sudo）。": "This server does not meet the first-bootstrap requirements (requires Linux amd64/arm64, systemd and passwordless sudo).",
  "必须先核对并勾选确认 Host Key 指纹。": "Verify and check the Host Key fingerprint confirmation first.",
  "输入的指纹与探测结果不一致，无法继续。": "The entered fingerprint does not match the probe result; cannot continue.",
  "必须明确确认允许使用 sudo 完成首次引导。": "You must explicitly confirm that sudo may be used for the first bootstrap.",
  "请填写服务器名称。": "Enter a server name.",
  "代理端口必须在 1024..65535 之间（不使用 80/443）。": "Proxy port must be between 1024 and 65535 (do not use 80/443).",
  "正在生成管理密钥并创建服务器…": "Generating management key and creating server…",
  "服务器已创建，正在引导受限管理账户…": "Server created. Bootstrapping restricted management account…",
  "无": "None",
  "1 探测完成": "1 Probe complete",
  "2 核对指纹并确认": "2 Verify fingerprint and confirm",
  "目标服务器暂不满足条件": "Target server does not meet requirements",
  "不支持的系统架构：": "Unsupported system architecture: ",
  "（仅支持 linux/amd64、linux/arm64）。": " (only linux/amd64 and linux/arm64 are supported).",
  "未检测到 systemd。": "systemd was not detected.",
  "初始账户没有免密 sudo 权限。": "The initial account does not have passwordless sudo.",
  "探测提示": "Probe warnings",
  "操作系统": "Operating system",
  "CPU 架构": "CPU architecture",
  "初始账户": "Initial account",
  "免密可用": "passwordless",
  "可用磁盘": "Available disk",
  "当前监听端口": "Listening ports",
  " ／ UDP ": " / UDP ",
  "检测到的命令": "Detected commands",
  "已有 RelayCat 路径": "Existing RelayCat paths",
  "验证 SSH Host Key 指纹": "Verify SSH Host Key fingerprint",
  "这是服务器在本次 SSH 握手中提供的 Host Key 指纹（": "This is the Host Key fingerprint presented by the server in this SSH handshake (",
  "）。请通过独立可信渠道核对，例如登录服务器后运行 ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub。未经你明确确认，RelayCat 不会信任该密钥。": "). Verify it through an independent trusted channel, for example by logging into the server and running ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub. RelayCat will not trust this key without your explicit confirmation.",
  "我已通过独立可信渠道核对，确认该指纹属于目标服务器": "I verified through an independent trusted channel that this fingerprint belongs to the target server",
  "再次粘贴指纹以确认": "Paste the fingerprint again to confirm",
  "首次引导需要 sudo 权限（明确确认）": "First bootstrap requires sudo (explicit confirmation)",
  "引导会使用 ": "Bootstrap will use ",
  " 的 sudo 权限创建受限的 relaycat 系统账户、安装管理公钥（authorized_keys 使用 restrict + forced command）、安装 root 持有的受限 helper、写入专属 sudoers drop-in 与 relaycat-sing-box.service。引导阶段不会修改 sshd 配置、SSH 端口、防火墙或现有管理员账户的登录权限；后续部署配置时若检测到已启用的 UFW，会自动放行代理端口 TCP/UDP，不会启用或重置 UFW。": "'s sudo privileges to create the restricted relaycat system account, install the management public key (authorized_keys using restrict + forced command), install a root-owned restricted helper, and write a dedicated sudoers drop-in and relaycat-sing-box.service. The bootstrap phase does not modify sshd config, the SSH port, firewall rules or existing admin login access; during later config deployment, if an enabled UFW is detected, the proxy port TCP/UDP will be allowed automatically without enabling or resetting UFW.",
  "我确认允许使用 sudo 完成上述 RelayCat 首次引导": "I confirm that sudo may be used to complete the RelayCat first bootstrap described above",
  "代理服务参数": "Proxy service parameters",
  "服务器名称": "Server name",
  "Shadowsocks 2022 方法": "Shadowsocks 2022 method",
  "代理端口（TCP + UDP，≥1024，不使用 80/443）": "Proxy port (TCP + UDP, ≥1024, do not use 80/443)",
  "客户端连接地址（可选）": "Client connection address (optional)",
  "服务器将生成独立的 SS2022 服务器 PSK 和独立的 ECDSA P-521 管理密钥。每个设备之后会获得独立的 SIP023 用户密钥。": "The server gets a dedicated SS2022 server PSK and a dedicated ECDSA P-521 management key. Each device later receives its own SIP023 user key.",
  "上一步": "Back",
  "例如 MacBook Pro": "e.g. MacBook Pro",
  "（": " (",
  "可选备注": "Optional notes",
  "保存修改": "Save changes",
  "添加设备": "Add device",
  "请输入设备名称。": "Enter a device name.",
  "正在保存…": "Saving…",
  "设备已更新": "Device updated",
  "设备已添加": "Device added",
  "编辑设备": "Edit device",
  "每台设备使用独立身份与独立用户密钥": "Each device uses its own identity and dedicated user key",
  "设备名称": "Device name",
  "设备类型": "Device type",
  "备注（可选）": "Notes (optional)",
  "授权并部署": "Grant and deploy",
  "该设备已拥有所有就绪服务器的授权，或尚无已就绪的服务器。": "This device is already authorized on all ready servers, or there are no ready servers yet.",
  "请先选择设备。": "Select a device first.",
  "将为该设备在此服务器上生成独立的 SIP023 用户名与 SS2022 用户 PSK，部署后验证 TCP/UDP 连通性再写入 Vault。": "A dedicated SIP023 username and SS2022 user PSK will be generated for this device on this server; TCP/UDP connectivity is verified after deployment before saving to the Vault.",
  "请选择设备和服务器。": "Select a device and a server.",
  "正在加入部署队列…": "Adding to deployment queue…",
  "授权任务已排队，正在部署新用户并验证代理…": "Grant task queued; deploying the new user and verifying the proxy…",
  "授予设备访问权限": "Grant device access",
  "独立设备 × 独立服务器 = 独立 SIP023 用户密钥": "One device × one server = one dedicated SIP023 user key",
  "运行就绪 / 已登记": "Ready / registered",
  "启用中 / 全部设备": "Enabled / all devices",
  "生效凭据": "Active credentials",
  " 个已撤销": " revoked",
  "配置部署版本": "Config deployment versions",
  "已成功部署并验证的版本总数": "Total versions successfully deployed and verified",
  "快速操作": "Quick actions",
  "从零开始：添加服务器 → 安装 sing-box → 添加设备并授权 → 按设备导出配置": "Start here: add a server → install sing-box → add devices and grant access → export configs per device",
  "导出配置": "Export config",
  "欢迎使用 RelayCat": "Welcome to RelayCat",
  "当前还没有服务器。点击「添加服务器」，使用系统 SSH Agent 探测并引导第一台 Linux 服务器。之后安装 sing-box，添加设备并为其授权，即可导出客户端配置。": "No servers yet. Click Add server to probe and bootstrap your first Linux server using the system SSH Agent. Then install sing-box, add a device and grant access to export a client config.",
  "配置 v": "Config v",
  "端口 ": "Port ",
  "详情": "Details",
  "已登记的代理服务器": "Registered proxy servers",
  "管理服务器": "Manage servers",
  "系统 / 协议": "OS / protocol",
  "状态": "Status",
  "代理服务": "Proxy service",
  "sing-box / 配置": "sing-box / config",
  "最近部署": "Last deployed",
  "还没有服务器": "No servers yet",
  "使用已有 SSH 服务引导一台 Linux 服务器，RelayCat 会在其上部署受限 helper 与 sing-box。": "Bootstrap a Linux server over its existing SSH service; RelayCat deploys a restricted helper and sing-box on it.",
  "已自动回滚": "rolled back automatically",
  "暂无部署任务": "No deployment tasks yet",
  "暂无审计事件": "No audit events yet",
  "最近部署任务": "Recent deployment tasks",
  "全部任务": "All tasks",
  "最近审计事件": "Recent audit events",
  "已登记的服务器": "Registered servers",
  " 台 · 所有远程操作通过现有 SSH 服务与受限 helper 完成": " server(s) · all remote operations go through the existing SSH service and restricted helper",
  "RelayCat 使用服务器上已有的 OpenSSH 服务作为唯一管理通道。首次注册需要通过系统 SSH Agent 完成身份认证、核对 Host Key 指纹并明确确认 sudo 引导。": "RelayCat uses the server's existing OpenSSH service as its only management channel. First registration authenticates through the system SSH Agent, verifies the Host Key fingerprint, and explicitly confirms sudo bootstrap.",
  "添加第一台服务器": "Add first server",
  "重试安装/部署": "Retry install/deploy",
  "查看详情": "View details",
  "最近错误": "Latest error",
  "系统 / 架构": "OS / architecture",
  "sing-box 版本": "sing-box version",
  "未安装": "Not installed",
  "TCP / UDP 代理端口": "TCP / UDP proxy port",
  "配置版本": "Config version",
  "Host Key 指纹": "Host Key fingerprint",
  "重新部署": "Redeploy",
  "重命名": "Rename",
  "安装 sing-box ": "Install sing-box ",
  " 并首次部署": " and perform first deployment",
  "RelayCat 将从官方 GitHub Release 下载明确指定版本的 sing-box 发行包，校验内置 SHA-256 摘要后安装到 /usr/local/libexec/relaycat/sing-box，并通过 root 持有的受限 helper 部署初始 SS2022 配置。": "RelayCat downloads the exact pinned sing-box release from the official GitHub Release, verifies the embedded SHA-256 digest, installs it to /usr/local/libexec/relaycat/sing-box, and deploys the initial SS2022 config through the root-owned restricted helper.",
  "不会运行任何 curl | sh 脚本，不会覆盖系统包管理器安装的 sing-box，也不会修改 80/443 端口或现有 Nginx/SSH/DNS 服务。": "It never runs curl | sh scripts, never overwrites a system-package sing-box install, and never modifies ports 80/443 or existing Nginx/SSH/DNS services.",
  "安装并部署": "Install and deploy",
  "安装任务已排队": "Install task queued",
  "重新部署当前配置": "Redeploy current config",
  "将根据 Vault 中当前生效的设备授权重新生成候选配置，在服务器上依次执行 sing-box check、加密备份当前配置、原子替换、重启服务、验证监听与 TCP/UDP 代理连通性。任何一步失败都会自动回滚到上一版本。": "Regenerates a candidate config from the currently effective device authorizations in the Vault, then runs sing-box check, encrypted backup of the current config, atomic replacement, service restart, and listener plus TCP/UDP proxy connectivity verification on the server in sequence. Any failed step automatically rolls back to the previous version.",
  "部署任务已排队": "Deployment task queued",
  "例如 🇨🇦 Tokyo Exit": "e.g. 🇨🇦 Tokyo Exit",
  "保存名称": "Save name",
  "请输入服务器名称。": "Enter a server name.",
  "服务器名称已更新": "Server name updated",
  "重命名服务器": "Rename server",
  "仅修改 RelayCat 中的显示名称与导出节点名，不改服务器地址、端口或远程配置": "Only changes the display name and exported node name in RelayCat; does not change the server address, port or remote config",
  "当前名称": "Current name",
  "地址": "Address",
  "新的服务器名称（支持中文、国旗 emoji 等 Unicode 字符）": "New server name (supports Unicode characters such as Chinese and flag emoji)",
  "名称长度 1..64 个字符；导出时过长的名称会按策略名规则截断/清理。重命名不会修改正在运行的 sing-box 配置。": "Name length is 1..64 characters; longer names are truncated/sanitized by policy name rules during export. Renaming does not modify the running sing-box config.",
  "服务器不存在或已被移除。": "Server does not exist or has been removed.",
  "服务器详情 · ": "Server details · ",
  "查询状态": "Check status",
  "正在查询…": "Checking…",
  "查询完成：服务 {service} · sing-box {version} · 配置用户 {users} · 加密备份 {backups} 个": "Check complete: service {service} · sing-box {version} · config users {users} · encrypted backups: {backups}",
  "检测到的现有活动服务：": "Existing active services detected: ",
  "（RelayCat 未做任何修改）": " (no changes made by RelayCat)",
  "轮换服务器 PSK 与全部用户密钥": "Rotate server PSK and all user keys",
  "所有客户端都需要重新导出配置": "All clients must export configs again",
  "此操作会生成新的服务器 PSK，并为每个未撤销的设备生成新的独立用户 PSK，在单次配置部署中原子切换。若部署或验证失败，服务器会自动回滚，Vault 保留旧密钥，现有客户端不会失去连接。成功后旧导出配置全部失效。": "This generates a new server PSK and a new dedicated user PSK for every non-revoked device, switched atomically in one config deployment. If deployment or verification fails, the server rolls back automatically, the Vault keeps the old keys and existing clients stay connected. After success, all old exported configs become invalid.",
  "轮换全部密钥": "Rotate all keys",
  "输入服务器名称 ": "Enter server name ",
  " 以确认轮换": " to confirm rotation",
  "服务操作：": "Service action: ",
  "将对 relaycat-sing-box.service 执行 systemctl {action}。该操作不会修改配置，也不会影响其他 systemd 服务。": "Runs systemctl {action} on relaycat-sing-box.service. This does not modify config or affect other systemd services.",
  "服务": "Service",
  "输入 ": "Enter ",
  " 以确认": " to confirm: ",
  "重新部署配置": "Redeploy config",
  "启动服务": "Start service",
  "重启服务": "Restart service",
  "停止服务": "Stop service",
  "客户端连接地址": "Client connection address",
  "SSH 状态": "SSH status",
  "需要关注": "Needs attention",
  "受管 · ECDSA P-521": "Managed · ECDSA P-521",
  "SSH 管理用户": "SSH management user",
  " · 强制命令 / restrict": " · forced command / restrict",
  "管理公钥指纹": "Management public key fingerprint",
  "代理服务状态": "Proxy service status",
  "TCP / UDP 端口": "TCP / UDP port",
  "配置版本 / 最近部署": "Config version / last deployed",
  "版本": "Version",
  "部署时间": "Deployed at",
  "说明": "Note",
  "用户数": "Users",
  "连通性验证": "Connectivity check",
  "上一版本备份 ID": "Previous backup ID",
  "已部署": "Deployed",
  "监听 ✓": "Listener ✓",
  "监听 ?": "Listener ?",
  "无用户仅监听检查": "Listener check only (no users)",
  "尚无配置版本历史。": "No config version history yet.",
  "SIP023 用户名": "SIP023 username",
  "方法": "Method",
  "密钥轮换时间": "Key rotated at",
  "创建时间": "Created at",
  "尚未授权任何设备。前往「设备」页添加设备并授予此服务器的访问权限。": "No devices authorized yet. Go to Devices to add a device and grant access to this server.",
  "前往设备页": "Go to Devices",
  "返回服务器": "Back to servers",
  "sing-box 未部署": "sing-box not deployed",
  "最近一次远程操作未完成": "Latest remote operation did not complete",
  "服务器信息": "Server information",
  "所有敏感字段均加密存储于本地 Vault；页面不显示 SSH 私钥与 PSK": "All sensitive fields are stored encrypted in the local Vault; this page never shows SSH private keys or PSKs",
  "登记于 ": "Registered at ",
  "已授权设备": "Authorized devices",
  "每个设备在此服务器上拥有独立 SIP023 用户名与用户 PSK（不在此处显示）": "Each device has its own SIP023 username and user PSK on this server (not shown here)",
  "配置版本历史": "Config version history",
  "仅保留成功部署并通过验证的版本；旧配置在服务器端以 AES-256-GCM 加密备份，最多保留 10 份": "Only versions that deployed and verified successfully are kept; old configs are backed up on the server with AES-256-GCM, up to 10 copies",
  "设备管理": "Device management",
  "为每台设备独立授权服务器；停用会从所有服务器配置中移除该设备，撤销不可恢复": "Authorize servers per device; disabling removes the device from all server configs, and revocation is irreversible",
  "还没有设备": "No devices yet",
  "先添加你的笔记本、手机、平板或路由器，再为它授权需要访问的服务器。每台设备在每个服务器上都会获得独立密钥，不会全网复用。": "Add your laptop, phone, tablet or router first, then authorize the servers it can access. Each device gets a dedicated key on every server rather than reusing one key everywhere.",
  "添加第一台设备": "Add first device",
  "未知服务器": "Unknown server",
  "尚未授权任何服务器": "No servers authorized",
  "编辑": "Edit",
  "授权服务器": "Authorize server",
  "停用": "Disable",
  "停用设备 ": "Disable device ",
  "将立即撤销运行中的代理访问": "Running proxy access will be revoked immediately",
  "停用后，该设备在所有服务器上的用户会被从运行配置中移除并验证连通性。凭据本身保留但不可用，可稍后重新启用；停用期间不能进行配置导出。若任一服务器更新失败，已更新的服务器会被补偿回滚，设备保持启用。": "After disabling, this device's users are removed from running configs on every server and connectivity is verified. Credentials are kept but become unusable, and the device can be re-enabled later; config export is unavailable while disabled. If any server update fails, already-updated servers are compensated with rollback and the device stays enabled.",
  "输入设备名称 ": "Enter device name ",
  " 以确认停用": " to confirm disabling",
  "重新启用设备 ": "Re-enable device ",
  "将把该设备仍有效的授权重新部署到所有相关服务器并验证连通性。此操作不会自动轮换此前使用过的密钥；如需更换密钥，请在启用后轮换。": "Re-deploys the device's still-valid authorizations to all relevant servers and verifies connectivity. This does not automatically rotate previously used keys; rotate them after enabling if needed.",
  "撤销": "Revoke",
  "撤销设备 ": "Revoke device ",
  "不可恢复操作": "Irreversible operation",
  "将立即从此设备拥有凭据的全部服务器配置中移除对应用户，把所有凭据标记为已撤销，并阻止再次导出或授权。设备记录保留用于审计。若多台服务器中的任意一台部署失败，已变更的服务器会补偿回滚。": "Immediately removes the corresponding users from every server config where this device has credentials, marks all credentials as revoked, and blocks further export or authorization. The device record is retained for auditing. If deployment fails on any of multiple servers, already-changed servers are compensated with rollback.",
  "关联凭据数量：": "Associated credentials: ",
  " 以确认永久撤销": " to confirm permanent revocation",
  " 个生效": " active",
  "备注": "Notes",
  "操作": "Actions",
  "已有节点（无法管理）": "Existing nodes (unmanaged)",
  "手动添加的外部 Shadowsocks 节点；RelayCat 仅加密保管凭据并纳入导出，无法部署、轮换或撤销其服务端配置": "Manually added external Shadowsocks nodes; RelayCat only stores their credentials encrypted and includes them in exports, and cannot deploy, rotate or revoke their server-side config",
  "添加已有节点": "Add existing node",
  "这些节点不受 RelayCat 管理": "These nodes are not managed by RelayCat",
  "它们不出现在服务器、凭据或任务列表中，也不能执行安装、轮换、撤销等远程操作。导出 Mihomo YAML / Surge / SIP002 / Shadowrocket 时可与其他节点一样选中并写入；密码保存后不再显示。": "They do not appear in the servers, credentials or tasks lists, and cannot be installed, rotated or revoked remotely. When exporting Mihomo YAML / Surge / SIP002 / Shadowrocket they can be selected and written like other nodes; the password is not shown again after saving.",
  "还没有已有节点": "No existing nodes yet",
  "如果你已经有其他服务商或个人搭建的节点，可手动填写名称、地址、端口、加密方式与密码，随后在「配置导出」中与 RelayCat 托管节点一起输出。": "If you already have nodes from another provider or your own setup, enter their name, address, port, method and password manually; they will be included alongside RelayCat-managed nodes in Config Export.",
  "添加第一个已有节点": "Add first existing node",
  "删除": "Delete",
  "删除已有节点：": "Delete existing node: ",
  "仅删除本地保存的节点凭据": "Only deletes the locally stored node credentials",
  "将从此 Vault 删除该外部节点的地址与密码，之后不能再被导出；不会也无法影响该节点在外部服务上的实际运行。": "Removes this external node's address and password from this Vault; it can no longer be exported. It cannot and will not affect the node's actual operation on the external service.",
  "节点": "Node",
  "删除已有节点": "Delete existing node",
  "输入 DELETE 以删除此已有节点凭据": "Enter DELETE to delete this existing node credential",
  "已有节点已删除": "Existing node deleted",
  "无法管理": "Unmanaged",
  "外部节点": "External node",
  "加密方式": "Encryption method",
  "添加时间": "Added at",
  "例如 公司旧节点": "e.g. Old office node",
  "域名 / IPv4 / IPv6": "Domain / IPv4 / IPv6",
  "SS2022 为 serverPSK:userPSK 或单个 Base64 密钥": "For SS2022: serverPSK:userPSK or a single Base64 key",
  "保存已有节点": "Save existing node",
  "请输入节点名称。": "Enter a node name.",
  "请输入节点地址。": "Enter a node address.",
  "端口必须在 1..65535 之间。": "Port must be between 1 and 65535.",
  "请输入加密方式。": "Enter an encryption method.",
  "请输入节点密码。": "Enter a node password.",
  "正在加密保存…": "Encrypting and saving…",
  "已有节点已加密保存": "Existing node saved encrypted",
  "手动录入外部节点；保存后标记为无法管理，仅参与配置导出": "Manually enter an external node; it is marked unmanaged after saving and only participates in config export",
  "密码将加密保存在本地 Vault": "The password is stored encrypted in the local Vault",
  "保存后界面与 API 不再返回明文密码；请确认你拥有该节点的使用权限。": "After saving, neither the UI nor the API returns the plaintext password; make sure you are authorized to use this node.",
  "节点名称": "Node name",
  "节点地址": "Node address",
  "端口": "Port",
  "节点密码（SS2022 常为 serverPSK:userPSK）": "Node password (SS2022 is usually serverPSK:userPSK)",
  "名称最多 48 个字符，不能包含逗号、等号、引号、#、; 或换行。密码不能包含双引号、反斜杠或逗号。SS2022 密码必须是合法 Base64 密钥或 serverPSK:userPSK 组合。": "Name is at most 48 characters and cannot contain commas, equals signs, quotes, #, ; or newlines. Password cannot contain double quotes, backslashes or commas. SS2022 passwords must be a valid Base64 key or serverPSK:userPSK pair.",
  "代理用户密钥": "Proxy user keys",
  "每个用户对应一个独立 SIP023 身份与 SS2022 用户 PSK；客户端密码为 服务器PSK:用户PSK": "Each user has a dedicated SIP023 identity and SS2022 user PSK; the client password is serverPSK:userPSK",
  "授予访问权限": "Grant access",
  "页面默认不显示明文 PSK 与 SSH 私钥": "This page does not show plaintext PSKs or SSH private keys by default",
  "PSK 以 AEAD 加密保存在 Vault 中。需要客户端配置时，请前往「配置导出」选择设备并再次确认后导出；轮换或撤销失败时远端会自动回滚，现有连接不会丢失。": "PSKs are stored encrypted with AEAD in the Vault. To get a client config, go to Config Export, select a device and confirm again before exporting; rotation or revocation failures roll back remotely so existing connections are not dropped.",
  "还没有代理凭据": "No proxy credentials yet",
  "先在「设备」页添加设备，然后为它授权至少一台已部署好 sing-box 的服务器。每台设备在每个服务器上都会生成不同的密钥。": "Add a device on the Devices page first, then authorize at least one server with sing-box deployed. Each device gets a different key on each server.",
  "直接授予访问权限": "Grant access directly",
  "轮换密钥": "Rotate key",
  "轮换设备密钥：": "Rotate device key: ",
  "将为该设备生成新的 SS2022 用户 PSK，在同一服务器上以一次原子部署切换并验证 TCP/UDP 连通性。其他设备的密钥和服务器 PSK 保持不变。": "Generates a new SS2022 user PSK for this device, switched atomically in one deployment on the same server with TCP/UDP connectivity verification. Keys for other devices and the server PSK remain unchanged.",
  "轮换成功后旧配置失效": "Old configs become invalid after a successful rotation",
  "只有在新配置部署并验证成功后，Vault 才会保存新密钥；失败时服务器自动回滚，旧密钥继续有效，客户端只需重新导出配置。": "The Vault saves the new key only after the new config deploys and verifies successfully; on failure the server rolls back automatically, old keys remain valid, and clients simply export configs again.",
  "输入 ROTATE 以确认轮换": "Enter ROTATE to confirm rotation",
  "撤销凭据：": "Revoke credential: ",
  "仅影响此设备在此服务器上的访问": "Only affects this device's access on this server",
  "将从此服务器的运行配置中移除该 SIP023 用户并验证连通性；其他设备和服务器不受影响。若远端部署失败或超时，服务器自动回滚，凭据保持生效。": "Removes this SIP023 user from this server's running config and verifies connectivity; other devices and servers are unaffected. If remote deployment fails or times out, the server rolls back automatically and the credential stays active.",
  "SIP023 用户名：": "SIP023 username: ",
  "输入 REVOKE 以确认撤销": "Enter REVOKE to confirm revocation",
  "设备 ": "Device ",
  "深度防御：每设备独立密钥": "Defense in depth: dedicated key per device",
  "创建 ": "Created ",
  "轮换 ": "Rotated ",
  "撤销 ": "Revoked ",
  "尚未轮换": "Not rotated",
  "服务器 / 方法": "Server / method",
  "时间": "Time",
  "完整 Mihomo 配置：fake-ip-filter、自动 ip-version、入口策略或 [YAML] 覆写补丁": "Full Mihomo config: fake-ip-filter, automatic ip-version, entry policy or [YAML] override patch",
  "Surge iOS / macOS 配置，支持 underlying-proxy 入口策略组": "Surge iOS / macOS config, with underlying-proxy entry policy group support",
  "标准 SIP022 分享链接，每节点一行，不含链式代理": "Standard SIP022 share links, one line per node, without chained proxy",
  "URL-safe Base64 userinfo 兼容链接，适配部分 Shadowrocket 版本": "URL-safe Base64 userinfo compatible links for certain Shadowrocket versions",
  "没有可导出的节点": "No nodes available to export",
  "配置导出按设备或已有节点生成。请先添加并启用设备、授权服务器，或在「已有节点」页手动添加外部节点。": "Config export is generated per device or existing node. Add and enable a device and authorize a server first, or manually add an external node on the Existing nodes page.",
  "前往已有节点": "Go to Existing nodes",
  "由输出覆写模式自动生成逐节点 Transit 组": "Per-node Transit groups are generated automatically by output override mode",
  "未启用": "Disabled",
  "已勾选，但当前格式不支持入口策略（不会写入）": "Enabled, but the current format does not support entry policy (not written)",
  "include_all（全部非落地节点 + DIRECT）· 落地 {n} 个": "include_all (all non-landing nodes + DIRECT) · landing nodes: {n}",
  "selected（指定入口候选 + DIRECT）· 落地 {landing} / 入口 {entry} 个": "selected (specified entry candidates + DIRECT) · landing nodes: {landing} / entry nodes: {entry}",
  "没有启用中的设备；请切换为批量导出或使用已有节点": "No enabled devices; switch to batch export or use existing nodes",
  "请选择设备": "Select a device",
  "请至少勾选一个节点": "Select at least one node",
  "请至少选择一台设备或一个已有节点": "Select at least one device or existing node",
  "设备「": "Device \"",
  "」尚未勾选任何节点": "\" has no nodes selected",
  "输出覆写配置仅支持 Mihomo YAML": "Output override config is only supported for Mihomo YAML",
  "覆写目标主策略组名称不能超过 128 个字符": "Override target main policy group name cannot exceed 128 characters",
  "Mihomo YAML 会为每个节点自动输出 ip-version（双栈/单栈判断），并包含 dns.fake-ip-filter。": "Mihomo YAML automatically outputs ip-version (dual-stack/single-stack detection) for each node and includes dns.fake-ip-filter.",
  "SIP002 / SIP022 分享链接不包含入口策略信息；SS2022 客户端必须支持 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm，且本机时间与服务器相差不超过约 30 秒。": "SIP002 / SIP022 share links do not include entry policy; SS2022 clients must support 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm, and the local clock must be within about 30 seconds of the server.",
  "Shadowrocket 兼容格式使用 URL-safe Base64 userinfo（绕过部分版本对百分号编码 SS2022 链接的解析问题），不包含入口策略；请在目标客户端导入后实际验证连通性。": "The Shadowrocket-compatible format uses URL-safe Base64 userinfo (working around SS2022 percent-encoding parsing issues in some versions) and does not include entry policy; verify connectivity after importing into the target client.",
  "Surge 需要支持 Shadowsocks 2022 的版本；确保 udp-relay=true 已启用 UDP 中继。": "Surge must be a version that supports Shadowsocks 2022; make sure udp-relay=true is enabled for UDP relay.",
  "输出覆写配置：生成 [YAML] 增量补丁，为每个节点创建独立 Transit 组（include-all + 排除自身 + DIRECT），并将节点追加到主策略组「": "Output override config: generates a [YAML] incremental patch that creates a dedicated Transit group for each node (include-all + exclude self + DIRECT) and appends nodes to the main policy group \"",
  "」的 +proxies。": "\" via +proxies.",
  "已勾选入口策略，但输出覆写配置模式会自动生成逐节点 Transit 组，手动入口策略不会写入。": "Entry policy is enabled, but output override mode automatically generates per-node Transit groups; the manual entry policy will not be written.",
  "已勾选入口策略，但当前所选格式（": "Entry policy is enabled, but the selected format (",
  "）不支持 dialer-proxy / underlying-proxy，入口策略不会写入导出文件。": ") does not support dialer-proxy / underlying-proxy; entry policy will not be written to the export file.",
  "入口策略组「": "Entry policy group \"",
  "」（": "\" (",
  "）仅写入 Mihomo YAML / Surge 文件；非链式格式会自动忽略。": ") is only written to Mihomo YAML / Surge files; non-chain formats ignore it automatically.",
  "已启用入口策略，请至少选择一个落地节点": "Entry policy is enabled; select at least one landing node",
  "selected 入口策略至少需要选择一个入口候选节点": "selected entry policy requires at least one entry candidate node",
  "落地节点不能同时作为入口候选节点（会形成代理环）": "A landing node cannot also be an entry candidate node (would create a proxy loop)",
  "落地节点缺少可用的入口候选节点（需同时在已选节点中）": "Landing nodes lack an available entry candidate (it must also be among the selected nodes)",
  "全部已选节点都是落地节点，include_all 至少需要一个非落地入口候选节点": "All selected nodes are landing nodes; include_all requires at least one non-landing entry candidate node",
  "没有启用中的设备，请使用批量导出或前往已有节点页": "No enabled devices; use batch export or go to the Existing nodes page",
  "单设备导出": "Single-device export",
  "批量导出（单文件）": "Batch export (single file)",
  "没有启用中的设备；请改用批量导出，或前往「已有节点」页管理外部节点。": "No enabled devices; use batch export, or manage external nodes on the Existing nodes page.",
  "没有启用中的设备；可直接勾选下方已有节点并导出为一个配置文件。": "No enabled devices; you can select existing nodes below and export them as one config file.",
  " 个已授权节点": " authorized node(s)",
  "已选 {n} 个节点": "{n} node(s) selected",
  "未选中": "Not selected",
  "设备（可多选，合并到同一配置文件）": "Devices (multi-select, merged into one config file)",
  "批量导出会把所选设备的节点、下方勾选的已有节点以及入口策略写入同一个配置文件（默认单 YAML），不再拆分为多个文件或 ZIP。": "Batch export writes the selected devices' nodes, existing nodes selected below and the entry policy into one config file (single YAML by default), instead of splitting into multiple files or a ZIP.",
  "配置格式": "Config format",
  "输出覆写配置": "Output override config",
  "生成 [YAML] 增量覆写补丁（proxies+、proxy-groups+、proxy-groups*、dns.fake-ip-filter+），用于合并进已有 Mihomo 配置": "Generates a [YAML] incremental override patch (proxies+, proxy-groups+, proxy-groups*, dns.fake-ip-filter+) for merging into an existing Mihomo config",
  "仅 Mihomo YAML 支持输出覆写配置。": "Only Mihomo YAML supports output override config.",
  "覆写目标主策略组名称": "Override target main policy group name",
  "所有导出节点会追加到该策略组的 +proxies；默认 Proxies，可填写你现有配置中的主策略组名称。": "All exported nodes are appended to this policy group's +proxies; defaults to Proxies, or enter the main policy group name from your existing config.",
  "1. 选择导出范围与格式": "1. Choose export scope and format",
  "只导出该设备已授权节点 + 勾选的已有节点": "Exports only this device's authorized nodes + selected existing nodes",
  "多台设备与已有节点一起写入同一个配置文件": "Multiple devices and existing nodes are written into the same config file",
  "该设备尚无已授权且就绪的托管节点": "This device has no authorized, ready managed nodes",
  "；你仍可勾选下方已有节点进行导出。": "; you can still select existing nodes below to export.",
  "。请先在设备或凭据页授权服务器，或在「已有节点」页添加外部节点。": ". Authorize a server on the Devices or Credentials page first, or add an external node on the Existing nodes page.",
  "SIP023 用户由系统生成 · ": "SIP023 user generated by the system · ",
  "未选择 RelayCat 设备；将仅导出下方已选的已有节点。": "No RelayCat devices selected; only the existing nodes selected below will be exported.",
  "请先选择至少一台设备或已有节点。": "Select at least one device or existing node first.",
  " 尚无已授权且就绪的节点，请先在设备或凭据页授权服务器。": " has no authorized, ready nodes. Authorize a server on the Devices or Credentials page first.",
  "选择此设备要合并导出的节点": "Choose nodes to include for this device",
  "手动添加的外部节点，随配置照常导出": "Manually added external nodes, exported with the config as usual",
  "输出覆写配置已启用": "Output override config enabled",
  "自动为每个节点生成独立 Transit 组（include-all、exclude-filter 排除自身、包含 DIRECT），并写入 proxies+ / proxy-groups+ / proxy-groups* / dns.fake-ip-filter+；手动入口策略设置不会应用。": "Automatically generates a dedicated Transit group per node (include-all, exclude-filter excluding self, including DIRECT), and writes proxies+ / proxy-groups+ / proxy-groups* / dns.fake-ip-filter+; manual entry policy settings are not applied.",
  "启用入口策略组（dialer-proxy / underlying-proxy）": "Enable entry policy group (dialer-proxy / underlying-proxy)",
  "Cathrix 风格：生成独立 Transit select 组（含 DIRECT），落地节点经由该组选择入口；Mihomo 生成 dialer-proxy，Surge 生成 underlying-proxy。": "Cathrix style: generates a dedicated Transit select group (including DIRECT) through which landing nodes choose an entry; Mihomo gets dialer-proxy, Surge gets underlying-proxy.",
  "当前所选格式不支持入口策略，仅 Mihomo YAML / Surge 可使用。": "The selected format does not support entry policy; only Mihomo YAML / Surge can use it.",
  "入口策略保持勾选，但不会被写入当前格式文件；切换为 Mihomo / Surge 后将生效。": "Entry policy stays checked but will not be written to the current format; it takes effect after switching to Mihomo / Surge.",
  "未启用时直接导出节点本身，不生成入口策略组，也不写入 dialer-proxy / underlying-proxy。": "When disabled, nodes are exported directly without an entry policy group or dialer-proxy / underlying-proxy.",
  "策略组名称": "Policy group name",
  "留空使用 ": "Leave empty to use ",
  "；不能包含逗号、等号、引号、#、; 或换行，且不能与节点同名。": "; cannot contain commas, equals signs, quotes, #, ; or newlines, and cannot match a node name.",
  "入口策略模式": "Entry policy mode",
  "include_all（Cathrix 风格：全部非落地节点 + DIRECT）": "include_all (Cathrix style: all non-landing nodes + DIRECT)",
  "selected（仅指定入口候选节点 + DIRECT）": "selected (specified entry candidate nodes only + DIRECT)",
  "（已有）": " (existing)",
  "落地节点（": "Landing nodes (",
  "请先在节点选择中勾选至少一个节点，再选择落地节点。": "Select at least one node in node selection before choosing landing nodes.",
  "落地节点会写入 dialer-proxy / underlying-proxy 指向入口策略组；必须同时在已选节点中。": "Landing nodes get dialer-proxy / underlying-proxy pointing to the entry policy group; they must also be among selected nodes.",
  "入口候选节点（": "Entry candidate nodes (",
  "没有可选入口候选；请至少勾选一个非落地节点，或将模式改为 include_all。": "No entry candidates available; select at least one non-landing node or change the mode to include_all.",
  "入口候选节点列入 Transit select 组（末尾附 DIRECT）；selected 模式至少选择一个，且不能与落地节点重合。": "Entry candidates are listed in the Transit select group (with DIRECT appended); selected mode requires at least one and it cannot overlap landing nodes.",
  "2. 选择节点与入口策略": "2. Choose nodes and entry policy",
  "{name} {n} 个节点": "{name}: {n} node(s)",
  " · 已有节点 {n} 个": " · existing nodes: {n}",
  "已有节点 {n} 个": "existing nodes: {n}",
  "尚未选择节点": "No nodes selected",
  "格式": "Format",
  "节点数量": "Node count",
  "其中已有节点": "Existing nodes included",
  "输出模式": "Output mode",
  "覆写配置 ([YAML] · 目标组 ": "Override config ([YAML] · target group ",
  "完整配置": "Full config",
  "入口策略": "Entry policy",
  "导出范围": "Export scope",
  "仅此设备已选托管节点与所选已有节点": "Only this device's selected managed nodes and selected existing nodes",
  "导出模式": "Export mode",
  "批量导出（写入同一文件）": "Batch export (written to one file)",
  "仅所选设备节点与所选已有节点": "Only selected devices' nodes and selected existing nodes",
  "导出摘要": "Export summary",
  "导出的文件包含明文代理密钥": "Exported files contain plaintext proxy keys",
  "导出前会再次确认。导出内容只保存在当前页面内存与本机下载文件中；请勿上传到网盘、聊天工具或在线订阅转换服务。下载后建议执行 chmod 600 <文件>。": "You will be asked to confirm again before export. Export content stays only in this page's memory and the local download file; do not upload it to cloud storage, chat tools or online subscription converters. Consider running chmod 600 <file> after downloading.",
  "批量导出明文配置…": "Export plaintext configs in batch…",
  "导出明文配置…": "Export plaintext config…",
  "请先解决上方红色提示后再导出。": "Resolve the red issues above before exporting.",
  "所有配置均在本机生成，不会上传到任何第三方订阅转换服务。": "All configs are generated locally and never uploaded to any third-party subscription converter.",
  "确认批量导出明文代理配置": "Confirm batch export of plaintext proxy configs",
  "确认导出明文代理配置": "Confirm export of plaintext proxy config",
  "即将生成包含明文密钥的配置文件": "A config file containing plaintext keys is about to be generated",
  "配置包含服务器凭据、用户 PSK 或已有节点密码，可直接用于连接代理服务器。请确保当前屏幕与下载目录由你本人控制。": "The config contains server credentials, user PSKs or existing node passwords that can connect directly to proxy servers. Make sure this screen and the download directory are under your control.",
  "将输出 [YAML] 增量覆写配置，用于合并进已有 Mihomo 配置文件。": "A [YAML] incremental override config will be output for merging into an existing Mihomo config file.",
  "确认并生成单文件": "Confirm and generate single file",
  "确认并导出明文配置": "Confirm and export plaintext config",
  "输入 EXPORT 以确认批量导出明文秘密配置": "Enter EXPORT to confirm batch export of plaintext secrets",
  "输入 EXPORT 以确认导出明文秘密配置": "Enter EXPORT to confirm export of plaintext secrets",
  "导出的客户端配置": "Exported client config",
  "复制内容": "Copy content",
  "已复制到剪贴板": "Copied to clipboard",
  "复制失败，请手动选择文本复制": "Copy failed; select the text and copy manually",
  "下载文件": "Download file",
  "关闭并清除": "Close and clear",
  "配置已生成": "Config generated",
  "此内容包含明文密钥": "This content contains plaintext keys",
  "仅保存在当前页面内存中；关闭此窗口后即从界面清除。请妥善保管下载后的文件（建议 chmod 600，覆写配置请合并到你的本地 Mihomo 配置文件），不要上传到第三方订阅转换服务。": "Kept only in this page's memory; closing this window clears it from the UI. Store downloaded files securely (chmod 600 recommended; merge override configs into your local Mihomo config file) and do not upload them to third-party subscription converters.",
  "已生成 ": "Generated ",
  "，并触发浏览器下载": " and triggered a browser download",
  "服务器 ": "Server ",
  "凭据 ": "Credential ",
  "全部": "All",
  "进行中": "In progress",
  "部署任务队列": "Deployment task queue",
  "并发上限 2；任务进度自动刷新。每次配置部署均经过验证，失败时自动回滚并记录原因": "Concurrency limit 2; task progress refreshes automatically. Every config deployment is verified, and failures roll back automatically with the reason recorded",
  "任务执行中": "Task running",
  "队列空闲": "Queue idle",
  "没有符合条件的任务": "No matching tasks",
  "安装 sing-box、授权设备、轮换密钥等操作都会生成可审计的部署任务。": "Operations such as installing sing-box, granting device access and rotating keys create auditable deployment tasks.",
  "远端配置已自动回滚（rolled_back）": "Remote config rolled back automatically (rolled_back)",
  "任务": "Task",
  "对象": "Target",
  "进度 / 错误": "Progress / error",
  "耗时": "Duration",
  "检测到进行中的任务，列表将自动刷新…": "Active tasks detected; the list refreshes automatically…",
  "任务 ID": "Task ID",
  "类型": "Type",
  "开始时间": "Started at",
  "完成时间": "Finished at",
  "进度信息": "Progress",
  "任务失败 · 远端配置已自动回滚": "Task failed · remote config rolled back automatically",
  "结果（非敏感部署元数据）": "Result (non-sensitive deployment metadata)",
  "任务详情": "Task details",
  "没有匹配的审计事件": "No matching audit events",
  "调整筛选条件或等待新的安全事件。": "Adjust filters or wait for new security events.",
  "加载更早的事件": "Load older events",
  "已加载全部 ": "Loaded all ",
  " 条审计事件": " audit event(s)",
  "筛选动作、资源或详情…": "Filter by action, resource or details…",
  "只追加写入 SQLite；不记录密码、PSK、SSH 私钥、恢复码或 Cookie。最新事件在前": "Append-only in SQLite; never records passwords, PSKs, SSH private keys, recovery codes or cookies. Newest events first",
  "动作": "Action",
  "资源": "Resource",
  "结果": "Outcome",
  "详情（自动脱敏）": "Details (auto-redacted)",
  "5 分钟": "5 minutes",
  "15 分钟（默认）": "15 minutes (default)",
  "30 分钟": "30 minutes",
  "4 小时": "4 hours",
  "（当前）": " (current)",
  "保存自动锁定时间": "Save auto-lock timeout",
  "保存中…": "Saving…",
  "自动锁定时间已更新为 ": "Auto-lock timeout updated to ",
  "Vault 与自动锁定": "Vault and auto-lock",
  "Vault 状态": "Vault status",
  "已解锁": "Unlocked",
  "存储格式": "Storage format",
  "主密钥": "Master key",
  "随机 256-bit，仅存于本进程内存；锁定后擦除（Go GC 下为尽力而为）": "Random 256-bit, kept only in this process memory; erased on lock (best effort under Go GC)",
  "密码 KDF": "Password KDF",
  "Argon2id（参数随槽位记录）": "Argon2id (parameters recorded per slot)",
  "记录加密": "Record encryption",
  "XChaCha20-Poly1305 · 每次加密使用新鲜 192-bit nonce · AAD 绑定版本/类型/ID": "XChaCha20-Poly1305 · fresh 192-bit nonce per encryption · AAD binds version/type/ID",
  "空闲自动锁定": "Idle auto-lock",
  "自动锁定由后台定时器执行；有部署任务运行时不会触发。锁定会清除主密钥、注销全部会话，但不会停止远程 sing-box 服务。": "Auto-lock runs on a background timer and does not trigger while deployment tasks are running. Locking clears the master key and signs out all sessions but does not stop remote sing-box services.",
  "当前 Vault 密码": "Current Vault password",
  "再次输入新密码": "Re-enter new password",
  "修改密码并轮换会话": "Change password and rotate sessions",
  "新密码至少需要 12 个字符。": "The new password must be at least 12 characters.",
  "两次输入的新密码不一致。": "The new passwords do not match.",
  "正在重新包装 Master Key…": "Rewrapping Master Key…",
  "密码已修改；仅重新包装 Master Key，业务记录密文未变，其他会话已失效": "Password changed; only the Master Key was rewrapped, business record ciphertexts are unchanged, and other sessions have been invalidated",
  "修改 Vault 密码": "Change Vault password",
  "只重新包装 Master Key": "Only rewraps the Master Key",
  "修改密码会用 Argon2id 和新盐派生新 KEK 重新包装同一个随机 Master Key，不重新加密任何业务记录；完成后当前会话自动轮换，其他会话全部失效。": "Changing the password derives a new KEK with Argon2id and a new salt to rewrap the same random Master Key without re-encrypting any business records; afterwards the current session rotates automatically and all other sessions are invalidated.",
  "当前密码": "Current password",
  "新密码": "New password",
  "确认新密码": "Confirm new password",
  "删除解锁方式：": "Remove unlock method: ",
  "删除后该解锁方式将无法再用于解锁 Vault。若它是最后一个有效槽位，RelayCat 会拒绝删除以防止 Vault 永久丢失。": "After deletion this unlock method can no longer unlock the Vault. If it is the last valid slot, RelayCat refuses deletion to prevent permanent Vault loss.",
  "删除解锁方式": "Remove unlock method",
  "输入 REMOVE 以确认删除": "Enter REMOVE to confirm removal",
  "解锁方式已删除": "Unlock method removed",
  "槽位 ID ": "Slot ID ",
  " · 创建 ": " · created ",
  " · 最近使用 ": " · last used ",
  "通过「修改密码」轮换": "Rotated via Change password",
  "已注册的解锁方式": "Registered unlock methods",
  " 个 Key Slot · 可随时添加、撤销和替换；禁止删除最后一个有效槽位": " Key Slot(s) · can be added, revoked and replaced at any time; the last valid slot cannot be deleted",
  "当前构建未报告此能力": "This build did not report this capability",
  "注册 ": "Register ",
  " 槽位": " slot",
  "正在执行硬件操作…": "Performing hardware operation…",
  " 槽位已注册": " slot registered",
  "运行时可用": "Available at runtime",
  "硬件能力可用": "Hardware capability available",
  "不支持或不可用": "Unsupported or unavailable",
  "当前平台不支持此解锁方式": "This unlock method is not supported on this platform",
  "使用前请自行在 YubiKey OTP 槽位 2 配置 HMAC-SHA1 challenge-response（例如 ykman otp chalresp --generate --touch 2）。RelayCat 不会写入或修改你的 YubiKey 配置；注册与解锁需要插入同一支 YubiKey 并触摸。": "Before use, configure HMAC-SHA1 challenge-response on YubiKey OTP slot 2 yourself (for example: ykman otp chalresp --generate --touch 2). RelayCat never writes to or modifies your YubiKey configuration; registration and unlock require the same YubiKey inserted and touched.",
  "使用 Secure Enclave 生成不可导出的 P-256 密钥，以 ECDH + HKDF-SHA256 包装主密钥；每次解锁需要通过 Touch ID 或系统登录密码确认（UserPresence）。不需要也不依赖服务器的 ECDSA P-521 SSH 私钥；密钥令牌绑定当前 Mac，无法迁移。": "Uses Secure Enclave to generate a non-exportable P-256 key and wraps the master key with ECDH + HKDF-SHA256; every unlock requires Touch ID or system login password confirmation (UserPresence). It does not need or depend on the server's ECDSA P-521 SSH private key; the key token is bound to this Mac and cannot be migrated.",
  "槽位标签": "Slot label",
  "生成恢复码": "Generate recovery code",
  "生成一次性恢复码": "Generate one-time recovery code",
  "恢复码是一个随机 256-bit 密钥，可离线保存并直接解锁 Vault。它只会在生成后显示一次，RelayCat 不会保存明文恢复码。": "A recovery code is a random 256-bit key that can be stored offline and used directly to unlock the Vault. It is shown only once after generation; RelayCat never stores the plaintext recovery code.",
  "离线恢复码": "Offline recovery code",
  "可选": "Optional",
  "适合离线保存的应急解锁方式。生成后只显示一次；可随时像其他槽位一样撤销。": "An emergency unlock method suited for offline storage. Shown only once after generation; can be revoked at any time like any other slot.",
  "添加解锁方式": "Add unlock method",
  "硬件解锁必须真正执行硬件保护的密码学操作；运行时能力检测会如实显示不可用原因": "Hardware unlock must perform genuine hardware-protected cryptographic operations; runtime capability detection reports unavailability reasons truthfully",
  "内置 Secure Enclave": "Built-in Secure Enclave",
  "手动锁定": "Manual lock",
  "立即清除内存主密钥并注销所有 Dashboard 会话；远程 sing-box 服务继续独立运行。": "Immediately clears the in-memory master key and signs out all Dashboard sessions; remote sing-box services keep running independently.",
  "复制恢复码": "Copy recovery code",
  "恢复码已复制": "Recovery code copied",
  "复制失败，请手动选择复制": "Copy failed; select and copy manually",
  "我已离线保存": "I have saved it offline",
  "一次性恢复码": "One-time recovery code",
  "只显示这一次": "Shown only once",
  "关闭此窗口后将无法再次查看此恢复码。任何获得它的人都可以解锁你的 Vault，请离线妥善保存（例如密码管理器或离线纸质备份），不要截图上传或发送到聊天工具。": "This recovery code cannot be viewed again after closing this window. Anyone who obtains it can unlock your Vault; store it safely offline (for example in a password manager or on paper) and do not screenshot, upload or send it in chat.",
  "我已将恢复码保存在安全位置": "I have saved the recovery code in a safe place"
};
  const BACKEND_EN = {
    "Vault 已经初始化": "Vault is already initialized",
    "两次输入的密码不一致": "The passwords do not match",
    "无法创建会话": "Unable to create session",
    "Vault 尚未初始化": "Vault is not initialized",
    "不支持的解锁方式": "Unsupported unlock method",
    "解锁凭据无效": "Invalid unlock credentials",
    "Vault 未注册密码解锁方式，请使用其他解锁方式": "No password unlock method is registered for this Vault; use another unlock method",
    "解锁槽位数据损坏或格式不受支持": "Unlock slot data is corrupt or its format is not supported",
    "有部署任务正在运行，请等待任务完成后再手动锁定 Vault": "Deployment tasks are running. Wait for them to finish before manually locking the Vault",
    "两次输入的新密码不一致": "The new passwords do not match",
    "当前密码不正确": "Current password is incorrect",
    "Vault 未注册密码解锁槽位": "No password unlock slot is registered for this Vault",
    "密码已修改，但无法创建新会话，请重新解锁": "Password changed, but a new session could not be created. Unlock again",
    "无法读取解锁方式": "Unable to read unlock methods",
    "不支持的解锁方式类型": "Unsupported unlock method type",
    "标签过长": "Label is too long",
    "不能删除最后一个有效解锁方式，否则 Vault 将永久无法解锁": "Cannot delete the last valid unlock method, or the Vault would be permanently inaccessible",
    "解锁方式不存在": "Unlock method not found",
    "无法读取安全设置": "Unable to read security settings",
    "自动锁定时间必须在 60 到 86400 秒之间": "Auto-lock timeout must be between 60 and 86400 seconds",
    "无法保存安全设置": "Unable to save security settings",
    "内置 Secure Enclave": "Built-in Secure Enclave",
    "离线恢复码": "Offline recovery code",
    "密码": "Password",
    "恢复码": "Recovery code",
    "无法读取已有节点列表": "Unable to read existing nodes list",
    "无法生成节点 ID": "Unable to generate node ID",
    "无法保存已有节点": "Unable to save existing node",
    "已有节点不存在": "Existing node not found",
    "无法读取已有节点": "Unable to read existing node",
    "无法删除已有节点": "Unable to delete existing node",
    "无法保存探测结果": "Unable to save probe result",
    "检测到服务器上已存在 RelayCat 路径；如果这是之前引导过的服务器，重新注册会替换其管理公钥并重新部署。": "RelayCat paths already exist on the server; if this server was bootstrapped before, registering again will replace its management public key and redeploy.",
    "未检测到 systemd；RelayCat 需要 systemd 管理代理服务。": "systemd was not detected; RelayCat needs systemd to manage the proxy service.",
    "初始账户没有免密 sudo 权限；首次引导需要管理员明确授权 sudo。": "The initial account does not have passwordless sudo; first bootstrap requires explicit sudo authorization from an administrator.",
    "服务器名称必须为 1..64 个字符且不能包含控制字符": "Server name must be 1..64 characters and cannot contain control characters",
    "仅支持 2022-blake3-aes-128-gcm 与 2022-blake3-aes-256-gcm": "Only 2022-blake3-aes-128-gcm and 2022-blake3-aes-256-gcm are supported",
    "必须明确确认 SSH Host Key 指纹后才能注册": "You must explicitly confirm the SSH Host Key fingerprint before registering",
    "必须明确确认允许使用 sudo 进行首次引导": "You must explicitly confirm that sudo may be used for the first bootstrap",
    "探测结果不存在或已过期，请重新探测": "Probe result is missing or expired; probe again",
    "Host Key 指纹与探测结果不一致，请重新探测并核对": "Host Key fingerprint does not match the probe result; probe again and verify",
    "代理端口不能与 SSH 端口相同": "Proxy port cannot be the same as the SSH port",
    "所选代理端口已被占用，请选择其他端口": "The selected proxy port is already in use; choose another port",
    "目标服务器必须使用 systemd": "The target server must use systemd",
    "初始账户没有免密 sudo，无法完成首次引导": "The initial account has no passwordless sudo and cannot complete first bootstrap",
    "服务器可用磁盘空间不足 50 MiB": "Server available disk space is under 50 MiB",
    "无法生成服务器 ID": "Unable to generate server ID",
    "无法生成 ECDSA P-521 管理密钥": "Unable to generate ECDSA P-521 management key",
    "无法生成 SS2022 服务器密钥": "Unable to generate SS2022 server key",
    "无法保存加密管理密钥": "Unable to save encrypted management key",
    "无法保存服务器记录": "Unable to save server record",
    "无法读取服务器列表": "Unable to read server list",
    "无法保存服务器名称": "Unable to save server name",
    "服务器不存在": "Server not found",
    "无法读取服务器": "Unable to read server",
    "服务器当前状态不允许安装 sing-box，请先完成引导": "The server's current state does not allow installing sing-box; complete bootstrap first",
    "服务器尚未完成首次部署": "The server has not completed its first deployment",
    "action 必须为 start、stop 或 restart": "action must be start, stop or restart",
    "服务器尚未完成部署": "The server has not completed deployment",
    "服务器尚未完成部署，无法轮换服务器密钥": "The server has not completed deployment and cannot rotate server keys",
    "任务不存在": "Task not found",
    "无法读取审计日志": "Unable to read audit log",
    "Vault 已锁定，请先解锁": "Vault is locked; unlock it first",
    "未登录或会话已失效": "Not signed in or session expired",
    "CSRF 校验失败": "CSRF validation failed",
    "请求体过大": "Request body too large",
    "设备名称必须为 1..64 个字符且不能包含控制字符": "Device name must be 1..64 characters and cannot contain control characters",
    "不支持的设备类型": "Unsupported device type",
    "备注不能超过 500 个字符": "Notes cannot exceed 500 characters",
    "备注包含非法字符": "Notes contain invalid characters",
    "无法读取设备列表": "Unable to read device list",
    "无法生成设备 ID": "Unable to generate device ID",
    "无法保存设备": "Unable to save device",
    "设备不存在": "Device not found",
    "无法读取设备": "Unable to read device",
    "只有启用中的设备可以停用": "Only enabled devices can be disabled",
    "只有已停用的设备可以启用": "Only disabled devices can be enabled",
    "action 必须为 disable 或 enable": "action must be disable or enable",
    "设备已经撤销": "Device has already been revoked",
    "无法读取代理凭据": "Unable to read proxy credentials",
    "只有启用中的设备可以获得新授权": "Only enabled devices can receive new authorizations",
    "服务器尚未完成 sing-box 安装与首次部署": "The server has not completed sing-box installation and first deployment",
    "该设备已拥有此服务器的访问权限": "This device already has access to this server",
    "代理凭据不存在": "Proxy credential not found",
    "只有生效中的凭据可以轮换密钥": "Only active credentials can rotate keys",
    "撤销代理凭据": "Revoke proxy credential",
    "轮换设备密钥": "Rotate device key",
    "入口策略模式必须为 include_all（Cathrix 风格）或 selected（指定入口节点）": "Entry policy mode must be include_all (Cathrix style) or selected (specified entry nodes)",
    "落地节点": "Landing node",
    "入口候选节点": "Entry candidate node",
    "启用入口策略时至少需要选择一个落地节点": "Entry policy requires at least one landing node",
    "selected 入口策略至少需要选择一个入口候选节点": "selected entry policy requires at least one entry candidate node",
    "落地节点不能同时作为入口候选（会形成代理环）": "A landing node cannot also be an entry candidate (would create a proxy loop)",
    "输出覆写配置仅支持 Mihomo YAML": "Output override config is only supported for Mihomo YAML",
    "缺少设备 ID": "Missing device ID",
    "只有启用中的设备可以导出配置": "Only enabled devices can export configs",
    "无法读取授权信息": "Unable to read authorization information",
    "所选服务器不存在": "Selected server does not exist",
    "所选的已有节点不存在": "Selected existing node does not exist",
    "已选节点中不包含入口策略的落地节点": "Selected nodes do not include the entry policy landing nodes",
    "落地节点缺少可用的入口候选节点": "Landing nodes lack an available entry candidate node",
    "include_all 入口策略至少需要一个非落地入口候选节点": "include_all entry policy requires at least one non-landing entry candidate node",
    "输出覆写配置会自动为每个节点生成独立 Transit 组，手动入口策略设置已忽略。": "Output override config automatically generates a dedicated Transit group for each node; manual entry policy settings are ignored.",
    "SIP002 / Shadowrocket 分享链接不包含入口策略（dialer-proxy / underlying-proxy）信息，已忽略入口策略配置。": "SIP002 / Shadowrocket share links do not include entry policy (dialer-proxy / underlying-proxy) information; entry policy configuration was ignored.",
    "导出明文代理凭据前必须再次确认（输入 EXPORT）": "You must confirm again before exporting plaintext proxy credentials (enter EXPORT)",
    "不支持的导出格式": "Unsupported export format",
    "请至少选择一台已授权服务器或一个已有节点": "Select at least one authorized server or one existing node",
    "批量导出明文代理凭据前必须再次确认（输入 EXPORT）": "You must confirm again before batch exporting plaintext proxy credentials (enter EXPORT)",
    "批量导出最多选择 32 台设备": "Batch export supports at most 32 devices",
    "批量导出需要至少一台设备或一个已有节点": "Batch export requires at least one device or one existing node",
    "批量导出项缺少设备 ID": "A batch export item is missing a device ID",
    "批量导出项包含重复设备": "Batch export items contain duplicate devices",
    "请为所选设备至少选择一台已授权服务器": "Select at least one authorized server for each selected device",
    "正在通过初始管理员 SSH 会话创建受限 relaycat 账户并安装 helper…": "Creating restricted relaycat account and installing helper via initial admin SSH session…",
    "正在使用新的 RelayCat 专用 ECDSA P-521 密钥验证受限远程凭据…": "Verifying restricted remote credentials with the new RelayCat ECDSA P-521 key…",
    "安装 sing-box 并首次部署": "Install sing-box and perform first deployment",
    "手动重新部署当前配置": "Manually redeploy current config",
    "正在上传候选配置并执行 sing-box check、原子替换、重启与连通性验证…": "Uploading candidate config and running sing-box check, atomic replacement, restart and connectivity verification…",
    "远端未确认部署与监听验证成功": "Remote side did not confirm successful deployment and listener verification",
    "远端未完成 TCP/UDP 代理连通性验证": "Remote side did not complete TCP/UDP proxy connectivity verification",
    "正在从服务器配置中移除用户并验证连通性…": "Removing user from server config and verifying connectivity…",
    "设备已停用，无法轮换密钥；请先启用设备": "Device is disabled and cannot rotate keys; enable it first",
    "凭据未在当前生效配置中": "Credential is not in the currently active config",
    "正在部署并验证新的设备密钥…": "Deploying and verifying new device key…",
    "正在轮换服务器 PSK 及全部未撤销用户 PSK，并验证代理连通性…": "Rotating server PSK and all non-revoked user PSKs, and verifying proxy connectivity…",
    "轮换服务器密钥及全部用户密钥": "Rotate server key and all user keys",
    "应用退出或 Vault 锁定导致任务中断；请检查服务器状态后重试": "Task interrupted because the app exited or the Vault locked; check server status and retry",
    "已中断": "Interrupted",
    "任务入队被取消": "Task enqueue canceled",
    "正在执行": "Running",
    "未检测到 ufw，未修改主机防火墙": "ufw not detected; host firewall not modified",
    "无法识别 ufw status 输出，未修改防火墙": "Could not parse ufw status output; firewall not modified",
    "无活跃用户，仅验证服务状态与监听端口": "No active users; only service status and listening port were verified",
    "SSH 握手未获得 Host Key": "SSH handshake did not provide a Host Key",
    "preflight 输出不完整": "preflight output incomplete",
    "SSH Agent 不可用": "SSH Agent unavailable",
    "节点名称必须为 1..48 个字符，且不能包含逗号、等号、引号、#、; 或换行": "Node name must be 1..48 characters and cannot contain commas, equals signs, quotes, #, ; or newlines",
    "SS2022 节点密码必须为 Base64 密钥或 serverPSK:userPSK 组合密码": "SS2022 node password must be a Base64 key or a serverPSK:userPSK pair",
    "入口策略名称包含不允许的字符、超过 48 个字符或使用了保留名称": "Entry policy name contains disallowed characters, exceeds 48 characters or uses a reserved name",
    "include_all 入口策略至少需要一个非落地节点作为入口候选": "include_all entry policy requires at least one non-landing node as an entry candidate",
    "输出覆写配置会自动为每个节点生成独立 Transit 组，入口策略设置已忽略。": "Output override config automatically generates a dedicated Transit group for each node; entry policy settings were ignored.",
    "SIP002 / SIP022 分享链接不包含入口策略/链式代理（dialer-proxy / underlying-proxy）信息。": "SIP002 / SIP022 share links do not include entry policy / chained proxy (dialer-proxy / underlying-proxy) information.",
    "Shadowrocket 兼容格式使用 URL-safe Base64 userinfo，以绕过部分 Shadowrocket 版本对百分号编码 SS2022 链接的兼容问题；导入后请验证连通性。": "The Shadowrocket-compatible format uses URL-safe Base64 userinfo to work around SS2022 percent-encoding compatibility issues in some Shadowrocket versions; verify connectivity after importing.",
    "Shadowrocket 链接不包含入口策略/链式代理信息。": "Shadowrocket links do not include entry policy / chained proxy information.",
    "覆写目标策略组名称不能超过 128 个字符": "Override target policy group name cannot exceed 128 characters",
    "覆写目标策略组名称不能包含控制字符或换行": "Override target policy group name cannot contain control characters or newlines",
    "当前构建未启用 YubiKey 探测": "YubiKey detection is not enabled in this build",
    "未找到 ykman（YubiKey Manager CLI）。请安装 ykman 后重试。": "ykman (YubiKey Manager CLI) not found. Install ykman and retry.",
    "未检测到可访问的 YubiKey（ykman 无法连接到设备）。": "No accessible YubiKey detected (ykman could not connect to the device).",
    "未检测到 YubiKey。": "No YubiKey detected.",
    "YubiKey challenge-response 失败（请确认已插入 YubiKey、槽位 2 已配置为 HMAC-SHA1 challenge-response，并在提示时触摸）": "YubiKey challenge-response failed (make sure the YubiKey is inserted, slot 2 is configured for HMAC-SHA1 challenge-response, and touch it when prompted)",
    "YubiKey 返回了无法识别的 challenge-response 响应": "YubiKey returned an unrecognized challenge-response",
    "YubiKey 槽位已注册。解锁时需要插入同一支 YubiKey 并触摸。": "YubiKey slot registered. Unlocking requires the same YubiKey inserted and touched.",
    "Secure Enclave 仅在 macOS（Apple Silicon 或配备 T2 的 Mac）且启用 CGO 的构建中可用；当前平台/构建不支持。": "Secure Enclave is only available on macOS (Apple Silicon or T2 Mac) in builds with CGO enabled; the current platform/build is not supported.",
    "Secure Enclave 不可用": "Secure Enclave unavailable",
    "使用 Secure Enclave 内不可导出的 P-256 密钥（ECDH + HKDF-SHA256）包装主密钥；每次解锁都需要 Touch ID 或系统登录密码确认（UserPresence），仅绑定本机。": "Wraps the master key with a non-exportable P-256 key in Secure Enclave (ECDH + HKDF-SHA256); every unlock requires Touch ID or system login password confirmation (UserPresence), bound to this Mac only.",
    "Secure Enclave 槽位已注册（UserPresence）。每次解锁都需要通过 Touch ID 或系统登录密码确认；硬件密钥受本机 Secure Enclave 保护，无法导出或迁移。": "Secure Enclave slot registered (UserPresence). Every unlock requires Touch ID or system login password confirmation; the hardware key is protected by this Mac's Secure Enclave and cannot be exported or migrated.",
    "解锁 RelayCat Vault（Secure Enclave）": "Unlock RelayCat Vault (Secure Enclave)",
    "一次性显示的 256-bit 离线恢复码": "One-time-display 256-bit offline recovery code",
    "恢复码只显示这一次，请离线妥善保存。它可以直接解锁 Vault。": "The recovery code is shown only once; store it safely offline. It can unlock the Vault directly."
  };
  const BACKEND_PATTERNS = [
    [/尝试次数过多，请在 (\d+) 秒后重试/, "Too many attempts. Try again in $1 seconds."],
    [/(.+?) 注册失败：([\s\S]*)/, "$1 registration failed: $2"],
    [/注册并引导服务器 (.+)/, "Register and bootstrap server $1"],
    [/安装 sing-box 并首次部署 (.+)/, "Install sing-box and perform first deployment: $1"],
    [/重新部署配置 (.+)/, "Redeploy config: $1"],
    [/服务操作 (.+)：(.+)/, "Service action $1: $2"],
    [/轮换服务器密钥 (.+)/, "Rotate server keys: $1"],
    [/正在下载并校验 sing-box (.+) 官方发行包…/, "Downloading and verifying official sing-box $1 release package…"],
    [/正在执行服务操作：(.+)/, "Running service action: $1"],
    [/服务器当前状态 (.+) 不允许安装 sing-box（需要已通过引导）/, "Server is in state $1; cannot install sing-box (bootstrap required)"],
    [/服务器状态为 (.+)，尚未完成 sing-box 安装/, "Server is in state $1 and has not finished sing-box installation"],
    [/服务器尚未完成部署（状态 (.+)）/, "Server has not finished deployment (state $1)"],
    [/新 RelayCat 管理凭据验证失败：([\s\S]*)/, "Failed to verify new RelayCat management credentials: $1"],
    [/设备状态为 (.+)，只有启用中的设备可以授权/, "Device is in state $1; only enabled devices can be authorized"],
    [/服务器状态为 (.+)，请先完成 sing-box 安装与首次部署/, "Server is in state $1; complete sing-box installation and first deployment before continuing"],
    [/正在部署并验证设备 (.+) 的独立 SIP023 用户凭据…/, "Deploying and verifying dedicated SIP023 user credential for device $1…"],
    [/为设备 (.+) 授权/, "Authorize device $1"],
    [/服务器状态为 (.+)，无法部署撤销后的配置/, "Server is in state $1; cannot deploy configuration after revocation"],
    [/撤销设备 (.+) 的访问凭据/, "Revoke access credential for device $1"],
    [/凭据状态为 (.+)，不能轮换/, "Credential is in state $1 and cannot be rotated"],
    [/服务器状态为 (.+)，无法部署轮换后的配置/, "Server is in state $1; cannot deploy configuration after rotation"],
    [/轮换设备 (.+) 的密钥/, "Rotate keys for device $1"],
    [/服务器状态为 (.+)，无法轮换服务器密钥/, "Server is in state $1; cannot rotate server keys"],
    [/只有启用中的设备可以停用（当前 (.+)）/, "Only enabled devices can be disabled (current state $1)"],
    [/只有已停用的设备可以启用（当前 (.+)）/, "Only disabled devices can be enabled (current state $1)"],
    [/补偿部署失败（请立即检查相关服务器）：([\s\S]*)/, "Compensating deployment failed (check the affected servers immediately): $1"],
    [/服务器 (.+) 当前状态为 (.+)，无法部署设备状态变更；未修改任何状态/, "Server $1 is in state $2; cannot deploy device status change; no state was modified"],
    [/正在更新服务器 (.+) 的授权用户并验证连通性…/, "Updating authorized users on server $1 and verifying connectivity…"],
    [/停用设备 (.+)/, "Disable device $1"],
    [/启用设备 (.+)/, "Enable device $1"],
    [/撤销设备 (.+)/, "Revoke device $1"],
    [/授权 (.+) 访问 (.+)/, "Grant $1 access to $2"],
    [/不支持的系统架构：(.+)（仅支持 linux\/amd64 与 linux\/arm64）。/, "Unsupported system architecture: $1 (only linux/amd64 and linux/arm64 are supported)."],
    [/仅支持 linux\/amd64 与 linux\/arm64，探测到 (.+)/, "Only linux/amd64 and linux/arm64 are supported; detected $1"],
    [/服务器缺少首次引导所需命令：([\s\S]*)/, "Server is missing commands required for first bootstrap: $1"],
    [/客户端连接地址无效：([\s\S]*)/, "Invalid client connection address: $1"],
    [/服务器已保存，但无法加入部署队列：([\s\S]*)/, "Server saved, but unable to enqueue deployment task: $1"],
    [/无法加入部署队列：([\s\S]*)/, "Unable to enqueue deployment task: $1"],
    [/服务器最多 (\d+) 个/, "Too many servers (max $1)"],
    [/已有节点最多 (\d+) 个/, "Too many existing nodes (max $1)"],
    [/落地节点最多 (\d+) 个/, "Too many landing nodes (max $1)"],
    [/入口候选节点最多 (\d+) 个/, "Too many entry candidate nodes (max $1)"],
    [/服务器 ID 不能为空/, "Server ID cannot be empty"],
    [/已有节点 ID 不能为空/, "Existing node ID cannot be empty"],
    [/落地节点 ID 不能为空/, "Landing node ID cannot be empty"],
    [/入口候选节点 ID 不能为空/, "Entry candidate node ID cannot be empty"],
    [/服务器列表包含重复项/, "Server list contains duplicates"],
    [/已有节点列表包含重复项/, "Existing node list contains duplicates"],
    [/落地节点列表包含重复项/, "Landing node list contains duplicates"],
    [/入口候选节点列表包含重复项/, "Entry candidate node list contains duplicates"],
    [/服务器必须来自本次可应用入口策略的已选节点/, "Servers must be among the selected nodes to which the entry policy can be applied"],
    [/已有节点必须来自本次可应用入口策略的已选节点/, "Existing nodes must be among the selected nodes to which the entry policy can be applied"],
    [/落地节点必须来自本次可应用入口策略的已选节点/, "Landing nodes must be among the selected nodes to which the entry policy can be applied"],
    [/入口候选节点必须来自本次可应用入口策略的已选节点/, "Entry candidate nodes must be among the selected nodes to which the entry policy can be applied"],
    [/入口策略无效：([\s\S]*)/, "Invalid entry policy: $1"],
    [/输出覆写配置无效：([\s\S]*)/, "Invalid output override config: $1"],
    [/服务器 (.+) 尚未完成部署/, "Server $1 has not finished deployment"],
    [/设备 (.+) 没有服务器 (.+) 的有效授权/, "Device $1 has no valid authorization for server $2"],
    [/入口策略名称 (.+) 是保留名称/, "Entry policy name $1 is reserved"],
    [/入口策略名称 (.+) 与节点名称冲突/, "Entry policy name $1 conflicts with a node name"],
    [/不支持的入口策略模式 (.+)/, "Unsupported entry policy mode $1"],
    [/落地节点 (.+) 不能同时作为入口候选（会形成代理环）/, "Landing node $1 cannot also be an entry candidate (would create a proxy loop)"],
    [/落地节点名称不能为空/, "Landing node name cannot be empty"],
    [/入口候选节点名称不能为空/, "Entry candidate node name cannot be empty"],
    [/落地节点 (.+) 重复/, "Landing node $1 is duplicated"],
    [/入口候选节点 (.+) 重复/, "Entry candidate node $1 is duplicated"],
    [/落地节点 (.+) 不在本次导出节点中/, "Landing node $1 is not among the nodes in this export"],
    [/入口候选节点 (.+) 不在本次导出节点中/, "Entry candidate node $1 is not among the nodes in this export"],
    [/请求格式无效：([\s\S]*)/, "Invalid request format: $1"],
    [/ufw status 执行失败：([\s\S]*)/, "ufw status failed: $1"],
    [/检测到 ufw 但未启用，未修改防火墙规则；启用 ufw 前请手动放行代理端口 (\d+)\/tcp 与 (\d+)\/udp/, "ufw detected but not enabled; firewall rules not modified. Before enabling ufw, manually allow proxy port $1/tcp and $2/udp"],
    [/ufw allow (.+) 执行失败：([\s\S]*)/, "ufw allow $1 failed: $2"],
    [/已确保 ufw 放行代理端口 (\d+)\/tcp 与 (\d+)\/udp/, "Ensured ufw allows proxy port $1/tcp and $2/udp"],
    [/配置未通过 RelayCat 严格校验：([\s\S]*)/, "Config failed RelayCat strict validation: $1"],
    [/已从加密备份 (.+) 恢复配置/, "Restored config from encrypted backup $1"],
    [/sing-box check 未通过，当前配置未被修改：([\s\S]*)/, "sing-box check failed; current config was not modified: $1"],
    [/防火墙处理失败，当前配置未被修改：([\s\S]*)/, "Firewall handling failed; current config was not modified: $1"],
    [/新配置应用失败（(.*)），且自动回滚失败：([\s\S]*)/, "Failed to apply new config ($1), and automatic rollback also failed: $2"],
    [/新配置应用失败，已自动回滚到上一版本：([\s\S]*)/, "Failed to apply new config; automatically rolled back to the previous version: $1"],
    [/首次部署失败，已停止服务并移除失败的配置：([\s\S]*)/, "First deployment failed; stopped the service and removed the failed config: $1"],
    [/SSH 初始连接或认证失败（使用系统 SSH Agent）：([\s\S]*)/, "Initial SSH connection or authentication failed (using system SSH Agent): $1"],
    [/preflight 探测失败：([\s\S]*)/, "preflight probe failed: $1"],
    [/SSH Agent 不可用: 环境变量 SSH_AUTH_SOCK 未设置，请先启动 ssh-agent 并加载初始登录密钥/, "SSH Agent unavailable: SSH_AUTH_SOCK is not set; start ssh-agent and load your initial login key first"],
    [/SSH Agent 不可用: 无法连接 SSH Agent \((.*)\)/, "SSH Agent unavailable: cannot connect to SSH Agent ($1)"],
    [/SSH Agent 不可用: 无法枚举 Agent 密钥/, "SSH Agent unavailable: cannot enumerate Agent keys"],
    [/SSH Agent 不可用: SSH Agent 中没有可用密钥，请使用 ssh-add 加载/, "SSH Agent unavailable: no usable keys in SSH Agent; load one with ssh-add"],
    [/SSH Agent 不可用: 无法读取 Agent 签名器/, "SSH Agent unavailable: cannot read Agent signer"],
    [/此 Mac 的 Secure Enclave 不可用：([\s\S]*)/, "Secure Enclave on this Mac is unavailable: $1"],
    [/hardware unlock method unavailable: 创建 Secure Enclave 密钥失败：([\s\S]*)/, "Hardware unlock method unavailable: failed to create Secure Enclave key: $1"],
    [/hardware unlock method unavailable: 旧版 Secure Enclave 槽位未启用 UserPresence，请撤销后重新注册/, "Hardware unlock method unavailable: legacy Secure Enclave slot does not have UserPresence enabled; revoke it and register again"],
    [/hardware unlock method unavailable: Secure Enclave 用户验证失败或已取消：([\s\S]*)/, "Hardware unlock method unavailable: Secure Enclave user verification failed or was canceled: $1"],
    [/已检测到 YubiKey 序列号 (.+)；使用 OTP 槽位 2 的 HMAC-SHA1 challenge-response（需预先配置，RelayCat 不会写入或修改 YubiKey）。/, "Detected YubiKey serial $1; using HMAC-SHA1 challenge-response on OTP slot 2 (must be preconfigured; RelayCat will not write to or modify the YubiKey)."],
    [/YubiKey challenge-response 失败（请确认已插入 YubiKey、槽位 2 已配置为 HMAC-SHA1 challenge-response，并在提示时触摸）：([\s\S]*)/, "YubiKey challenge-response failed (make sure the YubiKey is inserted, slot 2 is configured for HMAC-SHA1 challenge-response, and touch it when prompted): $1"],
    [/hardware unlock method unavailable: ([\s\S]*)/, "Hardware unlock method unavailable: $1"],
  ];
  const BACKEND_FRAGMENTS = [
    [/至少需要 (\d+) 个字符/g, "requires at least $1 characters"],
    [/不能超过 (\d+) 字节/g, "cannot exceed $1 bytes"],
    [/不能只包含空白字符/g, "cannot contain only whitespace"],
    [/创建 Secure Enclave 密钥失败：/g, "failed to create Secure Enclave key: "],
    [/旧版 Secure Enclave 槽位未启用 UserPresence，请撤销后重新注册/g, "legacy Secure Enclave slot does not have UserPresence enabled; revoke it and register again"],
    [/Secure Enclave 用户验证失败或已取消：/g, "Secure Enclave user verification failed or was canceled: "],
    [/此 Mac 的 Secure Enclave 不可用：/g, "Secure Enclave on this Mac is unavailable: "],
    [/Secure Enclave 仅在 macOS（Apple Silicon 或配备 T2 的 Mac）且启用 CGO 的构建中可用；当前平台\/构建不支持。/g, "Secure Enclave is only available on macOS (Apple Silicon or T2 Mac) in builds with CGO enabled; the current platform/build is not supported."],
    [/Secure Enclave 不可用/g, "Secure Enclave unavailable"],
    [/当前构建未启用 YubiKey 探测/g, "YubiKey detection is not enabled in this build"],
    [/未找到 ykman（YubiKey Manager CLI）。请安装 ykman 后重试。/g, "ykman (YubiKey Manager CLI) not found. Install ykman and retry."],
    [/未检测到可访问的 YubiKey（ykman 无法连接到设备）。/g, "No accessible YubiKey detected (ykman could not connect to the device)."],
    [/未检测到 YubiKey。/g, "No YubiKey detected."],
    [/YubiKey challenge-response 失败（请确认已插入 YubiKey、槽位 2 已配置为 HMAC-SHA1 challenge-response，并在提示时触摸）：/g, "YubiKey challenge-response failed (make sure the YubiKey is inserted, slot 2 is configured for HMAC-SHA1 challenge-response, and touch it when prompted): "],
    [/YubiKey challenge-response 失败（请确认已插入 YubiKey、槽位 2 已配置为 HMAC-SHA1 challenge-response，并在提示时触摸）/g, "YubiKey challenge-response failed (make sure the YubiKey is inserted, slot 2 is configured for HMAC-SHA1 challenge-response, and touch it when prompted)"],
    [/YubiKey 返回了无法识别的 challenge-response 响应/g, "YubiKey returned an unrecognized challenge-response"],
    [/入口策略名称包含不允许的字符、超过 48 个字符或使用了保留名称/g, "Entry policy name contains disallowed characters, exceeds 48 characters or uses a reserved name"],
    [/覆写目标策略组名称不能超过 128 个字符/g, "Override target policy group name cannot exceed 128 characters"],
    [/覆写目标策略组名称不能包含控制字符或换行/g, "Override target policy group name cannot contain control characters or newlines"],
    [/无法识别 ufw status 输出，未修改防火墙/g, "Could not parse ufw status output; firewall not modified"],
    [/SSH Agent 不可用/g, "SSH Agent unavailable"],
    [/远端未确认部署与监听验证成功/g, "Remote side did not confirm successful deployment and listener verification"],
    [/远端未完成 TCP\/UDP 代理连通性验证/g, "Remote side did not complete TCP/UDP proxy connectivity verification"],
  ];

  function interpolate(template, vars) {
    if (!vars) return template;
    return String(template).replace(/\{(\w+)\}/g, (m, key) => (vars[key] === undefined || vars[key] === null ? m : String(vars[key])));
  }
  function t(text, vars) {
    if (text === null || text === undefined) return "";
    const raw = String(text);
    const out = currentLang === "zh" ? raw : (Object.prototype.hasOwnProperty.call(EN, raw) ? EN[raw] : raw);
    return vars ? interpolate(out, vars) : out;
  }
  function bt(text, vars) {
    if (text === null || text === undefined) return "";
    const raw = String(text);
    if (currentLang === "zh") return vars ? interpolate(raw, vars) : raw;
    let out = raw;
    if (Object.prototype.hasOwnProperty.call(BACKEND_EN, raw)) out = BACKEND_EN[raw];
    else if (Object.prototype.hasOwnProperty.call(EN, raw)) out = EN[raw];
    else {
      for (let pass = 0; pass < 6; pass++) {
        let changed = false;
        for (const [re, repl] of BACKEND_PATTERNS) {
          if (re.test(out)) {
            const next = out.replace(re, repl);
            if (next !== out) { out = next; changed = true; }
          }
        }
        for (const [re, repl] of BACKEND_FRAGMENTS) {
          const next = out.replace(re, repl);
          if (next !== out) { out = next; changed = true; }
        }
        if (!changed) break;
      }
    }
    return vars ? interpolate(out, vars) : out;
  }
  function localizeDeep(value) {
    if (currentLang === "zh") return value;
    if (typeof value === "string") return bt(value);
    if (Array.isArray(value)) return value.map(localizeDeep);
    if (value && typeof value === "object") {
      const out = {};
      for (const [k, v] of Object.entries(value)) out[k] = localizeDeep(v);
      return out;
    }
    return value;
  }
  function applyDocumentLanguage() {
    document.documentElement.lang = currentLang === "zh" ? "zh-CN" : "en";
    document.title = t("RelayCat 控制台");
    document.querySelectorAll(".boot-screen .boot-text").forEach((el) => { el.textContent = t("RelayCat 正在启动…"); });
  }
  function languageSwitch() {
    const option = (lang, label) => h("button", {
      type: "button",
      class: "lang-option" + (currentLang === lang ? " active" : ""),
      "data-lang": lang,
      "aria-pressed": currentLang === lang ? "true" : "false",
      title: lang === "zh" ? t("切换到简体中文") : t("切换到英文"),
      onclick: () => { if (currentLang !== lang) setLanguage(lang); },
    }, label);
    return h("div", { class: "lang-switch", role: "group", "aria-label": t("语言切换") },
      option("en", "English"),
      option("zh", t("中文")));
  }
  function setLanguage(lang) {
    if (lang !== "en" && lang !== "zh") return;
    if (lang === currentLang) return;
    currentLang = lang;
    try {
      const url = new URL(location.href);
      url.searchParams.set("lang", lang);
      history.replaceState(null, "", url.pathname + url.search + url.hash);
    } catch (e) { /* ignore */ }
    applyDocumentLanguage();
    rerenderForLanguage();
  }
  async function rerenderForLanguage() {
    closeAllModals();
    if (state.screen === "shell" && state.shellActive) {
      renderShell();
      await loadRouteFromHash(true);
      return;
    }
    if (state.screen === "boot-error") { await boot(); return; }
    if (state.screen === "lock" || state.screen === "setup") { await enterLockedScreen(); }
  }

  // ---------------------------------------------------------------------------
  // Icons (trusted constant SVG path data, built via DOM APIs)
  // ---------------------------------------------------------------------------
  const ICONS = {
    overview: ["M4 4h7v7H4z", "M13 4h7v7h-7z", "M4 13h7v7H4z", "M13 13h7v7h-7z"],
    servers: ["M4 5h16v5H4z", "M4 14h16v5H4z", "M8 7.5h.01", "M8 16.5h.01"],
    devices: ["M3 5h13v10H3z", "M8 19h4", "M19 9h2v10h-2z"],
    key: ["M14 7a4 4 0 1 0-3.5 4L4 17.5V20h2.5v-2H9v-2.5h2.5L14 12.5", "M15.5 6.5h.01"],
    export: ["M12 3v12", "M7 10l5 5 5-5", "M4 19h16"],
    tasks: ["M8 6h12", "M8 12h12", "M8 18h12", "M4 6h.01", "M4 12h.01", "M4 18h.01"],
    audit: ["M6 3h9l4 4v14H6z", "M9 11h7", "M9 15h7", "M9 19h4"],
    shield: ["M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z", "M9 12l2 2 4-4"],
    lock: ["M6 11h12v9H6z", "M8 11V8a4 4 0 0 1 8 0v3", "M12 15v2"],
    refresh: ["M20 12a8 8 0 1 1-2.3-5.7", "M20 4v5h-5"],
    plus: ["M12 5v14", "M5 12h14"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    alert: ["M12 4l9 16H3z", "M12 10v5", "M12 18h.01"],
    check: ["M5 12l4 4L19 6"],
    copy: ["M9 9h10v12H9z", "M5 15H3V3h12v2"],
    clock: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 7v5l3 2"],
    trash: ["M4 7h16", "M9 7V4h6v3", "M6 7l1 13h10l1-13", "M10 11v6", "M14 11v6"],
    info: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 11v5", "M12 8h.01"],
    chevron: ["M9 6l6 6-6 6"],
    back: ["M15 6l-6 6 6 6"],
    edit: ["M4 20h4L19 9l-4-4L4 16z", "M13 7l4 4"],
    link: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1", "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"],
    power: ["M12 4v8", "M7 7a8 8 0 1 0 10 0"],
    refreshKey: ["M4 12a8 8 0 0 1 14-5", "M18 3v5h-5", "M20 12a8 8 0 0 1-14 5", "M6 21v-5h5"],
  };
  const SVG_NS = "http://www.w3.org/2000/svg";
  function icon(name, size = 17) {
    const paths = ICONS[name] || ICONS.info;
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.8");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    for (const d of Array.isArray(paths) ? paths : [paths]) {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    }
    return svg;
  }

  // ---------------------------------------------------------------------------
  // DOM helpers
  // ---------------------------------------------------------------------------
  function appendChildren(el, children) {
    for (const c of children) {
      if (c === null || c === undefined || c === false || c === true) continue;
      if (Array.isArray(c)) appendChildren(el, c);
      else if (c instanceof Node) el.appendChild(c);
      else el.appendChild(document.createTextNode(String(c)));
    }
  }
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") el.className = v;
        else if (k === "text") el.textContent = v;
        else if (k === "dataset") Object.assign(el.dataset, v);
        else if (k === "value") el.value = v;
        else if (k === "checked" || k === "disabled" || k === "selected" || k === "readOnly" || k === "required" || k === "spellcheck") el[k] = !!v;
        else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
        else if (v === true) el.setAttribute(k, "");
        else el.setAttribute(k, String(v));
      }
    }
    appendChildren(el, children);
    return el;
  }
  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); return el; }
  function setChildren(el, ...children) { clear(el); appendChildren(el, children); return el; }
  function button(label, cls, onClick, opts = {}) {
    const b = h("button", { type: opts.type || "button", class: "btn " + (cls || ""), disabled: !!opts.disabled, title: opts.title || null, onclick: onClick });
    if (opts.icon) b.appendChild(icon(opts.icon, opts.iconSize || 15));
    if (label) b.appendChild(h("span", null, label));
    return b;
  }
  function linkButton(label, href, cls, opts = {}) {
    const a = h("a", { class: "btn " + (cls || ""), href });
    if (opts.icon) a.appendChild(icon(opts.icon, 15));
    a.appendChild(h("span", null, label));
    return a;
  }
  function spinner(light) { return h("span", { class: "spinner" + (light ? " light" : ""), "aria-hidden": "true" }); }
  function setBusy(btn, busy, busyLabel) {
    if (!btn) return;
    if (busy) {
      if (!btn.dataset.orig) btn.dataset.orig = btn.textContent;
      btn.disabled = true;
      clear(btn);
      btn.appendChild(spinner(true && btn.classList.contains("primary")));
      btn.appendChild(h("span", null, busyLabel || t("处理中…")));
    } else {
      btn.disabled = false;
      clear(btn);
      btn.appendChild(h("span", null, btn.dataset.orig || t("提交")));
    }
  }
  function errorBox() { return h("div", { class: "error-text", hidden: true }); }
  function showError(box, msg) { box.textContent = msg; box.hidden = false; }
  function hideError(box) { box.hidden = true; box.textContent = ""; }
  function banner(tone, title, text) {
    return h("div", { class: "banner " + tone },
      h("span", { class: "banner-icon" }, icon(tone === "danger" || tone === "warn" ? "alert" : tone === "success" ? "check" : "info", 16)),
      h("div", null, title ? h("div", { class: "banner-title" }, title) : null, text ? h("div", null, text) : null));
  }
  function badge(text, tone = "muted", plain = false) {
    return h("span", { class: "badge " + tone + (plain ? " plain" : "") }, text);
  }
  function kv(k, v) { return [h("div", { class: "k" }, k), h("div", { class: "v" }, v)]; }

  // ---------------------------------------------------------------------------
  // Formatting helpers
  // ---------------------------------------------------------------------------
  function fmtTime(v, withSeconds = false) {
    if (!v) return "—";
    const d = new Date(v);
    if (isNaN(d.getTime())) return "—";
    const opts = { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false };
    if (withSeconds) opts.second = "2-digit";
    return d.toLocaleString(currentLang === "zh" ? "zh-CN" : "en-US", opts);
  }
  function fmtDuration(start, end) {
    if (!start) return "—";
    const a = new Date(start).getTime();
    const b = end ? new Date(end).getTime() : Date.now();
    if (isNaN(a) || isNaN(b) || b < a) return "—";
    const sec = Math.round((b - a) / 100) / 10;
    if (sec < 60) return t("{n} 秒", { n: sec.toFixed(1) });
    return t("{m} 分 {s} 秒", { m: Math.floor(sec / 60), s: Math.round(sec % 60) });
  }
  function shortId(id) { if (!id) return "—"; return id.length > 10 ? id.slice(0, 8) + "…" : id; }
  function shortFP(fp) { if (!fp) return "—"; return fp.length > 28 ? fp.slice(0, 24) + "…" : fp; }
  function bytesToGiB(kb) { const n = Number(kb) || 0; if (n >= 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + " GiB"; return (n / 1024).toFixed(0) + " MiB"; }
  function fmtJSON(v) { try { return JSON.stringify(v); } catch { return String(v); } }

  const DEVICE_TYPES = { laptop: "笔记本", phone: "手机", tablet: "平板", router: "路由器", desktop: "台式机", other: "其他" };
  const METHOD_LABELS = { "2022-blake3-aes-128-gcm": "AES-128-GCM", "2022-blake3-aes-256-gcm": "AES-256-GCM" };
  const TASK_TYPE_LABELS = {
    bootstrap_server: "引导服务器", install_singbox: "安装 sing-box", apply_config: "部署配置", service_action: "服务操作",
    grant_access: "授权设备", revoke_credential: "撤销凭据", rotate_device_key: "轮换设备密钥", rotate_server_key: "轮换服务器密钥",
    device_disable: "停用设备", device_enable: "启用设备", device_revoke: "撤销设备",
  };
  function deviceTypeLabel(kind) { return t(DEVICE_TYPES[kind] || kind); }
  function taskTypeLabel(type) { return t(TASK_TYPE_LABELS[type] || type); }
  function serverStatusBadge(st) {
    const map = {
      bootstrapping: [t("引导中"), "info"], bootstrapped: [t("待安装 sing-box"), "warn"], installing: [t("部署中"), "info"],
      ready: [t("运行就绪"), "success"], error: [t("异常"), "danger"],
    };
    const [label, tone] = map[st] || [st || t("未知"), "muted"];
    return badge(label, tone);
  }
  function serviceBadge(st) {
    if (st === "active") return badge("active", "success");
    if (st === "inactive") return badge("inactive", "muted");
    if (!st) return badge(t("未知"), "muted");
    return badge(st, "warn");
  }
  function deviceBadge(st) {
    const map = { active: [t("启用"), "success"], disabled: [t("已停用"), "warn"], revoked: [t("已撤销"), "danger"] };
    const [label, tone] = map[st] || [st, "muted"];
    return badge(label, tone);
  }
  function effectiveBadge(st) {
    const map = { active: [t("生效中"), "success"], disabled: [t("设备已停用"), "warn"], pending: [t("部署中"), "info"], revoked: [t("已撤销"), "danger"] };
    const [label, tone] = map[st] || [st, "muted"];
    return badge(label, tone);
  }
  function taskStatusBadge(st) {
    const map = { queued: [t("排队中"), "muted"], running: [t("执行中"), "info"], succeeded: [t("成功"), "success"], failed: [t("失败"), "danger"] };
    const [label, tone] = map[st] || [st, "muted"];
    return badge(label, tone);
  }
  function outcomeBadge(outcome) {
    if (outcome === "success") return badge(t("成功"), "success");
    if (outcome === "failure") return badge(t("失败"), "danger");
    if (outcome === "denied") return badge(t("拒绝"), "warn");
    return badge(outcome || "—", "muted");
  }
  function slotKindLabel(kind) {
    return { password: t("密码"), yubikey: "YubiKey", secure_enclave: "Secure Enclave", recovery: t("恢复码") }[kind] || kind;
  }
  function capName(kind) { return { password: t("密码"), yubikey: "YubiKey", secure_enclave: "Secure Enclave", recovery: t("恢复码") }[kind] || kind; }

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------
  class ApiError extends Error {
    constructor(status, code, message) {
      super(message ? bt(message) : t("请求失败"));
      this.status = status; this.code = code || "request_failed";
    }
  }
  async function rawApi(method, path, body, extraHeaders) {
    const headers = Object.assign({ "Accept": "application/json" }, extraHeaders || {});
    let payload;
    if (body !== undefined) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
    let res;
    try {
      res = await fetch(path, { method, headers, credentials: "same-origin", cache: "no-store", body: payload });
    } catch (e) {
      throw new ApiError(0, "network_error", t("无法连接到本地 RelayCat 服务，请确认 relaycat serve 仍在运行"));
    }
    const text = await res.text();
    let data = null;
    if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }
    if (!res.ok) {
      const err = (data && data.error) || {};
      throw new ApiError(res.status, err.code || "request_failed", err.message || (t("请求失败（HTTP ") + res.status + t("）")));
    }
    return data || {};
  }
  async function api(method, path, body, opts = {}) {
    const headers = {};
    if (method !== "GET" && method !== "HEAD" && state.csrf) headers["X-CSRF-Token"] = state.csrf;
    try {
      const data = await rawApi(method, path, body, headers);
      if (data && typeof data.csrf_token === "string") state.csrf = data.csrf_token;
      if (data && typeof data.auto_lock_seconds === "number") state.autoLockSeconds = data.auto_lock_seconds;
      return data;
    } catch (e) {
      if (!opts.noLockHandling && (e.status === 423 || e.status === 401)) {
        enterLockedScreen();
      }
      throw e;
    }
  }
  function isSessionError(e) { return e && (e.status === 401 || e.status === 423); }
  function handleActionError(e, errBox) {
    if (isSessionError(e)) return;
    const message = bt(e && e.message) || t("操作失败");
    if (errBox) showError(errBox, message);
    else toast(message, "error");
  }

  // ---------------------------------------------------------------------------
  // Toasts / modals / task dock
  // ---------------------------------------------------------------------------
  function ensureToastWrap() {
    let wrap = document.getElementById("toast-wrap");
    if (!wrap) { wrap = h("div", { id: "toast-wrap", class: "toast-wrap", "aria-live": "polite" }); document.body.appendChild(wrap); }
    return wrap;
  }
  function toast(message, tone = "info", timeout = 5200) {
    const toastEl = h("div", { class: "toast " + (tone === "error" ? "error" : tone === "warn" ? "warn" : "") },
      h("div", { class: "toast-text" }, message),
      h("button", { class: "icon-btn", type: "button", "aria-label": t("关闭通知"), onclick: () => toastEl.remove() }, "×"));
    ensureToastWrap().appendChild(toastEl);
    setTimeout(() => { if (toastEl.isConnected) toastEl.remove(); }, timeout);
  }
  function openModal(opts) {
    const { title, subtitle, body = [], footer = null, size = "", dismissible = true, onClose = null } = opts;
    const dlg = h("dialog", { class: "modal" + (size ? " " + size : "") });
    const bodyEl = h("div", { class: "modal-body" });
    appendChildren(bodyEl, Array.isArray(body) ? body : [body]);
    const closeBtn = h("button", { class: "modal-close", type: "button", "aria-label": t("关闭"), onclick: () => close() }, "×");
    const head = h("div", { class: "modal-head" },
      h("div", null, h("div", { class: "modal-title" }, title), subtitle ? h("div", { class: "modal-sub" }, subtitle) : null), closeBtn);
    const card = h("div", { class: "modal-card" }, head, bodyEl, footer ? h("div", { class: "modal-foot" }, footer) : null);
    dlg.appendChild(card);
    document.body.appendChild(dlg);
    let closed = false;
    function close() {
      if (closed) return; closed = true;
      try { if (dlg.open) dlg.close(); } catch (e) { /* ignore */ }
      dlg.remove();
      if (onClose) onClose();
    }
    dlg.addEventListener("cancel", (e) => { e.preventDefault(); if (dismissible) close(); });
    dlg.addEventListener("click", (e) => { if (e.target === dlg && dismissible) close(); });
    if (typeof dlg.showModal === "function") dlg.showModal(); else dlg.setAttribute("open", "");
    return { el: dlg, body: bodyEl, close };
  }
  function closeAllModals() { document.querySelectorAll("dialog.modal").forEach((d) => { try { d.close(); } catch (e) { /* ignore */ } d.remove(); }); }
  function confirmDialog(opts) {
    const { title, subtitle, body = [], confirmLabel = t("确认"), danger = false, requireText = null, requireHint = null, onConfirm, onSuccess = null } = opts;
    let inputEl = null, errBox = null, confirmBtn = null, cancelBtn = null;
    const dlgRef = {};
    const content = Array.isArray(body) ? body.slice() : [body];
    if (requireText !== null) {
      inputEl = h("input", { class: "input mono", type: "text", autocomplete: "off", spellcheck: false, placeholder: requireText });
      content.push(h("div", { class: "field" },
        h("label", null, requireHint || (t("请输入 ") + requireText + t(" 以确认此操作"))),
        inputEl,
        h("div", { class: "hint" }, t("需要准确输入 ") + requireText + t("。"))));
    }
    errBox = errorBox();
    content.push(errBox);
    confirmBtn = button(confirmLabel, danger ? "danger-solid" : "primary", submit);
    confirmBtn.disabled = requireText !== null;
    cancelBtn = button(t("取消"), "", () => dlgRef.modal && dlgRef.modal.close());
    async function submit() {
      if (inputEl && inputEl.value.trim() !== requireText) {
        showError(errBox, t("确认文本不匹配，请输入 ") + requireText);
        return;
      }
      hideError(errBox);
      confirmBtn.disabled = true; cancelBtn.disabled = true;
      const orig = confirmBtn.textContent; clear(confirmBtn); confirmBtn.appendChild(spinner(true)); confirmBtn.appendChild(h("span", null, t("处理中…")));
      try {
        const result = await onConfirm();
        if (dlgRef.modal) dlgRef.modal.close();
        if (onSuccess) onSuccess(result);
      } catch (e) {
        confirmBtn.disabled = false; cancelBtn.disabled = false; clear(confirmBtn); confirmBtn.appendChild(h("span", null, orig));
        if (inputEl) confirmBtn.disabled = inputEl.value.trim() !== requireText;
        handleActionError(e, errBox);
      }
    }
    if (inputEl) {
      inputEl.addEventListener("input", () => { confirmBtn.disabled = inputEl.value.trim() !== requireText; });
      inputEl.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submit(); } });
    }
    dlgRef.modal = openModal({ title, subtitle, body: content, footer: [cancelBtn, confirmBtn] });
    setTimeout(() => { if (inputEl) inputEl.focus(); }, 30);
    return dlgRef.modal;
  }

  function ensureDockWrap() {
    let wrap = document.getElementById("task-dock-wrap");
    if (!wrap) { wrap = h("div", { id: "task-dock-wrap", class: "task-dock-wrap" }); document.body.appendChild(wrap); }
    return wrap;
  }
  function clearDocks() { const w = document.getElementById("task-dock-wrap"); if (w) clear(w); state.activeTasks.clear(); updateTaskNavBadge(); }
  function updateTaskNavBadge() {
    const b = document.getElementById("nav-tasks-badge");
    if (!b) return;
    if (state.activeTasks.size > 0) { b.textContent = String(state.activeTasks.size); b.hidden = false; } else { b.hidden = true; }
  }
  function trackTask(task, opts = {}) {
    if (!task || !task.id) return;
    const epoch = state.lockEpoch;
    state.activeTasks.add(task.id); updateTaskNavBadge();
    const titleEl = h("div", { class: "task-dock-title" }, bt(task.title) || t("任务"));
    const msgEl = h("div", { class: "task-dock-msg" }, t("任务已排队…"));
    const spinEl = spinner();
    const iconSlot = h("div", { class: "task-dock-icon" }, spinEl);
    const closeBtn = h("button", { class: "btn sm", type: "button", onclick: () => dock.remove() }, t("关闭"));
    closeBtn.hidden = true;
    const viewBtn = h("button", { class: "btn sm", type: "button", onclick: () => { location.hash = "#/tasks"; } }, t("查看任务"));
    const dock = h("div", { class: "task-dock" },
      h("div", { class: "task-dock-head" }, iconSlot, h("div", { class: "grow" }, titleEl, msgEl)),
      h("div", { class: "task-dock-actions" }, viewBtn, closeBtn));
    ensureDockWrap().prepend(dock);
    const maxDocks = 4;
    const wrap = ensureDockWrap();
    while (wrap.children.length > maxDocks) wrap.lastElementChild.remove();

    const poll = async () => {
      if (epoch !== state.lockEpoch) return;
      try {
        const data = await rawApi("GET", "/api/tasks/" + encodeURIComponent(task.id));
        const taskState = data.task;
        if (!taskState) { finish({ status: "failed", error: t("任务记录不存在"), title: task.title }); return; }
        msgEl.textContent = taskState.error ? bt(taskState.error) : (taskState.message ? bt(taskState.message) : t("执行中…"));
        if (taskState.status === "succeeded" || taskState.status === "failed") { finish(taskState); return; }
        setTimeout(poll, 1000);
      } catch (e) {
        if (e.status === 401 || e.status === 423) { if (epoch === state.lockEpoch) enterLockedScreen(); return; }
        msgEl.textContent = t("正在重试获取任务状态…");
        setTimeout(poll, 1800);
      }
    };
    const finish = (finished) => {
      state.activeTasks.delete(task.id); updateTaskNavBadge();
      clear(iconSlot);
      const ok = finished.status === "succeeded";
      iconSlot.appendChild(h("span", { style: null, class: "cap-dot " + (ok ? "on" : "off") }));
      dock.classList.add(ok ? "ok" : "err");
      msgEl.textContent = ok ? (bt(finished.message) || t("已完成")) : (bt(finished.error) || bt(finished.message) || t("任务失败"));
      closeBtn.hidden = false;
      viewBtn.remove();
      if (ok) {
        toast(t("任务完成：") + (bt(task.title) || ""), "info", 4200);
      } else {
        const rb = finished.rolled_back ? t("（远端配置已自动回滚）") : "";
        toast(t("任务失败：") + (bt(task.title) || "") + rb, "error", 7500);
      }
      const seq = state.routeSeq;
      if (state.shellActive && epoch === state.lockEpoch) {
        // Refresh the current page once the task settles.
        if (seq === state.routeSeq) loadRouteFromHash(true);
      }
      if (opts.onFinish) { try { opts.onFinish(finished); } catch (e) { /* ignore */ } }
      setTimeout(() => { if (dock.isConnected) dock.remove(); }, ok ? 7000 : 16000);
    };
    poll();
  }

  // ---------------------------------------------------------------------------
  // Lock / Setup screens
  // ---------------------------------------------------------------------------
  const HERO_POINTS = [
    "Vault 默认锁定；主密钥仅存于本机内存，使用 Argon2id + XChaCha20-Poly1305 封装",
    "通过现有 SSH 服务做 Agentless 管理，不新增公网管理端口、不依赖 FRANDUSTRY 云端",
    "自动生成每服务器、每设备独立的 SS2022 / SIP023 密钥并加密保存",
    "全部前端资源内嵌于单一二进制，不加载任何 CDN、外部字体或遥测脚本",
  ];
  function lockLayout(sideContent) {
    const hero = h("div", { class: "lock-hero" },
      h("div", { class: "brand" }, h("div", { class: "brand-mark" }), h("div", null, h("div", { class: "brand-name" }, "RelayCat"), h("div", { class: "brand-sub" }, "by FRANDUSTRY LIMITED · Local-first"))),
      h("div", null,
        h("h1", null, t("你的代理服务器，"), h("br"), t("由你在本机掌控。")),
        h("p", null, t("RelayCat 是一个面向个人与小团队的开源中心化代理服务器管理工具，使用 Shadowsocks 2022 与 sing-box。"))),
      h("div", { class: "hero-points" }, HERO_POINTS.map((p) => h("div", { class: "hero-point" }, h("span", { class: "dot" }), h("span", null, t(p))))));
    const side = h("div", { class: "lock-side" }, h("div", { class: "lock-tools" }, languageSwitch()), sideContent);
    return h("div", { class: "lock-wrap" }, h("div", { class: "lock-card" }, hero, side));
  }

  async function renderSetup(prefetched) {
    let caps = [];
    try {
      const methods = prefetched || await rawApi("GET", "/api/vault/unlock-methods");
      if (methods.initialized) { await renderLock(); return; }
      caps = methods.capabilities || [];
    } catch (e) { caps = []; }
    const capByKind = Object.fromEntries(caps.map((c) => [c.kind, c]));
    const errBox = errorBox();
    const pw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: t("至少 12 个字符"), maxlength: 256 });
    const confirm = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: t("再次输入密码"), maxlength: 256 });
    const seCap = capByKind.secure_enclave || { available: false, reason: t("当前构建未报告 Secure Enclave 能力") };
    const ykCap = capByKind.yubikey || { available: false, reason: t("当前构建未报告 YubiKey 能力") };
    const seCheck = h("input", { type: "checkbox", checked: !!seCap.available, disabled: !seCap.available });
    const ykCheck = h("input", { type: "checkbox", disabled: !ykCap.available });
    const hwOption = (kind, cap, check, title, availableText, unavailableText) => h("div", { class: "cap-item" },
      h("span", { class: "cap-dot " + (cap.available ? "on" : "off") }),
      h("div", { class: "grow" },
        h("label", { class: "check" }, check, h("span", { class: "strong" }, title)),
        h("div", { class: "cap-reason" }, cap.available ? availableText : (unavailableText + t("：") + (cap.reason ? bt(cap.reason) : t("当前环境不可用"))))));
    const hwBox = h("div", { class: "stack-sm" },
      h("div", { class: "strong small" }, t("同时注册硬件解锁方式（推荐）")),
      h("div", { class: "hint" }, t("RelayCat 会先创建密码槽位作为应急后备，并在同一次初始化中把同一个 Master Key 用硬件密钥包装。之后可在「安全设置」中删除密码槽位，只保留硬件解锁。")),
      hwOption("secure_enclave", seCap, seCheck, t("Secure Enclave（本机 Mac 硬件密钥 + Touch ID / 系统密码）"), t("使用 Secure Enclave 内不可导出的 P-256 密钥；每次解锁都需要 Touch ID 或系统登录密码确认（UserPresence），仅绑定本机。"), t("不可用")),
      hwOption("yubikey", ykCap, ykCheck, t("YubiKey（OTP 槽位 2 的 HMAC-SHA1 challenge-response）"), t("提交后请在提示时触摸 YubiKey。RelayCat 不会写入或修改 YubiKey 配置。"), t("不可用")));
    const submitBtn = button(t("创建本地 Vault 并解锁"), "primary btn-block", submit);
    async function submit(e) {
      if (e) e.preventDefault();
      hideError(errBox);
      const p = pw.value, c = confirm.value;
      if (Array.from(p).length < 12) { showError(errBox, t("Vault 密码至少需要 12 个字符。建议使用较长的口令短语。")); return; }
      if (p !== c) { showError(errBox, t("两次输入的密码不一致。")); return; }
      const wantSE = seCheck.checked && seCap.available;
      const wantYK = ykCheck.checked && ykCap.available;
      const busyText = wantYK ? t("正在创建 Vault 并注册硬件解锁（请在提示时触摸 YubiKey）…") : t("正在标定 Argon2id 并创建 Vault…");
      setBusy(submitBtn, true, busyText);
      try {
        const data = await rawApi("POST", "/api/vault/setup", { password: p, confirm: c, register_secure_enclave: wantSE, register_yubikey: wantYK });
        state.csrf = data.csrf_token; state.autoLockSeconds = data.auto_lock_seconds || 900; state.appVersion = data.app_version || "dev";
        pw.value = ""; confirm.value = "";
        await enterShell();
        const added = (data.hardware_slots || []).map((x) => (x.name ? bt(x.name) : slotKindLabel(x.kind)));
        if (added.length) toast(t("已同时注册硬件解锁方式：") + added.join(t("、")) + t("。下次锁定后可直接用硬件解锁。"), "info", 7000);
        for (const w of (data.hardware_warnings || [])) toast(bt(w), "warn", 9000);
      } catch (err) {
        setBusy(submitBtn, false);
        showError(errBox, bt(err.message) || t("初始化失败"));
      }
    }
    const form = h("form", { class: "stack", onsubmit: submit },
      h("div", { class: "field" }, h("label", null, t("Vault 应急密码（至少 12 个字符）")), pw,
        h("div", { class: "hint" }, t("密码只用于派生 KEK 以包装随机 Master Key；不会离开本机，也不会上传或写入日志。即使主要使用硬件解锁，也建议先设置密码，成功注册硬件后再在安全设置中决定是否移除密码槽位。"))),
      h("div", { class: "field" }, h("label", null, t("确认密码")), confirm),
      hwBox,
      errBox,
      submitBtn,
      h("div", { class: "hint" }, t("遗失所有解锁方式将无法恢复 Vault。硬件注册失败不会影响密码解锁，可稍后在「安全设置」中重试。")));
    const side = [
      h("div", null, h("div", { class: "brand lock-brand-mobile" }, h("div", { class: "brand-mark" }), h("div", null, h("div", { class: "brand-name" }, "RelayCat")))),
      h("h2", null, t("初始化本地 Vault")),
      h("p", { class: "lead" }, t("这是首次启动。RelayCat 会在本机 SQLite 中创建一个使用 Envelope Encryption 的加密 Vault；可同时注册 Secure Enclave / YubiKey 硬件解锁。")),
      form,
      h("div", { class: "lock-foot" }, t("所有数据保存在本机。没有云端账户、没有遥测。")),
    ];
    state.screen = "setup";
    appEl.replaceChildren(lockLayout(side));
    setTimeout(() => pw.focus(), 30);
  }

  async function renderLock() {
    let methods;
    try {
      methods = await rawApi("GET", "/api/vault/unlock-methods");
    } catch (e) {
      appEl.replaceChildren(h("div", { class: "center-screen" }, h("div", { class: "boot-text" }, t("无法读取 Vault 状态：") + bt(e.message)),
        button(t("重试"), "primary", () => enterLockedScreen())));
      return;
    }
    if (!methods.initialized) { renderSetup(methods); return; }
    state.pinnedVersion = (state.status && state.status.singbox_pinned_version) || state.pinnedVersion;
    const slots = (methods.slots || []).filter((s) => s.kind !== "password");
    const caps = methods.capabilities || [];
    const hasPassword = (methods.slots || []).some((s) => s.kind === "password");
    const errBox = errorBox();
    const pw = h("input", { class: "input", type: "password", autocomplete: "current-password", placeholder: t("输入 Vault 密码"), maxlength: 256 });
    const submitBtn = button(t("解锁 Vault"), "primary btn-block", submitPassword);
    let busy = false;
    function setAllBusy(b) {
      busy = b;
      submitBtn.disabled = b; pw.disabled = b;
      document.querySelectorAll("[data-slot-unlock]").forEach((el) => { el.disabled = b; });
    }
    async function doUnlock(payload, busyText, btn) {
      if (busy) return;
      hideError(errBox);
      setAllBusy(true);
      const orig = btn ? btn.textContent : "";
      if (btn) { clear(btn); btn.appendChild(spinner()); btn.appendChild(h("span", null, busyText || t("正在解锁…"))); }
      try {
        const data = await rawApi("POST", "/api/vault/unlock", payload);
        state.csrf = data.csrf_token; state.autoLockSeconds = data.auto_lock_seconds || 900; state.appVersion = data.app_version || state.appVersion;
        pw.value = "";
        await enterShell();
      } catch (err) {
        setAllBusy(false);
        if (btn) { clear(btn); btn.textContent = orig; }
        showError(errBox, bt(err.message) || t("解锁失败"));
      }
    }
    async function submitPassword(e) {
      if (e) e.preventDefault();
      if (!pw.value) { showError(errBox, t("请输入 Vault 密码。")); return; }
      const payload = { method: "password", password: pw.value };
      pw.value = "";
      await doUnlock(payload, t("正在派生密钥并解锁…"), submitBtn);
    }
    if (pw) pw.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submitPassword(); } });

    function promptRecovery(slot, btn) {
      const input = h("input", { class: "input mono", type: "text", autocomplete: "off", spellcheck: false, placeholder: "RC1-XXXX-XXXX-…" });
      const modalErr = errorBox();
      const goBtn = button(t("解锁"), "primary", async () => {
        if (!input.value.trim()) { showError(modalErr, t("请输入恢复码。")); return; }
        const orig = goBtn.textContent; goBtn.disabled = true; clear(goBtn); goBtn.appendChild(spinner(true)); goBtn.appendChild(h("span", null, t("正在解锁…")));
        try {
          const data = await rawApi("POST", "/api/vault/unlock", { method: "slot", slot_id: slot.id, secret: input.value.trim() });
          modal.close();
          state.csrf = data.csrf_token; state.autoLockSeconds = data.auto_lock_seconds || 900; state.appVersion = data.app_version || state.appVersion;
          await enterShell();
        } catch (err) {
          goBtn.disabled = false; clear(goBtn); goBtn.appendChild(h("span", null, orig || t("解锁")));
          showError(modalErr, bt(err.message) || t("恢复码无效"));
        }
      });
      input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); goBtn.click(); } });
      const modal = openModal({ title: t("使用恢复码解锁"), subtitle: slot.label ? bt(slot.label) : t("恢复码"), body: [
        h("div", { class: "hint" }, t("输入注册该槽位时保存的 256-bit 恢复码（RC1-…）。恢复码区分大小写不敏感，可包含连字符。")), input, modalErr],
        footer: [button(t("取消"), "", () => modal.close()), goBtn] });
      setTimeout(() => input.focus(), 30);
    }

    const slotButtons = slots.map((slot) => {
      const label = slot.kind === "secure_enclave" ? t("使用 Secure Enclave 解锁") : slot.kind === "yubikey" ? t("使用 YubiKey 解锁（需触摸）") : t("使用恢复码解锁");
      const b = h("button", { class: "btn", type: "button", "data-slot-unlock": "1", onclick: () => {
        if (slot.kind === "recovery") { promptRecovery(slot, b); return; }
        if (slot.kind === "yubikey") doUnlock({ method: "slot", slot_id: slot.id }, t("请触摸 YubiKey…"), b);
        else doUnlock({ method: "slot", slot_id: slot.id }, t("请在 Touch ID 或系统密码提示中确认…"), b);
      } }, icon(slot.kind === "secure_enclave" ? "shield" : slot.kind === "yubikey" ? "key" : "lock", 15), h("span", null, label + " · " + (slot.label ? bt(slot.label) : slotKindLabel(slot.kind))));
      return b;
    });

    const hardwareCaps = caps.filter((c) => c.kind === "yubikey" || c.kind === "secure_enclave");
    const capNodes = hardwareCaps.map((c) => h("div", { class: "cap-item" },
      h("span", { class: "cap-dot " + (c.available ? "on" : "off") }),
      h("div", null, h("div", { class: "cap-name" }, capName(c.kind) + " · " + (c.available ? t("可用") : t("不可用"))),
        h("div", { class: "cap-reason" }, c.available ? (c.detail ? bt(c.detail) : "") : (c.reason ? bt(c.reason) : t("当前环境不支持"))))));

    const form = h("form", { class: "stack", onsubmit: submitPassword },
      hasPassword ? [
        h("div", { class: "field" }, h("label", null, t("Vault 密码")), pw),
        submitBtn,
      ] : banner("warn", t("未注册密码解锁方式"), t("请使用下方已注册的硬件或恢复码解锁方式。")),
      errBox,
      slotButtons.length ? [h("div", { class: "divider" }, t("已注册的其他解锁方式")), h("div", { class: "stack-sm" }, slotButtons)] : null,
      capNodes.length ? [h("div", { class: "divider" }, t("硬件解锁能力检测")), h("div", { class: "cap-list" }, capNodes)] : null);
    const side = [
      h("div", { class: "brand lock-brand-mobile" }, h("div", { class: "brand-mark" }), h("div", null, h("div", { class: "brand-name" }, "RelayCat"))),
      h("h2", null, t("解锁 Vault")),
      h("p", { class: "lead" }, t("Vault 当前处于锁定状态。解锁前，所有服务器、设备、密钥与配置导出 API 均会拒绝访问。")),
      form,
      h("div", { class: "lock-foot" }, t("Alt+Tab 离开后，空闲超时会自动锁定并清除内存中的主密钥与所有 Dashboard 会话。")),
    ];
    state.screen = "lock";
    appEl.replaceChildren(lockLayout(side));
    setTimeout(() => { if (hasPassword) pw.focus(); }, 30);
  }

  async function enterLockedScreen() {
    if (state.enteringLock) return state.enteringLock;
    state.enteringLock = (async () => {
      state.shellActive = false;
      state.routeSeq++;
      state.csrf = null;
      state.lockEpoch++;
      clearRouteTimer();
      clearDocks();
      closeAllModals();
      try { state.status = await rawApi("GET", "/api/status"); } catch (e) { /* keep previous status */ }
      if (!state.status || !state.status.initialized) renderSetup();
      else await renderLock();
      state.enteringLock = null;
    })();
    return state.enteringLock;
  }

  // ---------------------------------------------------------------------------
  // Boot & shell
  // ---------------------------------------------------------------------------
  async function boot() {
    state.screen = "boot";
    try {
      state.status = await rawApi("GET", "/api/status");
      state.appVersion = state.status.app_version || "dev";
      state.pinnedVersion = state.status.singbox_pinned_version || "1.14.9";
      if (!state.status.initialized) { renderSetup(); return; }
      if (state.status.locked) { await renderLock(); return; }
      try {
        const sess = await rawApi("GET", "/api/session");
        state.csrf = sess.csrf_token;
        state.autoLockSeconds = sess.auto_lock_seconds || 900;
        state.appVersion = sess.app_version || state.appVersion;
        await enterShell();
        return;
      } catch (e) { /* no valid session */ }
      await renderLock();
    } catch (e) {
      appEl.replaceChildren(h("div", { class: "center-screen" },
        h("div", { class: "boot-text" }, t("无法启动 RelayCat Dashboard：") + (bt(e.message) || t("未知错误"))),
        button(t("重试"), "primary", () => boot())));
      state.screen = "boot-error";
    }
  }

  const NAV = [
    { group: "管理" },
    { id: "overview", label: "概览", icon: "overview", title: "概览", sub: "本地 Vault、服务器与最近活动" },
    { id: "servers", label: "服务器", icon: "servers", title: "服务器", sub: "通过现有 SSH 服务管理远程 sing-box 节点" },
    { id: "existing", label: "已有节点", icon: "link", title: "已有节点", sub: "手动添加的外部节点；可写入导出配置，但无法远程管理" },
    { id: "devices", label: "设备", icon: "devices", title: "设备", sub: "为每台设备分配独立 SIP023 身份与密钥" },
    { id: "credentials", label: "代理凭据", icon: "key", title: "代理凭据", sub: "查看和管理每设备 × 每服务器的独立用户密钥" },
    { id: "export", label: "配置导出", icon: "export", title: "配置导出", sub: "按设备生成 Mihomo / Surge / SIP002 / Shadowrocket 配置" },
    { group: "运维与安全" },
    { id: "tasks", label: "部署任务", icon: "tasks", title: "部署任务", sub: "查看部署、轮换与回滚任务的执行状态" },
    { id: "audit", label: "审计日志", icon: "audit", title: "审计日志", sub: "只追加的非敏感安全事件记录" },
    { id: "security", label: "安全设置", icon: "shield", title: "安全设置", sub: "Vault、解锁方式、密码与自动锁定" },
  ];

  function clearRouteTimer() { if (state.routeTimer) { clearTimeout(state.routeTimer); state.routeTimer = null; } }

  function renderShell() {
    state.screen = "shell";
    state.shellActive = true;
    appEl.replaceChildren();
    const navEl = h("nav", { class: "nav", "aria-label": t("主导航") });
    for (const item of NAV) {
      if (item.group) { navEl.appendChild(h("div", { class: "nav-label" }, t(item.group))); continue; }
      const a = h("a", { class: "nav-item", href: "#/" + item.id, "data-nav": item.id }, icon(item.icon, 17), h("span", null, t(item.label)));
      if (item.id === "tasks") a.appendChild(h("span", { class: "nav-badge", id: "nav-tasks-badge", hidden: true }));
      navEl.appendChild(a);
    }
    const sidebar = h("aside", { class: "sidebar" },
      h("div", { class: "sidebar-head" }, h("div", { class: "brand-mark" }), h("div", null, h("div", { class: "brand-name" }, "RelayCat"), h("div", { class: "brand-sub" }, "Local-first proxy manager"))),
      navEl,
      h("div", { class: "sidebar-foot" },
        h("div", { class: "vault-pill" }, h("span", { class: "cap-dot on" }), h("span", null, t("Vault 已解锁 · 自动锁定 ") + autoLockText(state.autoLockSeconds))),
        button(t("锁定 Vault"), "sm sidebar-lock", lockVaultAction, { icon: "lock", iconSize: 14 }),
        h("div", { class: "sidebar-version" }, "v" + state.appVersion + " · sing-box " + state.pinnedVersion)));
    const topTitle = h("h1", { id: "topbar-title" }, t("概览"));
    const topSub = h("p", { id: "topbar-sub" }, "");
    const topbar = h("header", { class: "topbar" },
      h("div", { class: "topbar-title" }, topTitle, topSub),
      h("div", { class: "topbar-actions" }, languageSwitch(), button(t("刷新"), "", () => loadRouteFromHash(true), { icon: "refresh", iconSize: 15 })));
    const content = h("main", { class: "content", id: "content" });
    const main = h("div", { class: "main" }, topbar, content);
    appEl.appendChild(h("div", { class: "shell" }, sidebar, main));
    updateVaultPill();
    updateTaskNavBadge();
    if (!location.hash || location.hash === "#" || location.hash === "#/") {
      history.replaceState(null, "", "#/overview");
    }
  }
  async function enterShell() {
    state.lockEpoch++;
    renderShell();
    await loadRouteFromHash();
  }
  function autoLockText(sec) {
    if (sec % 3600 === 0) {
      const n = sec / 3600;
      return t(n === 1 ? "1 小时" : "{n} 小时", { n });
    }
    if (sec % 60 === 0) {
      const n = sec / 60;
      return t(n === 1 ? "1 分钟" : "{n} 分钟", { n });
    }
    return t(sec === 1 ? "1 秒" : "{n} 秒", { n: sec });
  }
  function updateVaultPill() {
    const pill = document.querySelector(".vault-pill span:last-child");
    if (pill) pill.textContent = t("Vault 已解锁 · 自动锁定 ") + autoLockText(state.autoLockSeconds);
  }
  function setTopbar(title, sub) {
    const titleEl = document.getElementById("topbar-title"), subEl = document.getElementById("topbar-sub");
    if (titleEl) titleEl.textContent = title; if (subEl) subEl.textContent = sub || "";
  }
  function parseHash() {
    const raw = (location.hash || "#/overview").replace(/^#\/?/, "");
    const parts = raw.split("/").filter(Boolean);
    const name = parts[0] || "overview";
    if (name === "servers" && parts[1]) return { name: "server-detail", id: decodeURIComponent(parts[1]), nav: "servers" };
    const valid = ["overview", "servers", "existing", "devices", "credentials", "export", "tasks", "audit", "security"];
    return { name: valid.includes(name) ? name : "overview", id: null, nav: valid.includes(name) ? name : "overview" };
  }
  function contentEl() { return document.getElementById("content"); }
  function setNavActive(navId) {
    document.querySelectorAll(".nav-item").forEach((a) => a.classList.toggle("active", a.dataset.nav === navId));
  }
  function loadingPage(text) {
    const c = contentEl(); if (!c) return;
    c.replaceChildren(h("div", { class: "card" }, h("div", { class: "empty" }, spinner(), h("div", { class: "empty-sub" }, text || t("加载中…")))));
  }
  function errorPage(message, retry) {
    const c = contentEl(); if (!c) return;
    c.replaceChildren(h("div", { class: "card" }, h("div", { class: "empty" },
      h("div", { class: "empty-icon" }, icon("alert", 20)),
      h("div", { class: "empty-title" }, t("加载失败")), h("div", { class: "empty-sub" }, message ? bt(message) : t("发生未知错误")),
      button(t("重试"), "primary", retry || (() => loadRouteFromHash(true))))));
  }
  async function loadRouteFromHash(silent = false) {
    if (!state.shellActive) return;
    const route = parseHash();
    state.currentRoute = route;
    state.routeSeq++;
    const seq = state.routeSeq;
    clearRouteTimer();
    setNavActive(route.nav);
    const navItem = NAV.find((n) => n.id === route.nav);
    if (route.name === "server-detail") setTopbar(t("服务器详情"), t("实时状态、配置版本历史与已授权设备"));
    else { setTopbar(navItem ? t(navItem.title) : "RelayCat", navItem ? t(navItem.sub) : ""); if (!silent) loadingPage(); }
    try {
      switch (route.name) {
        case "overview": await loadOverview(seq); break;
        case "servers": await loadServers(seq); break;
        case "server-detail": await loadServerDetail(seq, route.id); break;
        case "existing": await loadExistingNodes(seq); break;
        case "devices": await loadDevices(seq); break;
        case "credentials": await loadCredentials(seq); break;
        case "export": await loadExport(seq); break;
        case "tasks": await loadTasks(seq); break;
        case "audit": await loadAudit(seq); break;
        case "security": await loadSecurity(seq); break;
        default: await loadOverview(seq);
      }
    } catch (e) {
      if (isSessionError(e)) return;
      console.error("RelayCat route load failed:", e && e.stack ? e.stack : e);
      if (seq === state.routeSeq) errorPage(e.message || t("加载失败"));
    }
  }
  window.addEventListener("hashchange", () => { if (state.shellActive) loadRouteFromHash(); });

  function lockVaultAction() {
    confirmDialog({
      title: t("手动锁定 Vault"), body: [h("p", null, t("锁定后将立即清除内存中的 Vault 主密钥并注销所有 Dashboard 会话；正在远程运行的 sing-box 代理服务不受影响，会继续运行。"))],
      confirmLabel: t("锁定 Vault"), danger: false,
      onConfirm: async () => {
        if (state.activeTasks.size > 0) throw new ApiError(409, "tasks_running", t("有部署任务正在运行，请等待任务完成后再锁定 Vault。"));
        return await api("POST", "/api/vault/lock", {});
      },
      onSuccess: () => { toast(t("Vault 已锁定")); enterLockedScreen(); },
    });
  }

  // ---------------------------------------------------------------------------
  // Common dialogs
  // ---------------------------------------------------------------------------
  function openProbeWizard(onDone) {
    let probe = null;
    const modal = openModal({ title: t("添加服务器"), subtitle: t("通过现有 SSH 服务探测并引导，不新增公网管理端口"), body: [], size: "wide" });
    function step1() {
      clear(modal.body);
      const errBox = errorBox();
      const host = h("input", { class: "input mono", type: "text", placeholder: t("例如 server.example.com 或 203.0.113.10"), autocomplete: "off", spellcheck: false });
      const port = h("input", { class: "input", type: "number", value: "22", min: "1", max: "65535" });
      const user = h("input", { class: "input mono", type: "text", placeholder: t("例如 deploy"), autocomplete: "off", spellcheck: false });
      const btn = button(t("探测服务器"), "primary", async () => {
        hideError(errBox);
        if (!host.value.trim()) { showError(errBox, t("请输入服务器地址。")); return; }
        const p = parseInt(port.value, 10);
        if (!Number.isInteger(p) || p < 1 || p > 65535) { showError(errBox, t("SSH 端口必须在 1..65535 之间。")); return; }
        if (!user.value.trim()) { showError(errBox, t("请输入 SSH 用户名。")); return; }
        setBusy(btn, true, t("正在通过系统 SSH Agent 连接并探测…"));
        try {
          probe = await api("POST", "/api/servers/probe", { host: host.value.trim(), port: p, username: user.value.trim() });
          step2();
        } catch (e) {
          setBusy(btn, false);
          handleActionError(e, errBox);
        }
      });
      modal.body.appendChild(h("div", { class: "stack" },
        banner("info", t("初次认证使用系统 SSH Agent"), t("RelayCat 通过 SSH_AUTH_SOCK 请求 Agent 签名，不读取、不导出私钥，也不会启用 Agent Forwarding。若 Agent 未加载初始登录密钥，请先执行 ssh-add。")),
        h("div", { class: "form-grid three" },
          h("div", { class: "field" }, h("label", null, t("服务器地址（IP 或主机名）")), host),
          h("div", { class: "field" }, h("label", null, t("SSH 端口")), port),
          h("div", { class: "field" }, h("label", null, t("SSH 用户名")), user)),
        h("div", { class: "hint" }, t("RelayCat 仅探测系统信息、权限、磁盘、端口与 systemd 状态，不会在确认前写入任何内容。现有 SSH 服务是唯一管理传输层。")),
        errBox,
        h("div", { class: "form-actions" }, button(t("取消"), "", () => modal.close()), btn)));
      setTimeout(() => host.focus(), 30);
    }
    function step2() {
      clear(modal.body);
      const p = probe;
      const validArch = p.arch === "amd64" || p.arch === "arm64";
      const eligible = validArch && p.systemd && p.sudo_available;
      const warnings = p.warnings || [];
      const toolChips = h("div", { class: "chips" }, (p.tools || []).map((tool) => h("span", { class: "chip mono" }, tool)));
      const fpBox = h("div", { class: "fingerprint" }, p.host_key_fingerprint);
      const fpInput = h("input", { class: "input mono", type: "text", autocomplete: "off", spellcheck: false, placeholder: t("粘贴上方 Host Key 指纹以确认") });
      const checkHost = h("input", { type: "checkbox" });
      const checkSudo = h("input", { type: "checkbox" });
      const name = h("input", { class: "input", type: "text", placeholder: t("例如 Tokyo Exit"), maxlength: 64 });
      const method = h("select", { class: "select" },
        h("option", { value: "2022-blake3-aes-128-gcm" }, t("2022-blake3-aes-128-gcm（16 字节，推荐）")),
        h("option", { value: "2022-blake3-aes-256-gcm" }, t("2022-blake3-aes-256-gcm（32 字节）")));
      const suggested = p.suggested_proxy_port && p.suggested_proxy_port >= 1024 ? p.suggested_proxy_port : 18443;
      const proxyPort = h("input", { class: "input", type: "number", min: "1024", max: "65535", value: String(suggested) });
      const publicHost = h("input", { class: "input mono", type: "text", value: p.host, placeholder: t("客户端连接地址（默认同服务器地址）"), autocomplete: "off", spellcheck: false });
      const errBox = errorBox();
      const regBtn = button(t("确认并开始引导"), "primary", submit);
      regBtn.disabled = !eligible;
      async function submit() {
        hideError(errBox);
        if (!eligible) { showError(errBox, t("此服务器不满足首次引导条件（需要 Linux amd64/arm64、systemd 与免密 sudo）。")); return; }
        if (!checkHost.checked) { showError(errBox, t("必须先核对并勾选确认 Host Key 指纹。")); return; }
        if (fpInput.value.trim() !== p.host_key_fingerprint) { showError(errBox, t("输入的指纹与探测结果不一致，无法继续。")); return; }
        if (!checkSudo.checked) { showError(errBox, t("必须明确确认允许使用 sudo 完成首次引导。")); return; }
        if (!name.value.trim()) { showError(errBox, t("请填写服务器名称。")); return; }
        const pp = parseInt(proxyPort.value, 10);
        if (!Number.isInteger(pp) || pp < 1024 || pp > 65535) { showError(errBox, t("代理端口必须在 1024..65535 之间（不使用 80/443）。")); return; }
        setBusy(regBtn, true, t("正在生成管理密钥并创建服务器…"));
        try {
          const res = await api("POST", "/api/servers/register", {
            name: name.value.trim(), probe_id: p.probe_id, method: method.value, proxy_port: pp,
            public_host: publicHost.value.trim() || p.host, host_key_fingerprint: fpInput.value.trim(),
            confirm_host_key: true, confirm_sudo: true,
          });
          modal.close();
          if (res.task) trackTask(res.task);
          toast(t("服务器已创建，正在引导受限管理账户…"), "info");
          if (onDone) onDone(res); else loadRouteFromHash(true);
        } catch (e) {
          setBusy(regBtn, false);
          handleActionError(e, errBox);
        }
      }
      const listPorts = (arr) => arr.length ? arr.map((x) => String(x)).join(", ") : t("无");
      modal.body.appendChild(h("div", { class: "stack" },
        h("div", { class: "steps" }, h("span", { class: "step-pill done" }, t("1 探测完成")), h("span", { class: "step-pill active" }, t("2 核对指纹并确认"))),
        !eligible ? banner("danger", t("目标服务器暂不满足条件"), !validArch ? t("不支持的系统架构：") + (p.arch || t("未知")) + t("（仅支持 linux/amd64、linux/arm64）。") : !p.systemd ? t("未检测到 systemd。") : t("初始账户没有免密 sudo 权限。")) : null,
        warnings.length ? banner("warn", t("探测提示"), warnings.map((w) => bt(w)).join(" ")) : null,
        h("div", { class: "kv-table" },
          kv(t("操作系统"), p.os + (p.os_version ? " · " + p.os_version : "")),
          kv(t("CPU 架构"), p.arch + " · systemd " + (p.systemd ? t("可用") : t("不可用"))),
          kv(t("初始账户"), p.username + " · sudo " + (p.sudo_available ? t("免密可用") : t("不可用")) + (p.is_root ? " · root" : "")),
          kv(t("可用磁盘"), bytesToGiB(p.disk_avail_kb)),
          kv(t("当前监听端口"), "TCP " + listPorts(p.listening_tcp || []) + t(" ／ UDP ") + listPorts(p.listening_udp || [])),
          kv(t("检测到的命令"), toolChips),
          p.existing_relaycat_paths && p.existing_relaycat_paths.length ? kv(t("已有 RelayCat 路径"), h("span", { class: "mono break" }, p.existing_relaycat_paths.join(", "))) : null),
        h("div", { class: "card" }, h("div", { class: "card-body stack-sm" },
          h("div", { class: "strong" }, t("验证 SSH Host Key 指纹")),
          h("div", { class: "hint" }, t("这是服务器在本次 SSH 握手中提供的 Host Key 指纹（") + p.host_key_type + t("）。请通过独立可信渠道核对，例如登录服务器后运行 ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub。未经你明确确认，RelayCat 不会信任该密钥。")),
          fpBox,
          h("label", { class: "check" }, checkHost, h("span", null, t("我已通过独立可信渠道核对，确认该指纹属于目标服务器"))),
          h("div", { class: "field" }, h("label", null, t("再次粘贴指纹以确认")), fpInput))),
        h("div", { class: "banner warn" }, h("span", { class: "banner-icon" }, icon("alert", 16)),
          h("div", null, h("div", { class: "banner-title" }, t("首次引导需要 sudo 权限（明确确认）")),
            h("div", null, t("引导会使用 ") + p.username + t(" 的 sudo 权限创建受限的 relaycat 系统账户、安装管理公钥（authorized_keys 使用 restrict + forced command）、安装 root 持有的受限 helper、写入专属 sudoers drop-in 与 relaycat-sing-box.service。引导阶段不会修改 sshd 配置、SSH 端口、防火墙或现有管理员账户的登录权限；后续部署配置时若检测到已启用的 UFW，会自动放行代理端口 TCP/UDP，不会启用或重置 UFW。")),
            h("label", { class: "check mt-1" }, checkSudo, h("span", null, t("我确认允许使用 sudo 完成上述 RelayCat 首次引导"))))),
        h("div", { class: "card" }, h("div", { class: "card-body stack" },
          h("div", { class: "strong" }, t("代理服务参数")),
          h("div", { class: "form-grid" },
            h("div", { class: "field" }, h("label", null, t("服务器名称")), name),
            h("div", { class: "field" }, h("label", null, t("Shadowsocks 2022 方法")), method),
            h("div", { class: "field" }, h("label", null, t("代理端口（TCP + UDP，≥1024，不使用 80/443）")), proxyPort),
            h("div", { class: "field" }, h("label", null, t("客户端连接地址（可选）")), publicHost)),
          h("div", { class: "hint" }, t("服务器将生成独立的 SS2022 服务器 PSK 和独立的 ECDSA P-521 管理密钥。每个设备之后会获得独立的 SIP023 用户密钥。")))),
        errBox,
        h("div", { class: "form-actions" }, button(t("上一步"), "", () => step1()), regBtn)));
    }
    step1();
  }

  function openDeviceDialog(existing, onDone) {
    const editing = !!existing;
    const errBox = errorBox();
    const name = h("input", { class: "input", type: "text", value: existing ? existing.name : "", maxlength: 64, placeholder: t("例如 MacBook Pro") });
    const type = h("select", { class: "select" }, Object.keys(DEVICE_TYPES).map((k) => h("option", { value: k, selected: (existing ? existing.type : "laptop") === k }, deviceTypeLabel(k) + t("（") + k + t("）"))));
    const notes = h("textarea", { class: "textarea", maxlength: 500, placeholder: t("可选备注") }, existing ? (existing.notes || "") : "");
    const err2 = errBox;
    const submitBtn = button(editing ? t("保存修改") : t("添加设备"), "primary", async () => {
      hideError(err2);
      if (!name.value.trim()) { showError(err2, t("请输入设备名称。")); return; }
      setBusy(submitBtn, true, t("正在保存…"));
      try {
        const body = { name: name.value.trim(), type: type.value, notes: notes.value };
        if (editing) await api("PATCH", "/api/devices/" + encodeURIComponent(existing.id), body);
        else await api("POST", "/api/devices", body);
        modal.close(); toast(editing ? t("设备已更新") : t("设备已添加"));
        if (onDone) onDone(); else loadRouteFromHash(true);
      } catch (e) { setBusy(submitBtn, false); handleActionError(e, err2); }
    });
    const modal = openModal({ title: editing ? t("编辑设备") : t("添加设备"), subtitle: t("每台设备使用独立身份与独立用户密钥"),
      body: [h("div", { class: "stack" },
        h("div", { class: "form-grid" },
          h("div", { class: "field" }, h("label", null, t("设备名称")), name),
          h("div", { class: "field" }, h("label", null, t("设备类型")), type)),
        h("div", { class: "field" }, h("label", null, t("备注（可选）")), notes), err2)],
      footer: [button(t("取消"), "", () => modal.close()), submitBtn] });
    setTimeout(() => name.focus(), 30);
  }

  function openGrantDialog(preset, onDone) {
    const errBox = errorBox();
    let devices = [], servers = [], creds = [];
    const devSel = h("select", { class: "select" });
    const srvSel = h("select", { class: "select" });
    const info = h("div", { class: "hint" });
    const grantBtn = button(t("授权并部署"), "primary", submit);
    grantBtn.disabled = true;
    function refreshOptions() {
      clear(devSel); clear(srvSel);
      devices.filter((d) => d.status === "active").forEach((d) => devSel.appendChild(h("option", { value: d.id, selected: preset && preset.deviceId === d.id }, d.name + t("（") + deviceTypeLabel(d.type) + t("）"))));
      const devId = devSel.value;
      const granted = new Set(creds.filter((c) => c.device_id === devId && (c.state === "active" || c.state === "pending")).map((c) => c.server_id));
      servers.filter((s) => s.status === "ready" && !granted.has(s.id)).forEach((s) => srvSel.appendChild(h("option", { value: s.id }, s.name + " · " + s.host + ":" + s.proxy_port)));
      if (!srvSel.options.length) {
        info.textContent = devId ? t("该设备已拥有所有就绪服务器的授权，或尚无已就绪的服务器。") : t("请先选择设备。");
        grantBtn.disabled = true;
      } else {
        info.textContent = t("将为该设备在此服务器上生成独立的 SIP023 用户名与 SS2022 用户 PSK，部署后验证 TCP/UDP 连通性再写入 Vault。");
        grantBtn.disabled = false;
      }
    }
    devSel.addEventListener("change", refreshOptions);
    async function submit() {
      hideError(errBox);
      if (!devSel.value || !srvSel.value) { showError(errBox, t("请选择设备和服务器。")); return; }
      setBusy(grantBtn, true, t("正在加入部署队列…"));
      try {
        const res = await api("POST", "/api/credentials", { device_id: devSel.value, server_id: srvSel.value });
        modal.close();
        if (res.task) trackTask(res.task);
        toast(t("授权任务已排队，正在部署新用户并验证代理…"), "info");
        if (onDone) onDone(res);
      } catch (e) { setBusy(grantBtn, false); handleActionError(e, errBox); }
    }
    const modal = openModal({ title: t("授予设备访问权限"), subtitle: t("独立设备 × 独立服务器 = 独立 SIP023 用户密钥"),
      body: [h("div", { class: "stack" },
        h("div", { class: "form-grid" },
          h("div", { class: "field" }, h("label", null, t("设备")), devSel),
          h("div", { class: "field" }, h("label", null, t("服务器")), srvSel)),
        info, errBox)],
      footer: [button(t("取消"), "", () => modal.close()), grantBtn] });
    api("GET", "/api/devices").then(async (d) => {
      devices = d.devices || [];
      const [s, c] = await Promise.all([api("GET", "/api/servers"), api("GET", "/api/credentials")]);
      servers = s.servers || []; creds = c.credentials || [];
      refreshOptions();
    }).catch((e) => handleActionError(e, errBox));
  }

  function downloadBlob(filename, blob) {
    const url = URL.createObjectURL(blob);
    const a = h("a", { href: url, download: filename });
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  }
  function downloadText(filename, content, mime) {
    downloadBlob(filename, new Blob([content], { type: mime || "text/plain;charset=utf-8" }));
  }
  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(text); return true; }
    } catch (e) { /* fallback */ }
    try {
      const ta = h("textarea", { value: text }); ta.setAttribute("readonly", "");
      ta.style.position = "fixed"; ta.style.left = "-9999px";
      document.body.appendChild(ta); ta.select();
      const ok = document.execCommand("copy"); ta.remove(); return ok;
    } catch (e) { return false; }
  }

  // ---------------------------------------------------------------------------
  // Overview
  // ---------------------------------------------------------------------------
  async function loadOverview(seq) {
    let data, serversRes;
    try {
      [data, serversRes] = await Promise.all([api("GET", "/api/overview"), api("GET", "/api/servers")]);
    } catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const c = data.counts || {};
    const servers = serversRes.servers || [];
    const totalVersions = servers.reduce((a, s) => a + (s.config_version || 0), 0);
    const content = contentEl();
    const statCard = (label, value, unit, sub) => h("div", { class: "card stat" },
      h("div", { class: "stat-label" }, label), h("div", { class: "stat-value" }, String(value), unit ? h("span", { class: "unit" }, unit) : null), h("div", { class: "stat-sub" }, sub));
    const stats = h("div", { class: "grid grid-4" },
      statCard(t("服务器"), c.servers_ready || 0, "/ " + (c.servers || 0), t("运行就绪 / 已登记")),
      statCard(t("设备"), c.devices_active || 0, "/ " + (c.devices || 0), t("启用中 / 全部设备")),
      statCard(t("生效凭据"), c.credentials_active || 0, "", (c.credentials_revoked || 0) + t(" 个已撤销")),
      statCard(t("配置部署版本"), totalVersions, "", t("已成功部署并验证的版本总数")));
    const quick = h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
      h("div", null, h("div", { class: "card-title" }, t("快速操作")), h("div", { class: "card-sub" }, t("从零开始：添加服务器 → 安装 sing-box → 添加设备并授权 → 按设备导出配置"))),
      h("div", { class: "row wrap" },
        button(t("添加服务器"), "primary", () => openProbeWizard(), { icon: "plus" }),
        linkButton(t("添加设备"), "#/devices", "", { icon: "devices" }),
        linkButton(t("导出配置"), "#/export", "", { icon: "export" }))));
    const onboarding = servers.length === 0 ? banner("info", t("欢迎使用 RelayCat"),
      t("当前还没有服务器。点击「添加服务器」，使用系统 SSH Agent 探测并引导第一台 Linux 服务器。之后安装 sing-box，添加设备并为其授权，即可导出客户端配置。")) : null;

    const serverRows = servers.map((s) => h("tr", null,
      h("td", null, h("div", { class: "cell-title" }, s.name), h("div", { class: "cell-sub mono" }, s.host + ":" + s.port)),
      h("td", null, h("div", null, s.os || "—"), h("div", { class: "cell-sub" }, (s.arch || "—") + " · " + (METHOD_LABELS[s.method] || s.method || "—"))),
      h("td", null, serverStatusBadge(s.status)),
      h("td", null, serviceBadge(s.service_status)),
      h("td", null, h("div", { class: "mono" }, s.singbox_version || "—"), h("div", { class: "cell-sub" }, t("配置 v") + (s.config_version || 0))),
      h("td", null, h("div", null, fmtTime(s.last_deployed_at)), h("div", { class: "cell-sub" }, t("端口 ") + s.proxy_port + " · TCP/UDP")),
      h("td", null, h("div", { class: "table-actions" }, linkButton(t("详情"), "#/servers/" + encodeURIComponent(s.id), "sm")))));
    const serverCard = h("div", { class: "card" },
      h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, t("服务器")), h("div", { class: "card-sub" }, t("已登记的代理服务器"))), linkButton(t("管理服务器"), "#/servers", "sm")),
      servers.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, [t("服务器"), t("系统 / 协议"), t("状态"), t("代理服务"), t("sing-box / 配置"), t("最近部署"), ""].map((x) => h("th", null, x)))),
        h("tbody", null, serverRows))) : h("div", { class: "empty" },
        h("div", { class: "empty-icon" }, icon("servers", 20)), h("div", { class: "empty-title" }, t("还没有服务器")),
        h("div", { class: "empty-sub" }, t("使用已有 SSH 服务引导一台 Linux 服务器，RelayCat 会在其上部署受限 helper 与 sing-box。")),
        button(t("添加服务器"), "primary", () => openProbeWizard(), { icon: "plus" })));

    const taskList = (data.recent_tasks || []).length ? h("div", { class: "stack-sm" }, (data.recent_tasks || []).map((task) => h("div", { class: "row between top" },
      h("div", { class: "grow" }, h("div", { class: "strong" }, bt(task.title) || taskTypeLabel(task.type) || task.type),
        h("div", { class: "small muted" }, fmtTime(task.created_at) + (task.error ? " · " + (task.rolled_back ? t("已自动回滚") : bt(task.error)) : ""))),
      taskStatusBadge(task.status)))) : h("div", { class: "empty" }, h("div", { class: "empty-sub" }, t("暂无部署任务")));
    const auditList = (data.recent_audit || []).length ? h("div", { class: "stack-sm" }, (data.recent_audit || []).map((ev) => h("div", { class: "row between top" },
      h("div", { class: "grow" }, h("div", { class: "strong mono small" }, ev.action), h("div", { class: "small muted" }, fmtTime(ev.ts ? new Date(ev.ts * 1000) : null) + (ev.resource_type ? " · " + ev.resource_type + ":" + shortId(ev.resource_id) : ""))),
      outcomeBadge(ev.outcome)))) : h("div", { class: "empty" }, h("div", { class: "empty-sub" }, t("暂无审计事件")));

    setChildren(content, stats, onboarding, quick, serverCard,
      h("div", { class: "grid grid-2" },
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, t("最近部署任务")), linkButton(t("全部任务"), "#/tasks", "sm")), h("div", { class: "card-body" }, taskList)),
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, t("最近审计事件")), linkButton(t("审计日志"), "#/audit", "sm")), h("div", { class: "card-body" }, auditList))));
  }

  // ---------------------------------------------------------------------------
  // Servers
  // ---------------------------------------------------------------------------
  async function loadServers(seq) {
    let data;
    try { data = await api("GET", "/api/servers"); } catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const servers = data.servers || [];
    const content = contentEl();
    const head = h("div", { class: "row between wrap" },
      h("div", null, h("div", { class: "card-title" }, t("已登记的服务器")), h("div", { class: "card-sub" }, servers.length + t(" 台 · 所有远程操作通过现有 SSH 服务与受限 helper 完成"))),
      button(t("添加服务器"), "primary", () => openProbeWizard(), { icon: "plus" }));
    if (!servers.length) {
      content.replaceChildren(h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
        h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("servers", 20)), h("div", { class: "empty-title" }, t("还没有服务器")),
          h("div", { class: "empty-sub" }, t("RelayCat 使用服务器上已有的 OpenSSH 服务作为唯一管理通道。首次注册需要通过系统 SSH Agent 完成身份认证、核对 Host Key 指纹并明确确认 sudo 引导。")),
          button(t("添加第一台服务器"), "primary", () => openProbeWizard(), { icon: "plus" }))));
      return;
    }
    const installAction = (s) => {
      if (s.status === "bootstrapped") {
        return button(t("安装 sing-box"), "primary sm", () => confirmInstallServer(s), { icon: "export", iconSize: 14 });
      }
      if (s.status === "error") return button(t("重试安装/部署"), "primary sm", () => confirmInstallServer(s), { icon: "refreshKey", iconSize: 14 });
      if (s.status === "ready") return linkButton(t("查看详情"), "#/servers/" + encodeURIComponent(s.id), "primary sm");
      return linkButton(t("查看详情"), "#/servers/" + encodeURIComponent(s.id), "sm");
    };
    const cards = servers.map((s) => h("div", { class: "card server-card" },
      h("div", { class: "server-card-head" },
        h("div", null, h("div", { class: "server-name" }, s.name), h("div", { class: "server-host" }, s.host + ":" + s.port + (s.public_host && s.public_host !== s.host ? " → " + s.public_host : ""))),
        serverStatusBadge(s.status)),
      s.last_error ? banner("danger", t("最近错误"), bt(s.last_error)) : null,
      h("div", { class: "server-facts" },
        h("div", null, h("div", { class: "fact-label" }, t("系统 / 架构")), h("div", { class: "fact-value" }, (s.os || "—") + " · " + (s.arch || "—"))),
        h("div", null, h("div", { class: "fact-label" }, t("sing-box 版本")), h("div", { class: "fact-value mono" }, s.singbox_version || t("未安装"))),
        h("div", null, h("div", { class: "fact-label" }, t("代理服务")), h("div", { class: "fact-value" }, serviceBadge(s.service_status))),
        h("div", null, h("div", { class: "fact-label" }, t("TCP / UDP 代理端口")), h("div", { class: "fact-value mono" }, String(s.proxy_port) + " · " + (METHOD_LABELS[s.method] || s.method))),
        h("div", null, h("div", { class: "fact-label" }, t("配置版本")), h("div", { class: "fact-value" }, "v" + (s.config_version || 0))),
        h("div", null, h("div", { class: "fact-label" }, t("最近部署")), h("div", { class: "fact-value" }, fmtTime(s.last_deployed_at))),
        h("div", { style: null, class: "span-2" }, h("div", { class: "fact-label" }, t("Host Key 指纹")), h("div", { class: "fact-value mono small" }, shortFP(s.host_key_fingerprint))),
      ),
      h("div", { class: "row between wrap" },
        h("div", { class: "row wrap" }, installAction(s),
          s.status === "ready" ? button(t("重新部署"), "sm", () => confirmApplyServer(s), { icon: "refreshKey", iconSize: 14 }) : null,
          button(t("重命名"), "sm", () => openRenameServerDialog(s), { icon: "edit", iconSize: 14 })),
        linkButton(t("详情"), "#/servers/" + encodeURIComponent(s.id), "sm ghost", { icon: "chevron" }))));
    content.replaceChildren(h("div", { class: "card" }, h("div", { class: "card-body" }, head)), h("div", { class: "server-grid" }, cards));
  }
  function confirmInstallServer(s) {
    confirmDialog({
      title: t("安装 sing-box ") + state.pinnedVersion + t(" 并首次部署"),
      body: [h("p", null, t("RelayCat 将从官方 GitHub Release 下载明确指定版本的 sing-box 发行包，校验内置 SHA-256 摘要后安装到 /usr/local/libexec/relaycat/sing-box，并通过 root 持有的受限 helper 部署初始 SS2022 配置。")),
        h("p", null, t("不会运行任何 curl | sh 脚本，不会覆盖系统包管理器安装的 sing-box，也不会修改 80/443 端口或现有 Nginx/SSH/DNS 服务。"))],
      confirmLabel: t("安装并部署"),
      onConfirm: async () => { const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/install", {}); if (res.task) trackTask(res.task); return res; },
      onSuccess: () => toast(t("安装任务已排队"), "info"),
    });
  }
  function confirmApplyServer(s) {
    confirmDialog({
      title: t("重新部署当前配置"),
      body: [h("p", null, t("将根据 Vault 中当前生效的设备授权重新生成候选配置，在服务器上依次执行 sing-box check、加密备份当前配置、原子替换、重启服务、验证监听与 TCP/UDP 代理连通性。任何一步失败都会自动回滚到上一版本。"))],
      confirmLabel: t("重新部署"),
      onConfirm: async () => { const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/apply", {}); if (res.task) trackTask(res.task); return res; },
      onSuccess: () => toast(t("部署任务已排队"), "info"),
    });
  }

  function openRenameServerDialog(s) {
    const errBox = errorBox();
    const name = h("input", { class: "input", type: "text", value: s.name, maxlength: "64", placeholder: t("例如 🇨🇦 Tokyo Exit"), autocomplete: "off" });
    const saveBtn = button(t("保存名称"), "primary", async () => {
      hideError(errBox);
      const next = name.value.trim();
      if (!next) { showError(errBox, t("请输入服务器名称。")); return; }
      setBusy(saveBtn, true, t("正在保存…"));
      try {
        await api("PATCH", "/api/servers/" + encodeURIComponent(s.id), { name: next });
        modal.close();
        toast(t("服务器名称已更新"));
        loadRouteFromHash(true);
      } catch (e) { setBusy(saveBtn, false); handleActionError(e, errBox); }
    });
    const modal = openModal({
      title: t("重命名服务器"), subtitle: t("仅修改 RelayCat 中的显示名称与导出节点名，不改服务器地址、端口或远程配置"),
      body: [h("div", { class: "stack" },
        h("div", { class: "kv-table" }, kv(t("当前名称"), s.name), kv(t("地址"), s.host + ":" + s.port)),
        h("div", { class: "field" }, h("label", null, t("新的服务器名称（支持中文、国旗 emoji 等 Unicode 字符）")), name),
        h("div", { class: "hint" }, t("名称长度 1..64 个字符；导出时过长的名称会按策略名规则截断/清理。重命名不会修改正在运行的 sing-box 配置。")),
        errBox)],
      footer: [button(t("取消"), "", () => modal.close()), saveBtn],
    });
    setTimeout(() => { name.focus(); name.select(); }, 30);
  }

  async function loadServerDetail(seq, id) {
    let data;
    try { data = await api("GET", "/api/servers/" + encodeURIComponent(id)); } catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.status === 404 ? t("服务器不存在或已被移除。") : bt(e.message)); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const s = data.server;
    setTopbar(s.name, t("服务器详情 · ") + s.host + ":" + s.port);
    const content = contentEl();
    const installed = s.status === "ready";
    const refreshBtn = button(t("查询状态"), "", async () => {
      hideError(errBox);
      setBusy(refreshBtn, true, t("正在查询…"));
      try {
        const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/refresh", {});
        const info = res.info || {};
        toast(t("查询完成：服务 {service} · sing-box {version} · 配置用户 {users} · 加密备份 {backups} 个", {
          service: info.service_status || t("未知"),
          version: info.singbox_version || t("未安装"),
          users: (info.config && info.config.users) || 0,
          backups: info.backups_count || 0,
        }), "info", 6500);
        const ex = (info.existing_services || []).map((x) => x.name).join(", ");
        if (ex) toast(t("检测到的现有活动服务：") + ex + t("（RelayCat 未做任何修改）"), "info", 6500);
        loadRouteFromHash(true);
      } catch (e) { setBusy(refreshBtn, false); handleActionError(e, errBox); }
    }, { icon: "refresh", iconSize: 15 });
    const rotateBtn = installed ? button(t("轮换服务器密钥"), "danger sm", () => confirmDialog({
      title: t("轮换服务器 PSK 与全部用户密钥"),
      body: [banner("warn", t("所有客户端都需要重新导出配置"), t("此操作会生成新的服务器 PSK，并为每个未撤销的设备生成新的独立用户 PSK，在单次配置部署中原子切换。若部署或验证失败，服务器会自动回滚，Vault 保留旧密钥，现有客户端不会失去连接。成功后旧导出配置全部失效。"))],
      confirmLabel: t("轮换全部密钥"), danger: true, requireText: s.name, requireHint: t("输入服务器名称 ") + s.name + t(" 以确认轮换"),
      onConfirm: async () => { const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/rotate-server-key", {}); if (res.task) trackTask(res.task); return res; },
    }), { icon: "refreshKey", iconSize: 14 }) : null;
    const serviceBtn = (action, label, danger) => {
      if (!installed) return null;
      const opts = { title: t("服务操作：") + label, body: [h("p", null, t("将对 relaycat-sing-box.service 执行 systemctl {action}。该操作不会修改配置，也不会影响其他 systemd 服务。", { action }))],
        confirmLabel: label, danger: !!danger,
        onConfirm: async () => { const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/service", { action }); if (res.task) trackTask(res.task); return res; } };
      if (danger) { opts.requireText = action.toUpperCase(); opts.requireHint = t("输入 ") + action.toUpperCase() + t(" 以确认") + label; }
      return button(label, (danger ? "danger " : "") + "sm", () => confirmDialog(opts));
    };
    const errBox = errorBox();
    const actions = h("div", { class: "row wrap" },
      (s.status === "bootstrapped" || s.status === "error") ? button(s.status === "error" ? t("重试安装/部署") : t("安装 sing-box"), "primary", () => confirmInstallServer(s), { icon: "export" }) : null,
      installed ? button(t("重新部署配置"), "primary", () => confirmApplyServer(s), { icon: "refreshKey" }) : null,
      installed ? serviceBtn("start", t("启动服务"), false) : null,
      installed ? serviceBtn("restart", t("重启服务"), true) : null,
      installed ? serviceBtn("stop", t("停止服务"), true) : null,
      button(t("重命名"), "sm", () => openRenameServerDialog(s), { icon: "edit", iconSize: 14 }),
      rotateBtn, refreshBtn);
    const facts = h("div", { class: "meta-grid" },
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "IP / Hostname"), h("div", { class: "meta-value mono" }, s.host + ":" + s.port)),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("客户端连接地址")), h("div", { class: "meta-value mono" }, (s.public_host || s.host) + ":" + s.proxy_port)),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("操作系统")), h("div", { class: "meta-value" }, (s.os || "—") + (s.os_version ? " · " + s.os_version : ""))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("CPU 架构")), h("div", { class: "meta-value mono" }, s.arch || "—")),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("SSH 状态")), h("div", { class: "meta-value" }, s.status === "error" ? t("需要关注") : t("受管 · ECDSA P-521"))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("SSH 管理用户")), h("div", { class: "meta-value mono" }, s.relaycat_user + t(" · 强制命令 / restrict"))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("Host Key 指纹")), h("div", { class: "meta-value mono small" }, s.host_key_fingerprint)),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("管理公钥指纹")), h("div", { class: "meta-value mono small" }, s.ssh_key_fingerprint)),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("sing-box 版本")), h("div", { class: "meta-value mono" }, s.singbox_version || t("未安装"))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("代理服务状态")), h("div", { class: "meta-value" }, serviceBadge(s.service_status))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("TCP / UDP 端口")), h("div", { class: "meta-value mono" }, String(s.proxy_port) + " · " + (METHOD_LABELS[s.method] || s.method))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, t("配置版本 / 最近部署")), h("div", { class: "meta-value" }, "v" + (s.config_version || 0) + " · " + fmtTime(s.last_deployed_at))));
    const versions = data.config_history || [];
    const historyTable = versions.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", null, h("tr", null, [t("版本"), t("状态"), t("部署时间"), t("说明"), t("用户数"), t("连通性验证"), t("上一版本备份 ID")].map((x) => h("th", null, x)))),
      h("tbody", null, versions.map((v) => h("tr", null,
        h("td", null, h("span", { class: "strong mono" }, "v" + v.version)),
        h("td", null, badge(v.status === "deployed" ? t("已部署") : v.status, v.status === "deployed" ? "success" : "muted")),
        h("td", null, fmtTime(v.created_at, true)),
        h("td", null, v.note ? bt(v.note) : "—"),
        h("td", null, String(v.user_count)),
        h("td", null, h("div", { class: "row wrap" },
          badge(v.listener_verified ? t("监听 ✓") : t("监听 ?"), v.listener_verified ? "success" : "muted", true),
          v.user_count > 0 ? badge(v.proxy_verified ? "TCP/UDP ✓" : "TCP/UDP ?", v.proxy_verified ? "success" : "warn", true) : badge(t("无用户仅监听检查"), "muted", true))),
        h("td", { class: "mono small" }, v.backup_id ? shortId(v.backup_id) : "—")))))) : h("div", { class: "empty" }, h("div", { class: "empty-sub" }, t("尚无配置版本历史。")));
    const devices = data.authorized_devices || [];
    const devTable = devices.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", null, h("tr", null, [t("设备"), t("SIP023 用户名"), t("方法"), t("状态"), t("密钥轮换时间"), t("创建时间")].map((x) => h("th", null, x)))),
      h("tbody", null, devices.map((d) => h("tr", null,
        h("td", null, h("div", { class: "cell-title" }, d.device_name || "—"), h("div", { class: "cell-sub" }, d.device_status || "")),
        h("td", { class: "mono" }, d.user_name),
        h("td", { class: "mono small" }, d.method || "—"),
        h("td", null, effectiveBadge(d.effective)),
        h("td", null, fmtTime(d.rotated_at)),
        h("td", null, fmtTime(d.created_at))))))) : h("div", { class: "empty" }, h("div", { class: "empty-sub" }, t("尚未授权任何设备。前往「设备」页添加设备并授予此服务器的访问权限。")), linkButton(t("前往设备页"), "#/devices", "sm primary"));
    setChildren(content,
      h("div", { class: "row between wrap" },
        h("div", { class: "row wrap" }, linkButton(t("返回服务器"), "#/servers", "sm ghost", { icon: "back" }), serverStatusBadge(s.status), installed ? serviceBadge(s.service_status) : badge(t("sing-box 未部署"), "warn")),
        actions),
      s.last_error ? banner("danger", t("最近一次远程操作未完成"), bt(s.last_error)) : null,
      errBox,
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, t("服务器信息")), h("div", { class: "card-sub" }, t("所有敏感字段均加密存储于本地 Vault；页面不显示 SSH 私钥与 PSK"))), h("span", { class: "small muted" }, t("登记于 ") + fmtTime(s.created_at))),
        h("div", { class: "card-body" }, facts)),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, t("已授权设备")), h("div", { class: "card-sub" }, t("每个设备在此服务器上拥有独立 SIP023 用户名与用户 PSK（不在此处显示）")))), h("div", { class: "card-body flush" }, devTable)),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, t("配置版本历史")), h("div", { class: "card-sub" }, t("仅保留成功部署并通过验证的版本；旧配置在服务器端以 AES-256-GCM 加密备份，最多保留 10 份")))), h("div", { class: "card-body flush" }, historyTable)));
  }

  // ---------------------------------------------------------------------------
  // Devices
  // ---------------------------------------------------------------------------
  async function loadDevices(seq) {
    let devicesRes, credsRes;
    try { [devicesRes, credsRes] = await Promise.all([api("GET", "/api/devices"), api("GET", "/api/credentials")]); }
    catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const devices = devicesRes.devices || [], creds = credsRes.credentials || [];
    const content = contentEl();
    const head = h("div", { class: "row between wrap" },
      h("div", null, h("div", { class: "card-title" }, t("设备管理")), h("div", { class: "card-sub" }, t("为每台设备独立授权服务器；停用会从所有服务器配置中移除该设备，撤销不可恢复"))),
      button(t("添加设备"), "primary", () => openDeviceDialog(null), { icon: "plus" }));
    if (!devices.length) {
      content.replaceChildren(h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
        h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("devices", 20)), h("div", { class: "empty-title" }, t("还没有设备")),
          h("div", { class: "empty-sub" }, t("先添加你的笔记本、手机、平板或路由器，再为它授权需要访问的服务器。每台设备在每个服务器上都会获得独立密钥，不会全网复用。")),
          button(t("添加第一台设备"), "primary", () => openDeviceDialog(null), { icon: "plus" }))));
      return;
    }
    const rows = devices.map((d) => {
      const dcreds = creds.filter((c) => c.device_id === d.id && (c.state === "active" || c.state === "pending"));
      const active = dcreds.filter((c) => c.effective === "active");
      const grantChips = dcreds.length ? h("div", { class: "chips" }, dcreds.map((c) => h("span", { class: "chip" }, (c.server_name || t("未知服务器")) + " · ", effectiveBadge(c.effective)))) : h("span", { class: "muted small" }, t("尚未授权任何服务器"));
      const actions = [];
      if (d.status !== "revoked") {
        actions.push(button(t("编辑"), "sm ghost", () => openDeviceDialog(d), { icon: "edit", iconSize: 14 }));
        if (d.status === "active") actions.push(button(t("授权服务器"), "sm", () => openGrantDialog({ deviceId: d.id }), { icon: "plus", iconSize: 14 }));
      }
      if (d.status === "active") {
        actions.push(button(t("停用"), "sm", () => confirmDialog({
          title: t("停用设备 ") + d.name,
          body: [banner("warn", t("将立即撤销运行中的代理访问"), t("停用后，该设备在所有服务器上的用户会被从运行配置中移除并验证连通性。凭据本身保留但不可用，可稍后重新启用；停用期间不能进行配置导出。若任一服务器更新失败，已更新的服务器会被补偿回滚，设备保持启用。"))],
          confirmLabel: t("停用设备"), requireText: d.name, requireHint: t("输入设备名称 ") + d.name + t(" 以确认停用"),
          onConfirm: async () => { const res = await api("POST", "/api/devices/" + encodeURIComponent(d.id) + "/status", { action: "disable" }); if (res.task) trackTask(res.task); return res; },
        })));
      }
      if (d.status === "disabled") {
        actions.push(button(t("启用"), "sm primary", () => confirmDialog({
          title: t("重新启用设备 ") + d.name,
          body: [h("p", null, t("将把该设备仍有效的授权重新部署到所有相关服务器并验证连通性。此操作不会自动轮换此前使用过的密钥；如需更换密钥，请在启用后轮换。"))],
          confirmLabel: t("启用设备"),
          onConfirm: async () => { const res = await api("POST", "/api/devices/" + encodeURIComponent(d.id) + "/status", { action: "enable" }); if (res.task) trackTask(res.task); return res; },
        })));
      }
      if (d.status !== "revoked") {
        actions.push(button(t("撤销"), "sm danger", () => confirmDialog({
          title: t("撤销设备 ") + d.name,
          body: [banner("danger", t("不可恢复操作"), t("将立即从此设备拥有凭据的全部服务器配置中移除对应用户，把所有凭据标记为已撤销，并阻止再次导出或授权。设备记录保留用于审计。若多台服务器中的任意一台部署失败，已变更的服务器会补偿回滚。")),
            h("p", null, t("关联凭据数量：") + (dcredCount(d, creds)))],
          confirmLabel: t("撤销设备"), danger: true, requireText: d.name, requireHint: t("输入设备名称 ") + d.name + t(" 以确认永久撤销"),
          onConfirm: async () => { const res = await api("POST", "/api/devices/" + encodeURIComponent(d.id) + "/revoke", {}); if (res.task) trackTask(res.task); return res; },
        })));
      }
      return h("tr", null,
        h("td", null, h("div", { class: "cell-title" }, d.name), h("div", { class: "cell-sub" }, deviceTypeLabel(d.type) + " · " + shortId(d.id))),
        h("td", null, deviceBadge(d.status)),
        h("td", null, h("div", { class: "small strong" }, active.length + t(" 个生效")), grantChips),
        h("td", null, d.notes ? h("span", { class: "small soft break" }, d.notes) : h("span", { class: "muted" }, "—")),
        h("td", null, h("div", { class: "table-actions" }, actions)));
    });
    content.replaceChildren(h("div", { class: "card" }, h("div", { class: "card-head" }, head),
      h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, [t("设备"), t("状态"), t("授权服务器"), t("备注"), t("操作")].map((x) => h("th", null, x)))),
        h("tbody", null, rows)))));
  }
  function dcredCount(d, creds) { return creds.filter((c) => c.device_id === d.id && c.state !== "revoked").length; }

  // ---------------------------------------------------------------------------
  // Existing / unmanaged nodes
  // ---------------------------------------------------------------------------
  async function loadExistingNodes(seq) {
    let data;
    try { data = await api("GET", "/api/existing-nodes"); }
    catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const nodes = data.nodes || [];
    const content = contentEl();
    const head = h("div", { class: "row between wrap" },
      h("div", null, h("div", { class: "card-title" }, t("已有节点（无法管理）")), h("div", { class: "card-sub" }, t("手动添加的外部 Shadowsocks 节点；RelayCat 仅加密保管凭据并纳入导出，无法部署、轮换或撤销其服务端配置"))),
      button(t("添加已有节点"), "primary", () => openExistingNodeDialog(), { icon: "plus" }));
    const note = banner("info", t("这些节点不受 RelayCat 管理"), t("它们不出现在服务器、凭据或任务列表中，也不能执行安装、轮换、撤销等远程操作。导出 Mihomo YAML / Surge / SIP002 / Shadowrocket 时可与其他节点一样选中并写入；密码保存后不再显示。"));
    if (!nodes.length) {
      content.replaceChildren(note, h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
        h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("link", 20)), h("div", { class: "empty-title" }, t("还没有已有节点")),
          h("div", { class: "empty-sub" }, t("如果你已经有其他服务商或个人搭建的节点，可手动填写名称、地址、端口、加密方式与密码，随后在「配置导出」中与 RelayCat 托管节点一起输出。")),
          button(t("添加第一个已有节点"), "primary", () => openExistingNodeDialog(), { icon: "plus" }))));
      return;
    }
    const rows = nodes.map((n) => {
      const deleteBtn = button(t("删除"), "sm danger", () => confirmDialog({
        title: t("删除已有节点：") + n.name,
        body: [banner("warn", t("仅删除本地保存的节点凭据"), t("将从此 Vault 删除该外部节点的地址与密码，之后不能再被导出；不会也无法影响该节点在外部服务上的实际运行。")),
          h("div", { class: "kv-table" }, kv(t("节点"), n.name), kv(t("地址"), n.host + ":" + n.port), kv(t("方法"), n.method))],
        confirmLabel: t("删除已有节点"), danger: true, requireText: "DELETE", requireHint: t("输入 DELETE 以删除此已有节点凭据"),
        onConfirm: async () => { await api("DELETE", "/api/existing-nodes/" + encodeURIComponent(n.id)); },
        onSuccess: () => { toast(t("已有节点已删除")); loadRouteFromHash(true); },
      }));
      return h("tr", null,
        h("td", null, h("div", { class: "cell-title" }, n.name), h("div", { class: "row wrap" }, badge(t("无法管理"), "warn", true), h("span", { class: "small muted" }, t("外部节点")))),
        h("td", { class: "mono small" }, n.host + ":" + n.port),
        h("td", { class: "mono small" }, n.method),
        h("td", { class: "small" }, fmtTime(n.created_at)),
        h("td", null, h("div", { class: "table-actions" }, deleteBtn)));
    });
    content.replaceChildren(note, h("div", { class: "card" }, h("div", { class: "card-head" }, head),
      h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, [t("节点"), t("地址"), t("加密方式"), t("添加时间"), t("操作")].map((x) => h("th", null, x)))),
        h("tbody", null, rows)))));
  }

  function openExistingNodeDialog(onDone) {
    const errBox = errorBox();
    const name = h("input", { class: "input", type: "text", maxlength: 48, placeholder: t("例如 公司旧节点"), autocomplete: "off" });
    const host = h("input", { class: "input mono", type: "text", placeholder: t("域名 / IPv4 / IPv6"), autocomplete: "off", spellcheck: false });
    const port = h("input", { class: "input", type: "number", min: "1", max: "65535", value: "8388" });
    const methods = ["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305"];
    const methodList = h("datalist", { id: "existing-node-methods" }, methods.map((m) => h("option", { value: m })));
    const method = h("input", { class: "input mono", type: "text", list: "existing-node-methods", value: "2022-blake3-aes-128-gcm", placeholder: t("加密方式"), autocomplete: "off", spellcheck: false });
    const password = h("input", { class: "input mono", type: "password", placeholder: t("SS2022 为 serverPSK:userPSK 或单个 Base64 密钥"), autocomplete: "new-password", spellcheck: false });
    const submitBtn = button(t("保存已有节点"), "primary", async () => {
      hideError(errBox);
      const p = parseInt(port.value, 10);
      if (!name.value.trim()) { showError(errBox, t("请输入节点名称。")); return; }
      if (!host.value.trim()) { showError(errBox, t("请输入节点地址。")); return; }
      if (!Number.isInteger(p) || p < 1 || p > 65535) { showError(errBox, t("端口必须在 1..65535 之间。")); return; }
      if (!method.value.trim()) { showError(errBox, t("请输入加密方式。")); return; }
      if (!password.value) { showError(errBox, t("请输入节点密码。")); return; }
      setBusy(submitBtn, true, t("正在加密保存…"));
      try {
        await api("POST", "/api/existing-nodes", { name: name.value.trim(), host: host.value.trim(), port: p, method: method.value.trim(), password: password.value });
        password.value = "";
        modal.close();
        toast(t("已有节点已加密保存"));
        if (onDone) onDone();
        if (state.currentRoute.name === "existing") loadRouteFromHash(true);
      } catch (e) { setBusy(submitBtn, false); handleActionError(e, errBox); }
    });
    const modal = openModal({
      title: t("添加已有节点"), subtitle: t("手动录入外部节点；保存后标记为无法管理，仅参与配置导出"),
      body: [h("div", { class: "stack" },
        banner("info", t("密码将加密保存在本地 Vault"), t("保存后界面与 API 不再返回明文密码；请确认你拥有该节点的使用权限。")),
        h("div", { class: "form-grid" },
          h("div", { class: "field" }, h("label", null, t("节点名称")), name),
          h("div", { class: "field" }, h("label", null, t("加密方式")), method, methodList),
          h("div", { class: "field" }, h("label", null, t("节点地址")), host),
          h("div", { class: "field" }, h("label", null, t("端口")), port)),
        h("div", { class: "field" }, h("label", null, t("节点密码（SS2022 常为 serverPSK:userPSK）")), password),
        h("div", { class: "hint" }, t("名称最多 48 个字符，不能包含逗号、等号、引号、#、; 或换行。密码不能包含双引号、反斜杠或逗号。SS2022 密码必须是合法 Base64 密钥或 serverPSK:userPSK 组合。")),
        errBox)],
      footer: [button(t("取消"), "", () => modal.close()), submitBtn],
    });
    setTimeout(() => name.focus(), 30);
  }

  // ---------------------------------------------------------------------------
  // Credentials
  // ---------------------------------------------------------------------------
  async function loadCredentials(seq) {
    let data;
    try { data = await api("GET", "/api/credentials"); } catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const creds = data.credentials || [];
    const content = contentEl();
    const head = h("div", { class: "row between wrap" },
      h("div", null, h("div", { class: "card-title" }, t("代理用户密钥")), h("div", { class: "card-sub" }, t("每个用户对应一个独立 SIP023 身份与 SS2022 用户 PSK；客户端密码为 服务器PSK:用户PSK"))),
      button(t("授予访问权限"), "primary", () => openGrantDialog(null), { icon: "plus" }));
    const note = banner("info", t("页面默认不显示明文 PSK 与 SSH 私钥"), t("PSK 以 AEAD 加密保存在 Vault 中。需要客户端配置时，请前往「配置导出」选择设备并再次确认后导出；轮换或撤销失败时远端会自动回滚，现有连接不会丢失。"));
    if (!creds.length) {
      content.replaceChildren(note, h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
        h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("key", 20)), h("div", { class: "empty-title" }, t("还没有代理凭据")),
          h("div", { class: "empty-sub" }, t("先在「设备」页添加设备，然后为它授权至少一台已部署好 sing-box 的服务器。每台设备在每个服务器上都会生成不同的密钥。")),
          h("div", { class: "row wrap" }, linkButton(t("前往设备页"), "#/devices", "primary"), button(t("直接授予访问权限"), "", () => openGrantDialog(null))))));
      return;
    }
    const rows = creds.map((c) => {
      const actions = [];
      if (c.state === "active" && c.effective === "active") {
        actions.push(button(t("轮换密钥"), "sm", () => confirmDialog({
          title: t("轮换设备密钥：") + c.device_name + " @ " + c.server_name,
          body: [h("p", null, t("将为该设备生成新的 SS2022 用户 PSK，在同一服务器上以一次原子部署切换并验证 TCP/UDP 连通性。其他设备的密钥和服务器 PSK 保持不变。")),
            banner("warn", t("轮换成功后旧配置失效"), t("只有在新配置部署并验证成功后，Vault 才会保存新密钥；失败时服务器自动回滚，旧密钥继续有效，客户端只需重新导出配置。"))],
          confirmLabel: t("轮换密钥"), requireText: "ROTATE", requireHint: t("输入 ROTATE 以确认轮换"),
          onConfirm: async () => { const res = await api("POST", "/api/credentials/" + encodeURIComponent(c.id) + "/rotate", {}); if (res.task) trackTask(res.task); return res; },
        })));
      }
      if (c.state !== "revoked") {
        actions.push(button(t("撤销"), "sm danger", () => confirmDialog({
          title: t("撤销凭据：") + c.device_name + " @ " + c.server_name,
          body: [banner("warn", t("仅影响此设备在此服务器上的访问"), t("将从此服务器的运行配置中移除该 SIP023 用户并验证连通性；其他设备和服务器不受影响。若远端部署失败或超时，服务器自动回滚，凭据保持生效。")),
            h("p", null, t("SIP023 用户名：") + c.user_name)],
          confirmLabel: t("撤销凭据"), danger: true, requireText: "REVOKE", requireHint: t("输入 REVOKE 以确认撤销"),
          onConfirm: async () => { const res = await api("DELETE", "/api/credentials/" + encodeURIComponent(c.id)); if (res.task) trackTask(res.task); return res; },
        })));
      }
      return h("tr", null,
        h("td", null, h("div", { class: "cell-title" }, c.device_name || "—"), h("div", { class: "cell-sub" }, c.device_status ? t("设备 ") + ({ active: t("启用"), disabled: t("已停用"), revoked: t("已撤销") }[c.device_status] || c.device_status) : "")),
        h("td", null, h("div", { class: "cell-title" }, c.server_name || "—"), h("div", { class: "cell-sub mono" }, c.method || "")),
        h("td", null, h("span", { class: "mono" }, c.user_name), h("div", { class: "cell-sub" }, t("深度防御：每设备独立密钥"))),
        h("td", null, effectiveBadge(c.effective)),
        h("td", null, h("div", { class: "small" }, t("创建 ") + fmtTime(c.created_at)), h("div", { class: "cell-sub" }, c.rotated_at ? t("轮换 ") + fmtTime(c.rotated_at) : (c.revoked_at ? t("撤销 ") + fmtTime(c.revoked_at) : t("尚未轮换")))),
        h("td", null, h("div", { class: "table-actions" }, actions.length ? actions : h("span", { class: "muted small" }, "—"))));
    });
    content.replaceChildren(note, h("div", { class: "card" }, h("div", { class: "card-head" }, head),
      h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, [t("设备"), t("服务器 / 方法"), t("SIP023 用户名"), t("状态"), t("时间"), t("操作")].map((x) => h("th", null, x)))),
        h("tbody", null, rows)))));
  }

  // ---------------------------------------------------------------------------
  // Configuration Export
  // ---------------------------------------------------------------------------
  const EXPORT_FORMATS = [
    { id: "mihomo", name: "Mihomo YAML", desc: "完整 Mihomo 配置：fake-ip-filter、自动 ip-version、入口策略或 [YAML] 覆写补丁" },
    { id: "surge", name: "Surge Profile", desc: "Surge iOS / macOS 配置，支持 underlying-proxy 入口策略组" },
    { id: "sip002", name: "SIP002 URI", desc: "标准 SIP022 分享链接，每节点一行，不含链式代理" },
    { id: "shadowrocket", name: "Shadowrocket", desc: "URL-safe Base64 userinfo 兼容链接，适配部分 Shadowrocket 版本" },
  ];
  const EXPORT_CHAIN_FORMATS = new Set(["mihomo", "surge"]);
  const EXPORT_DEFAULT_TRANSIT = "RelayCat Transit";
  function exportFormatName(id) {
    const f = EXPORT_FORMATS.find((x) => x.id === id);
    return f ? f.name : id;
  }
  async function loadExport(seq) {
    let devRes, srvRes, credRes, existingRes;
    try {
      [devRes, srvRes, credRes, existingRes] = await Promise.all([
        api("GET", "/api/devices"), api("GET", "/api/servers"), api("GET", "/api/credentials"), api("GET", "/api/existing-nodes"),
      ]);
    } catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const devices = (devRes.devices || []).filter((d) => d.status === "active");
    const servers = srvRes.servers || [];
    const creds = credRes.credentials || [];
    const existingNodes = existingRes.nodes || [];
    const serverMap = Object.fromEntries(servers.map((s) => [s.id, s]));
    const activeCreds = creds.filter((c) => c.state === "active" && c.effective === "active" && serverMap[c.server_id] && serverMap[c.server_id].status === "ready");
    const content = contentEl();
    if (!devices.length && !existingNodes.length) {
      content.replaceChildren(h("div", { class: "card" }, h("div", { class: "empty" },
        h("div", { class: "empty-icon" }, icon("export", 20)), h("div", { class: "empty-title" }, t("没有可导出的节点")),
        h("div", { class: "empty-sub" }, t("配置导出按设备或已有节点生成。请先添加并启用设备、授权服务器，或在「已有节点」页手动添加外部节点。")),
        h("div", { class: "row wrap" }, linkButton(t("前往设备页"), "#/devices", "primary"), linkButton(t("前往已有节点"), "#/existing", "")))));
      return;
    }
    function authorizedFor(deviceId) {
      const ids = new Set(activeCreds.filter((c) => c.device_id === deviceId).map((c) => c.server_id));
      return servers.filter((s) => ids.has(s.id) && s.status === "ready");
    }
    const firstWithGrants = devices.find((d) => authorizedFor(d.id).length > 0) || devices[0] || null;
    const firstAuth = firstWithGrants ? authorizedFor(firstWithGrants.id) : [];
    const firstAuthIds = firstAuth.map((s) => s.id);
    const sel = {
      mode: devices.length ? "single" : "batch",
      deviceId: firstWithGrants ? firstWithGrants.id : null,
      format: "mihomo",
      selected: new Set(firstAuthIds),
      batchDevices: new Set(firstWithGrants ? [firstWithGrants.id] : []),
      batchServers: firstWithGrants ? { [firstWithGrants.id]: new Set(firstAuthIds) } : {},
      existing: new Set(existingNodes.map((n) => n.id)),
      override: false,
      overrideGroup: "Proxies",
      policy: { enabled: false, name: EXPORT_DEFAULT_TRANSIT, mode: "include_all", landing: new Set(), entry: new Set() },
    };
    const host = h("div", { id: "export-form" });
    content.replaceChildren(host);

    function singleServers() {
      return authorizedFor(sel.deviceId).filter((s) => sel.selected.has(s.id));
    }
    function scopeEntries() {
      if (sel.mode === "single") {
        const device = devices.find((d) => d.id === sel.deviceId);
        return device ? [{ device, servers: singleServers() }] : [];
      }
      return devices.filter((d) => sel.batchDevices.has(d.id)).map((device) => {
        const auth = authorizedFor(device.id);
        const set = sel.batchServers[device.id] || new Set();
        return { device, servers: auth.filter((s) => set.has(s.id)) };
      });
    }
    function selectedExistingNodes() {
      return existingNodes.filter((n) => sel.existing.has(n.id));
    }
    function policySummaryText(snap) {
      if (snap.overrideActive) return t("由输出覆写模式自动生成逐节点 Transit 组");
      if (!sel.policy.enabled) return t("未启用");
      if (!snap.anyChainFormat) return t("已勾选，但当前格式不支持入口策略（不会写入）");
      if (sel.policy.mode === "include_all") return t("include_all（全部非落地节点 + DIRECT）· 落地 {n} 个", { n: sel.policy.landing.size });
      return t("selected（指定入口候选 + DIRECT）· 落地 {landing} / 入口 {entry} 个", { landing: sel.policy.landing.size, entry: sel.policy.entry.size });
    }
    function makeSnapshot() {
      const entries = scopeEntries();
      const anyChainFormat = EXPORT_CHAIN_FORMATS.has(sel.format);
      const overrideActive = sel.override && sel.format === "mihomo";
      const existingSelected = selectedExistingNodes();
      const existingIds = existingSelected.map((n) => n.id);
      const items = [];
      if (sel.mode === "single") {
        if (entries.length) items.push({ device: entries[0].device, format: sel.format, server_ids: entries[0].servers.map((s) => s.id), servers: entries[0].servers });
      } else {
        for (const entry of entries) {
          if (entry.servers.length) items.push({ device: entry.device, format: sel.format, server_ids: entry.servers.map((s) => s.id), servers: entry.servers });
        }
      }
      const managedCount = entries.reduce((n, e) => n + e.servers.length, 0);
      const nodeCount = managedCount + existingSelected.length;
      const problems = [];
      const warnings = [];
      const addProblem = (msg) => { if (!problems.includes(msg)) problems.push(msg); };
      if (sel.mode === "single") {
        if (!devices.length) addProblem(t("没有启用中的设备；请切换为批量导出或使用已有节点"));
        else if (!entries.length) addProblem(t("请选择设备"));
        else if (nodeCount === 0) addProblem(t("请至少勾选一个节点"));
      } else {
        if (!sel.batchDevices.size && !existingSelected.length) addProblem(t("请至少选择一台设备或一个已有节点"));
        for (const entry of entries) if (!entry.servers.length) addProblem(t("设备「") + entry.device.name + t("」尚未勾选任何节点"));
        if (!entries.length && !existingSelected.length) addProblem(t("请至少勾选一个节点"));
      }
      const overrideGroupClean = sel.overrideGroup.trim() || "Proxies";
      if (sel.override && sel.format !== "mihomo") addProblem(t("输出覆写配置仅支持 Mihomo YAML"));
      if (sel.override && overrideGroupClean.length > 128) addProblem(t("覆写目标主策略组名称不能超过 128 个字符"));
      if (sel.format === "mihomo" && !overrideActive) warnings.push(t("Mihomo YAML 会为每个节点自动输出 ip-version（双栈/单栈判断），并包含 dns.fake-ip-filter。"));
      if (sel.format === "sip002") warnings.push(t("SIP002 / SIP022 分享链接不包含入口策略信息；SS2022 客户端必须支持 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm，且本机时间与服务器相差不超过约 30 秒。"));
      if (sel.format === "shadowrocket") warnings.push(t("Shadowrocket 兼容格式使用 URL-safe Base64 userinfo（绕过部分版本对百分号编码 SS2022 链接的解析问题），不包含入口策略；请在目标客户端导入后实际验证连通性。"));
      if (sel.format === "surge") warnings.push(t("Surge 需要支持 Shadowsocks 2022 的版本；确保 udp-relay=true 已启用 UDP 中继。"));
      if (overrideActive) {
        warnings.push(t("输出覆写配置：生成 [YAML] 增量补丁，为每个节点创建独立 Transit 组（include-all + 排除自身 + DIRECT），并将节点追加到主策略组「") + overrideGroupClean + t("」的 +proxies。"));
        if (sel.policy.enabled) warnings.push(t("已勾选入口策略，但输出覆写配置模式会自动生成逐节点 Transit 组，手动入口策略不会写入。"));
      } else {
        if (sel.policy.enabled && !anyChainFormat) warnings.push(t("已勾选入口策略，但当前所选格式（") + exportFormatName(sel.format) + t("）不支持 dialer-proxy / underlying-proxy，入口策略不会写入导出文件。"));
        const policyActive = sel.policy.enabled && anyChainFormat;
        if (policyActive) {
          warnings.push(t("入口策略组「") + (sel.policy.name.trim() || EXPORT_DEFAULT_TRANSIT) + t("」（") + (sel.policy.mode === "include_all" ? "include_all" : "selected") + t("）仅写入 Mihomo YAML / Surge 文件；非链式格式会自动忽略。"));
          if (sel.policy.landing.size === 0) addProblem(t("已启用入口策略，请至少选择一个落地节点"));
          if (sel.policy.mode === "selected") {
            if (sel.policy.entry.size === 0) addProblem(t("selected 入口策略至少需要选择一个入口候选节点"));
            for (const id of sel.policy.entry) if (sel.policy.landing.has(id)) addProblem(t("落地节点不能同时作为入口候选节点（会形成代理环）"));
          }
          const targetIds = [];
          for (const entry of entries) for (const s of entry.servers) targetIds.push(s.id);
          for (const n of existingSelected) targetIds.push(n.id);
          const landingNodes = targetIds.filter((id) => sel.policy.landing.has(id)).length;
          const entryNodes = targetIds.filter((id) => sel.policy.entry.has(id)).length;
          if (sel.policy.mode === "selected" && landingNodes > 0 && entryNodes === 0) addProblem(t("落地节点缺少可用的入口候选节点（需同时在已选节点中）"));
          if (sel.policy.mode === "include_all" && nodeCount > 0 && landingNodes >= nodeCount) addProblem(t("全部已选节点都是落地节点，include_all 至少需要一个非落地入口候选节点"));
        }
      }
      const policyActive = sel.policy.enabled && anyChainFormat && !overrideActive;
      const policyBody = policyActive
        ? { enabled: true, name: sel.policy.name.trim(), mode: sel.policy.mode, landing_server_ids: Array.from(sel.policy.landing), entry_server_ids: sel.policy.mode === "selected" ? Array.from(sel.policy.entry) : [] }
        : { enabled: false };
      return { entries, anyChainFormat, overrideActive, existingSelected, existingIds, items, managedCount, nodeCount, problems, warnings, policyActive, policyBody, overrideGroupClean };
    }

    function paint() {
      clear(host);
      const device = devices.find((d) => d.id === sel.deviceId);
      const auth = authorizedFor(sel.deviceId);
      const authSet = new Set(auth.map((s) => s.id));
      for (const id of Array.from(sel.selected)) if (!authSet.has(id)) sel.selected.delete(id);
      for (const did of Object.keys(sel.batchServers)) {
        const allow = new Set(authorizedFor(did).map((s) => s.id));
        const set = sel.batchServers[did];
        for (const id of Array.from(set)) if (!allow.has(id)) set.delete(id);
      }
      for (const did of sel.batchDevices) {
        if (!sel.batchServers[did]) sel.batchServers[did] = new Set(authorizedFor(did).map((s) => s.id));
      }
      const existingIdSet = new Set(existingNodes.map((n) => n.id));
      for (const id of Array.from(sel.existing)) if (!existingIdSet.has(id)) sel.existing.delete(id);
      const entriesNow = scopeEntries();
      const universe = new Set();
      for (const entry of entriesNow) for (const s of entry.servers) universe.add(s.id);
      for (const id of sel.existing) universe.add(id);
      for (const id of Array.from(sel.policy.landing)) if (!universe.has(id)) sel.policy.landing.delete(id);
      for (const id of Array.from(sel.policy.entry)) if (!universe.has(id)) sel.policy.entry.delete(id);
      for (const id of sel.policy.landing) sel.policy.entry.delete(id);
      const snap = makeSnapshot();

      function formatGrid() {
        return h("div", { class: "export-format-grid" }, EXPORT_FORMATS.map((f) => {
          const active = sel.format === f.id;
          return h("button", {
            type: "button", class: "format-card" + (active ? " active" : ""), "aria-pressed": active ? "true" : "false",
            onclick: () => {
              sel.format = f.id;
              if (f.id !== "mihomo") sel.override = false;
              paint();
            },
          }, h("span", { class: "fmt-name" }, f.name), h("span", { class: "fmt-desc" }, t(f.desc)));
        }));
      }

      const modeTabs = h("div", { class: "tabs" },
        h("button", { type: "button", class: "tab" + (sel.mode === "single" ? " active" : ""), "aria-pressed": sel.mode === "single" ? "true" : "false", disabled: !devices.length, onclick: () => { if (!devices.length) { toast(t("没有启用中的设备，请使用批量导出或前往已有节点页"), "warn"); return; } if (sel.mode !== "single") { sel.mode = "single"; paint(); } } }, t("单设备导出")),
        h("button", { type: "button", class: "tab" + (sel.mode === "batch" ? " active" : ""), "aria-pressed": sel.mode === "batch" ? "true" : "false", onclick: () => { if (sel.mode !== "batch") { sel.mode = "batch"; paint(); } } }, t("批量导出（单文件）")));

      const card1Children = [];
      if (sel.mode === "single") {
        if (devices.length) {
          const deviceSelect = h("select", { class: "select", onchange: (e) => {
            sel.deviceId = e.target.value;
            sel.selected.clear();
            authorizedFor(sel.deviceId).forEach((s) => sel.selected.add(s.id));
            paint();
          } }, devices.map((d) => h("option", { value: d.id, selected: d.id === sel.deviceId }, d.name + t("（") + deviceTypeLabel(d.type) + t("）"))));
          card1Children.push(h("div", { class: "field" }, h("label", null, t("设备")), deviceSelect));
        } else {
          card1Children.push(h("div", { class: "hint" }, t("没有启用中的设备；请改用批量导出，或前往「已有节点」页管理外部节点。")));
        }
      } else {
        if (!devices.length) {
          card1Children.push(h("div", { class: "hint" }, t("没有启用中的设备；可直接勾选下方已有节点并导出为一个配置文件。")));
        } else {
          const deviceCards = devices.map((d) => {
            const authD = authorizedFor(d.id);
            const checked = sel.batchDevices.has(d.id);
            const set = sel.batchServers[d.id] || new Set();
            const cb = h("input", { type: "checkbox", checked, onchange: (e) => {
              if (e.target.checked) {
                sel.batchDevices.add(d.id);
                if (!sel.batchServers[d.id]) sel.batchServers[d.id] = new Set(authorizedFor(d.id).map((s) => s.id));
              } else {
                sel.batchDevices.delete(d.id);
              }
              paint();
            } });
            return h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
              h("label", { class: "check grow" }, cb, h("span", null,
                h("span", { class: "strong" }, d.name),
                h("span", { class: "small muted" }, "  " + deviceTypeLabel(d.type) + " · " + authD.length + t(" 个已授权节点")))),
              h("span", { class: "small muted" }, checked ? t("已选 {n} 个节点", { n: set.size }) : t("未选中"))));
          });
          card1Children.push(h("div", { class: "field" }, h("label", null, t("设备（可多选，合并到同一配置文件）")), h("div", { class: "stack-sm" }, deviceCards)));
        }
        card1Children.push(h("div", { class: "hint" }, t("批量导出会把所选设备的节点、下方勾选的已有节点以及入口策略写入同一个配置文件（默认单 YAML），不再拆分为多个文件或 ZIP。")));
      }
      card1Children.push(h("div", { class: "field" }, h("label", null, t("配置格式")), formatGrid()));
      const overrideCb = h("input", { type: "checkbox", checked: sel.override, disabled: sel.format !== "mihomo", onchange: (e) => { sel.override = e.target.checked; paint(); } });
      card1Children.push(h("div", { class: "export-policy-panel" },
        h("label", { class: "check" }, overrideCb, h("span", null,
          h("span", { class: "strong" }, t("输出覆写配置")),
          h("div", { class: "small muted" }, t("生成 [YAML] 增量覆写补丁（proxies+、proxy-groups+、proxy-groups*、dns.fake-ip-filter+），用于合并进已有 Mihomo 配置")))),
        sel.format !== "mihomo" ? h("div", { class: "hint" }, t("仅 Mihomo YAML 支持输出覆写配置。")) : null,
        sel.override && sel.format === "mihomo" ? h("div", { class: "field" },
          h("label", null, t("覆写目标主策略组名称")),
          h("input", { class: "input mono", type: "text", value: sel.overrideGroup, maxlength: 128, placeholder: "Proxies", autocomplete: "off", spellcheck: false, oninput: (e) => { sel.overrideGroup = e.target.value; } }),
          h("div", { class: "hint" }, t("所有导出节点会追加到该策略组的 +proxies；默认 Proxies，可填写你现有配置中的主策略组名称。"))) : null));
      const card1 = h("div", { class: "card" },
        h("div", { class: "card-head export-card-head" },
          h("div", null, h("div", { class: "card-title" }, t("1. 选择导出范围与格式")),
            h("div", { class: "card-sub" }, sel.mode === "single" ? t("只导出该设备已授权节点 + 勾选的已有节点") : t("多台设备与已有节点一起写入同一个配置文件"))),
          modeTabs),
        h("div", { class: "card-body stack" }, card1Children));

      const nodeBody = [];
      if (sel.mode === "single") {
        if (!auth.length) {
          nodeBody.push(h("div", { class: "empty small" }, h("div", { class: "empty-sub" }, t("该设备尚无已授权且就绪的托管节点") + (existingNodes.length ? t("；你仍可勾选下方已有节点进行导出。") : t("。请先在设备或凭据页授权服务器，或在「已有节点」页添加外部节点。")))));
        } else {
          nodeBody.push(h("div", { class: "stack-sm" }, auth.map((s) => {
            const cb = h("input", { type: "checkbox", checked: sel.selected.has(s.id), onchange: (e) => { if (e.target.checked) sel.selected.add(s.id); else sel.selected.delete(s.id); paint(); } });
            return h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
              h("label", { class: "check grow" }, cb, h("span", null,
                h("span", { class: "strong" }, s.name),
                h("span", { class: "mono small muted" }, "  " + (s.public_host || s.host) + ":" + s.proxy_port),
                h("div", { class: "small muted" }, t("SIP023 用户由系统生成 · ") + (METHOD_LABELS[s.method] || s.method))))));
          })));
        }
      } else {
        const selectedDevs = devices.filter((d) => sel.batchDevices.has(d.id));
        if (!selectedDevs.length) {
          nodeBody.push(h("div", { class: "hint" }, existingNodes.length ? t("未选择 RelayCat 设备；将仅导出下方已选的已有节点。") : t("请先选择至少一台设备或已有节点。")));
        } else {
          nodeBody.push(h("div", { class: "stack-sm" }, selectedDevs.map((d) => {
            const authD = authorizedFor(d.id);
            if (!sel.batchServers[d.id]) sel.batchServers[d.id] = new Set(authD.map((s) => s.id));
            const set = sel.batchServers[d.id];
            if (!authD.length) return h("div", { class: "card" }, h("div", { class: "card-body small muted" }, d.name + t(" 尚无已授权且就绪的节点，请先在设备或凭据页授权服务器。")));
            return h("div", { class: "card" },
              h("div", { class: "card-head" },
                h("div", null, h("div", { class: "card-title" }, d.name), h("div", { class: "card-sub" }, t("选择此设备要合并导出的节点"))),
                badge(set.size + " / " + authD.length, set.size ? "info" : "warn")),
              h("div", { class: "card-body stack-sm" }, authD.map((s) => {
                const cb = h("input", { type: "checkbox", checked: set.has(s.id), onchange: (e) => { if (e.target.checked) set.add(s.id); else set.delete(s.id); paint(); } });
                return h("label", { class: "check" }, cb, h("span", null,
                  h("span", { class: "strong" }, s.name),
                  h("span", { class: "mono small muted" }, "  " + (s.public_host || s.host) + ":" + s.proxy_port)));
              })));
          })));
        }
      }

      if (existingNodes.length) {
        nodeBody.push(h("div", { class: "card" },
          h("div", { class: "card-head" },
            h("div", null, h("div", { class: "card-title" }, t("已有节点（无法管理）")), h("div", { class: "card-sub" }, t("手动添加的外部节点，随配置照常导出"))),
            h("div", { class: "row wrap" }, badge(sel.existing.size + " / " + existingNodes.length, sel.existing.size ? "info" : "muted"), linkButton(t("管理"), "#/existing", "sm"))),
          h("div", { class: "card-body stack-sm" }, existingNodes.map((n) => {
            const cb = h("input", { type: "checkbox", checked: sel.existing.has(n.id), onchange: (e) => { if (e.target.checked) sel.existing.add(n.id); else sel.existing.delete(n.id); paint(); } });
            return h("label", { class: "check" }, cb, h("span", null,
              h("span", { class: "strong" }, n.name), " ", badge(t("无法管理"), "warn", true),
              h("span", { class: "mono small muted" }, "  " + n.host + ":" + n.port + " · " + n.method)));
          }))));
      }

      if (snap.overrideActive) {
        nodeBody.push(h("div", { class: "export-policy-panel" },
          banner("info", t("输出覆写配置已启用"), t("自动为每个节点生成独立 Transit 组（include-all、exclude-filter 排除自身、包含 DIRECT），并写入 proxies+ / proxy-groups+ / proxy-groups* / dns.fake-ip-filter+；手动入口策略设置不会应用。"))));
      } else {
        const policyPanel = (() => {
          const toggle = h("input", { type: "checkbox", checked: sel.policy.enabled, disabled: !snap.anyChainFormat, onchange: (e) => { sel.policy.enabled = e.target.checked; paint(); } });
          const children = [
            h("label", { class: "check" }, toggle, h("span", null,
              h("span", { class: "strong" }, t("启用入口策略组（dialer-proxy / underlying-proxy）")),
              h("div", { class: "small muted" }, t("Cathrix 风格：生成独立 Transit select 组（含 DIRECT），落地节点经由该组选择入口；Mihomo 生成 dialer-proxy，Surge 生成 underlying-proxy。")))),
          ];
          if (!snap.anyChainFormat) {
            children.push(h("div", { class: "hint" }, t("当前所选格式不支持入口策略，仅 Mihomo YAML / Surge 可使用。")));
            if (sel.policy.enabled) children.push(banner("warn", null, t("入口策略保持勾选，但不会被写入当前格式文件；切换为 Mihomo / Surge 后将生效。")));
            return h("div", { class: "export-policy-panel" }, children);
          }
          if (!sel.policy.enabled) {
            children.push(h("div", { class: "hint" }, t("未启用时直接导出节点本身，不生成入口策略组，也不写入 dialer-proxy / underlying-proxy。")));
            return h("div", { class: "export-policy-panel" }, children);
          }
          children.push(h("div", { class: "form-grid" },
            h("div", { class: "field" },
              h("label", null, t("策略组名称")),
              h("input", { class: "input mono", type: "text", value: sel.policy.name, maxlength: "48", placeholder: EXPORT_DEFAULT_TRANSIT, autocomplete: "off", oninput: (e) => { sel.policy.name = e.target.value; } }),
              h("div", { class: "hint" }, t("留空使用 ") + EXPORT_DEFAULT_TRANSIT + t("；不能包含逗号、等号、引号、#、; 或换行，且不能与节点同名。"))),
            h("div", { class: "field" },
              h("label", null, t("入口策略模式")),
              h("select", { class: "select", onchange: (e) => {
                sel.policy.mode = e.target.value;
                if (sel.policy.mode !== "selected") sel.policy.entry.clear();
                paint();
              } },
                h("option", { value: "include_all", selected: sel.policy.mode === "include_all" }, t("include_all（Cathrix 风格：全部非落地节点 + DIRECT）")),
                h("option", { value: "selected", selected: sel.policy.mode === "selected" }, t("selected（仅指定入口候选节点 + DIRECT）"))))));
          const targets = [];
          const seenTarget = new Set();
          for (const s of servers) {
            if (!universe.has(s.id) || seenTarget.has(s.id)) continue;
            seenTarget.add(s.id);
            targets.push({ id: s.id, name: s.name, host: s.public_host || s.host, port: s.proxy_port });
          }
          for (const n of existingNodes) {
            if (!sel.existing.has(n.id) || seenTarget.has(n.id)) continue;
            seenTarget.add(n.id);
            targets.push({ id: n.id, name: n.name + t("（已有）"), host: n.host, port: n.port });
          }
          children.push(h("div", { class: "field" },
            h("label", null, t("落地节点（") + sel.policy.landing.size + t("）")),
            !targets.length ? h("div", { class: "hint" }, t("请先在节点选择中勾选至少一个节点，再选择落地节点。")) :
              h("div", { class: "export-check-grid" }, targets.map((target) => {
                const cb = h("input", { type: "checkbox", checked: sel.policy.landing.has(target.id), onchange: (e) => {
                  if (e.target.checked) { sel.policy.landing.add(target.id); sel.policy.entry.delete(target.id); }
                  else sel.policy.landing.delete(target.id);
                  paint();
                } });
                return h("label", { class: "check" }, cb, h("span", null,
                  h("span", { class: "strong" }, target.name),
                  h("span", { class: "mono small muted" }, "  " + target.host + ":" + target.port)));
              })),
            h("div", { class: "hint" }, t("落地节点会写入 dialer-proxy / underlying-proxy 指向入口策略组；必须同时在已选节点中。"))));
          if (sel.policy.mode === "selected") {
            const candidates = targets.filter((target) => !sel.policy.landing.has(target.id));
            children.push(h("div", { class: "field" },
              h("label", null, t("入口候选节点（") + sel.policy.entry.size + t("）")),
              !candidates.length ? h("div", { class: "hint" }, t("没有可选入口候选；请至少勾选一个非落地节点，或将模式改为 include_all。")) :
                h("div", { class: "export-check-grid" }, candidates.map((target) => {
                  const cb = h("input", { type: "checkbox", checked: sel.policy.entry.has(target.id), onchange: (e) => { if (e.target.checked) sel.policy.entry.add(target.id); else sel.policy.entry.delete(target.id); paint(); } });
                  return h("label", { class: "check" }, cb, h("span", null,
                    h("span", { class: "strong" }, target.name),
                    h("span", { class: "mono small muted" }, "  " + target.host + ":" + target.port)));
                })),
              h("div", { class: "hint" }, t("入口候选节点列入 Transit select 组（末尾附 DIRECT）；selected 模式至少选择一个，且不能与落地节点重合。"))));
          }
          return h("div", { class: "export-policy-panel" }, children);
        })();
        nodeBody.push(policyPanel);
      }

      const card2 = h("div", { class: "card" },
        h("div", { class: "card-head" },
          h("div", null, h("div", { class: "card-title" }, t("2. 选择节点与入口策略")),
            h("div", { class: "card-sub" }, snap.entries.length
              ? snap.entries.map((e) => t("{name} {n} 个节点", { name: e.device.name, n: e.servers.length })).join(" · ") + (snap.existingSelected.length ? t(" · 已有节点 {n} 个", { n: snap.existingSelected.length }) : "")
              : (snap.existingSelected.length ? t("已有节点 {n} 个", { n: snap.existingSelected.length }) : t("尚未选择节点"))))),
        h("div", { class: "card-body stack" }, nodeBody));

      const summaryRows = [];
      if (sel.mode === "single") {
        summaryRows.push(kv(t("设备"), device ? device.name : "—"));
        summaryRows.push(kv(t("格式"), exportFormatName(sel.format)));
        summaryRows.push(kv(t("节点数量"), String(snap.nodeCount)));
        if (snap.existingSelected.length) summaryRows.push(kv(t("其中已有节点"), String(snap.existingSelected.length)));
        summaryRows.push(kv(t("输出模式"), snap.overrideActive ? t("覆写配置 ([YAML] · 目标组 ") + snap.overrideGroupClean + ")" : t("完整配置")));
        summaryRows.push(kv(t("入口策略"), policySummaryText(snap)));
        summaryRows.push(kv(t("导出范围"), t("仅此设备已选托管节点与所选已有节点")));
      } else {
        summaryRows.push(kv(t("导出模式"), t("批量导出（写入同一文件）")));
        summaryRows.push(kv(t("设备"), snap.entries.map((e) => e.device.name).join(t("、")) || "—"));
        summaryRows.push(kv(t("格式"), exportFormatName(sel.format)));
        summaryRows.push(kv(t("节点数量"), String(snap.nodeCount)));
        if (snap.existingSelected.length) summaryRows.push(kv(t("其中已有节点"), String(snap.existingSelected.length)));
        summaryRows.push(kv(t("输出模式"), snap.overrideActive ? t("覆写配置 ([YAML] · 目标组 ") + snap.overrideGroupClean + ")" : t("完整配置")));
        summaryRows.push(kv(t("入口策略"), policySummaryText(snap)));
        summaryRows.push(kv(t("导出范围"), t("仅所选设备节点与所选已有节点")));
      }
      const summary = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, t("导出摘要"))),
        h("div", { class: "card-body stack" },
          h("div", { class: "kv-table" }, summaryRows),
          snap.warnings.length ? h("div", { class: "stack-sm" }, snap.warnings.map((w) => banner("warn", null, w))) : null,
          snap.problems.length ? h("div", { class: "stack-sm" }, snap.problems.map((p) => banner("danger", null, p))) : null,
          banner("danger", t("导出的文件包含明文代理密钥"), t("导出前会再次确认。导出内容只保存在当前页面内存与本机下载文件中；请勿上传到网盘、聊天工具或在线订阅转换服务。下载后建议执行 chmod 600 <文件>。")),
          button(sel.mode === "batch" ? t("批量导出明文配置…") : t("导出明文配置…"), "primary", openExportConfirm, { disabled: snap.problems.length > 0, icon: "export" }),
          snap.problems.length ? h("div", { class: "hint" }, t("请先解决上方红色提示后再导出。")) : null,
          h("div", { class: "hint" }, t("所有配置均在本机生成，不会上传到任何第三方订阅转换服务。"))));

      host.appendChild(h("div", { class: "export-layout" }, h("div", { class: "stack" }, card1, card2), summary));
    }

    function openExportConfirm() {
      const snap = makeSnapshot();
      if (snap.problems.length) { toast(snap.problems[0], "error"); paint(); return; }
      const isBatch = sel.mode === "batch";
      const rows = isBatch
        ? [
          kv(t("导出模式"), t("批量导出（写入同一文件）")),
          kv(t("设备"), snap.entries.map((e) => e.device.name).join(t("、")) || "—"),
          kv(t("格式"), exportFormatName(sel.format)),
          kv(t("节点数量"), String(snap.nodeCount)),
          kv(t("其中已有节点"), String(snap.existingSelected.length)),
          kv(t("输出模式"), snap.overrideActive ? t("覆写配置 ([YAML] · 目标组 ") + snap.overrideGroupClean + ")" : t("完整配置")),
          kv(t("入口策略"), policySummaryText(snap)),
        ]
        : [
          kv(t("设备"), snap.entries[0].device.name),
          kv(t("格式"), exportFormatName(sel.format)),
          kv(t("节点数量"), String(snap.nodeCount)),
          kv(t("其中已有节点"), String(snap.existingSelected.length)),
          kv(t("输出模式"), snap.overrideActive ? t("覆写配置 ([YAML] · 目标组 ") + snap.overrideGroupClean + ")" : t("完整配置")),
          kv(t("入口策略"), policySummaryText(snap)),
        ];
      confirmDialog({
        title: isBatch ? t("确认批量导出明文代理配置") : t("确认导出明文代理配置"),
        body: [
          banner("danger", t("即将生成包含明文密钥的配置文件"), t("配置包含服务器凭据、用户 PSK 或已有节点密码，可直接用于连接代理服务器。请确保当前屏幕与下载目录由你本人控制。")),
          h("div", { class: "kv-table" }, rows),
          snap.overrideActive ? banner("info", null, t("将输出 [YAML] 增量覆写配置，用于合并进已有 Mihomo 配置文件。")) : null,
        ],
        confirmLabel: isBatch ? t("确认并生成单文件") : t("确认并导出明文配置"),
        danger: true,
        requireText: "EXPORT",
        requireHint: isBatch ? t("输入 EXPORT 以确认批量导出明文秘密配置") : t("输入 EXPORT 以确认导出明文秘密配置"),
        onConfirm: async () => {
          const common = {
            entry_policy: snap.policyBody,
            existing_node_ids: snap.existingIds,
            output_override: snap.overrideActive,
            override_group: snap.overrideGroupClean,
            confirm: "EXPORT",
          };
          let res;
          if (isBatch) {
            res = await api("POST", "/api/exports/batch", Object.assign({
              format: sel.format,
              items: snap.items.map((it) => ({ device_id: it.device.id, server_ids: it.server_ids })),
            }, common));
          } else {
            res = await api("POST", "/api/exports", Object.assign({
              device_id: snap.items[0].device.id,
              format: sel.format,
              server_ids: snap.items[0].server_ids,
            }, common));
          }
          showExportResult(res);
          return res;
        },
      });
    }

    paint();
  }

  function showExportResult(res) {
    const area = h("textarea", { class: "code-area", readonly: true, spellcheck: false, "aria-label": t("导出的客户端配置") });
    area.value = res.content;
    const warnings = res.warnings || [];
    const copyBtn = button(t("复制内容"), "", async () => { const ok = await copyText(area.value); toast(ok ? t("已复制到剪贴板") : t("复制失败，请手动选择文本复制"), ok ? "info" : "error"); }, { icon: "copy" });
    const dlBtn = button(t("下载文件"), "primary", () => downloadText(res.filename, res.content, res.content_type), { icon: "export" });
    const closeBtn = button(t("关闭并清除"), "", () => modal.close());
    const modal = openModal({
      title: t("配置已生成"), subtitle: res.filename, size: "wide", dismissible: false,
      body: [
        warnings.length ? h("div", { class: "stack-sm" }, warnings.map((w) => banner("warn", null, bt(w)))) : null,
        banner("danger", t("此内容包含明文密钥"), t("仅保存在当前页面内存中；关闭此窗口后即从界面清除。请妥善保管下载后的文件（建议 chmod 600，覆写配置请合并到你的本地 Mihomo 配置文件），不要上传到第三方订阅转换服务。")),
        area,
      ],
      footer: [closeBtn, copyBtn, dlBtn],
      onClose: () => { area.value = ""; res.content = ""; },
    });
    downloadText(res.filename, res.content, res.content_type);
    toast(t("已生成 ") + res.filename + t("，并触发浏览器下载"), "info", 5000);
  }

  // ---------------------------------------------------------------------------
  // Tasks page
  // ---------------------------------------------------------------------------
  async function loadTasks(seq) {
    let data, serverRes, devRes;
    try { [data, serverRes, devRes] = await Promise.all([api("GET", "/api/tasks?limit=300"), api("GET", "/api/servers"), api("GET", "/api/devices")]); }
    catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const servers = serverRes.servers || [], devices = devRes.devices || [];
    const serverName = Object.fromEntries(servers.map((s) => [s.id, s.name]));
    const deviceName = Object.fromEntries(devices.map((d) => [d.id, d.name]));
    let tasks = data.tasks || [];
    const content = contentEl();
    const container = h("div", { class: "stack" });
    content.replaceChildren(container);

    function targetLabel(task) {
      const parts = [];
      if (task.server_id) parts.push(serverName[task.server_id] || (t("服务器 ") + shortId(task.server_id)));
      if (task.device_id) parts.push(deviceName[task.device_id] || (t("设备 ") + shortId(task.device_id)));
      if (!parts.length && task.credential_id) parts.push(t("凭据 ") + shortId(task.credential_id));
      return parts.join(" · ") || "—";
    }
    function paint() {
      clear(container);
      const filtered = tasks.filter((task) => state.taskFilter === "all" ? true : state.taskFilter === "active" ? (task.status === "running" || task.status === "queued") : task.status === state.taskFilter);
      const tabs = h("div", { class: "tabs" },
        [["all", t("全部")], ["active", t("进行中")], ["succeeded", t("成功")], ["failed", t("失败")]].map(([k, label]) =>
          h("button", { type: "button", class: "tab" + (state.taskFilter === k ? " active" : ""), onclick: () => { state.taskFilter = k; paint(); } }, label + t("（") + (k === "all" ? tasks.length : k === "active" ? tasks.filter((task) => task.status === "running" || task.status === "queued").length : tasks.filter((task) => task.status === k).length) + t("）"))));
      const head = h("div", { class: "row between wrap" },
        h("div", null, h("div", { class: "card-title" }, t("部署任务队列")), h("div", { class: "card-sub" }, t("并发上限 2；任务进度自动刷新。每次配置部署均经过验证，失败时自动回滚并记录原因"))),
        h("div", { class: "row wrap" }, data.active ? h("div", { class: "row small muted" }, spinner(), t("任务执行中")) : badge(t("队列空闲"), "muted"), tabs));
      if (!filtered.length) {
        container.appendChild(h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
          h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("tasks", 20)), h("div", { class: "empty-title" }, t("没有符合条件的任务")), h("div", { class: "empty-sub" }, t("安装 sing-box、授权设备、轮换密钥等操作都会生成可审计的部署任务。")))));
        return;
      }
      const rows = filtered.map((task) => h("tr", null,
        h("td", null, h("div", { class: "row" }, (task.status === "running" || task.status === "queued") ? spinner() : null, taskStatusBadge(task.status))),
        h("td", null, h("div", { class: "cell-title" }, bt(task.title) || "—"), h("div", { class: "cell-sub mono" }, TASK_TYPE_LABELS[task.type] ? taskTypeLabel(task.type) + " · " + task.type : task.type)),
        h("td", null, targetLabel(task)),
        h("td", { class: "small" }, task.status === "failed" ? h("div", { class: "error-text" }, bt(task.error) || t("任务失败"), task.rolled_back ? h("div", { class: "strong mt-1" }, t("远端配置已自动回滚（rolled_back）")) : null) : h("span", { class: "soft" }, bt(task.message) || "—")),
        h("td", { class: "nowrap small" }, fmtTime(task.created_at, true)),
        h("td", { class: "nowrap small" }, fmtDuration(task.started_at || task.created_at, task.finished_at)),
        h("td", null, button(t("详情"), "sm", () => showTaskDetail(task, targetLabel(task))))));
      container.appendChild(h("div", { class: "card" },
        h("div", { class: "card-head" }, head),
        h("div", { class: "table-wrap" }, h("table", { class: "data" },
          h("thead", null, h("tr", null, [t("状态"), t("任务"), t("对象"), t("进度 / 错误"), t("创建时间"), t("耗时"), ""].map((x) => h("th", null, x)))),
          h("tbody", null, rows)))));
      if (data.active) container.appendChild(h("div", { class: "small muted row" }, spinner(), t("检测到进行中的任务，列表将自动刷新…")));
    }
    paint();
    const tick = async () => {
      if (seq !== state.routeSeq || !state.shellActive) return;
      try {
        const d = await rawApi("GET", "/api/tasks?limit=300");
        tasks = d.tasks || []; data.active = d.active;
        if (seq !== state.routeSeq || !state.shellActive) return;
        paint();
        if (data.active) state.routeTimer = setTimeout(tick, 1500);
      } catch (e) {
        if (isSessionError(e)) { if (isSessionError(e)) enterLockedScreen(); return; }
        state.routeTimer = setTimeout(tick, 2500);
      }
    };
    if (data.active) state.routeTimer = setTimeout(tick, 1500);
  }
  function showTaskDetail(task, target) {
    let resultText = "—";
    if (task.result && Object.keys(task.result).length) {
      const localizedResult = localizeDeep(task.result);
      try { resultText = JSON.stringify(localizedResult, null, 2); } catch (e) { resultText = String(localizedResult); }
    }
    const body = h("div", { class: "stack" },
      h("div", { class: "kv-table" },
        kv(t("任务 ID"), h("span", { class: "mono break" }, task.id)),
        kv(t("类型"), h("span", { class: "mono" }, task.type)),
        kv(t("状态"), taskStatusBadge(task.status)),
        kv(t("对象"), target),
        kv(t("创建时间"), fmtTime(task.created_at, true)),
        kv(t("开始时间"), fmtTime(task.started_at, true)),
        kv(t("完成时间"), fmtTime(task.finished_at, true)),
        kv(t("耗时"), fmtDuration(task.started_at || task.created_at, task.finished_at)),
        kv(t("进度信息"), bt(task.message) || "—")),
      task.status === "failed" ? banner("danger", task.rolled_back ? t("任务失败 · 远端配置已自动回滚") : t("任务失败"), bt(task.error) || t("未知错误")) : null,
      h("div", { class: "field" }, h("label", null, t("结果（非敏感部署元数据）")), h("pre", { class: "secret-box" }, resultText)));
    const modal = openModal({ title: bt(task.title) || t("任务详情"), subtitle: taskTypeLabel(task.type) || task.type, size: "wide", body, footer: [button(t("关闭"), "primary", () => modal.close())] });
  }

  // ---------------------------------------------------------------------------
  // Audit page
  // ---------------------------------------------------------------------------
  async function loadAudit(seq) {
    let data;
    try { data = await api("GET", "/api/audit?limit=200"); } catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    state.auditEvents = data.events || [];
    state.auditHasMore = state.auditEvents.length >= 200;
    const content = contentEl();
    const rowsHost = h("tbody");
    const moreHost = h("div", { class: "card-body row center" });
    function paintRows() {
      clear(rowsHost); clear(moreHost);
      const text = state.auditText.trim().toLowerCase();
      const filtered = state.auditEvents.filter((ev) => {
        if (state.auditOutcome !== "all" && ev.outcome !== state.auditOutcome) return false;
        if (!text) return true;
        const details = JSON.stringify(ev.details || {});
        const localizedDetails = JSON.stringify(localizeDeep(ev.details || {}));
        return (ev.action + " " + ev.resource_type + " " + ev.resource_id + " " + details + " " + localizedDetails).toLowerCase().includes(text);
      });
      if (!filtered.length) {
        rowsHost.appendChild(h("tr", null, h("td", { colspan: "5" }, h("div", { class: "empty" }, h("div", { class: "empty-title" }, t("没有匹配的审计事件")), h("div", { class: "empty-sub" }, t("调整筛选条件或等待新的安全事件。"))))));
      } else {
        for (const ev of filtered) {
          const detail = fmtJSON(localizeDeep(ev.details || {}));
          const detailShort = detail.length > 260 ? detail.slice(0, 260) + "…" : detail;
          rowsHost.appendChild(h("tr", null,
            h("td", { class: "nowrap small" }, fmtTime(ev.ts ? new Date(ev.ts * 1000) : null, true)),
            h("td", null, h("span", { class: "mono small strong" }, ev.action)),
            h("td", null, h("div", { class: "small" }, ev.resource_type || "—"), h("div", { class: "cell-sub mono" }, ev.resource_id ? shortId(ev.resource_id) : "")),
            h("td", null, outcomeBadge(ev.outcome)),
            h("td", null, h("span", { class: "mono small break", title: detail }, detailShort))));
        }
      }
      if (state.auditHasMore) {
        const btn = button(t("加载更早的事件"), "", async () => {
          const last = state.auditEvents[state.auditEvents.length - 1];
          if (!last) return;
          setBusy(btn, true, t("加载中…"));
          try {
            const d = await api("GET", "/api/audit?limit=200&before_id=" + encodeURIComponent(String(last.id)));
            const evs = d.events || [];
            state.auditEvents = state.auditEvents.concat(evs); state.auditHasMore = evs.length >= 200; paintRows();
          } catch (e) { setBusy(btn, false); handleActionError(e); }
        });
        moreHost.appendChild(btn);
      } else if (state.auditEvents.length > 0) {
        moreHost.appendChild(h("span", { class: "small muted" }, t("已加载全部 ") + state.auditEvents.length + t(" 条审计事件")));
      }
    }
    const search = h("input", { class: "input search-input", type: "search", placeholder: t("筛选动作、资源或详情…"), value: state.auditText,
      oninput: (e) => { state.auditText = e.target.value; paintRows(); } });
    const tabs = h("div", { class: "tabs" }, [["all", t("全部")], ["success", t("成功")], ["failure", t("失败")], ["denied", t("拒绝")]].map(([k, label]) =>
      h("button", { type: "button", class: "tab" + (state.auditOutcome === k ? " active" : ""), onclick: (e) => { state.auditOutcome = k; tabs.querySelectorAll(".tab").forEach((b) => b.classList.remove("active")); e.currentTarget.classList.add("active"); paintRows(); } }, label)));
    content.replaceChildren(h("div", { class: "card" },
      h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, t("审计日志")), h("div", { class: "card-sub" }, t("只追加写入 SQLite；不记录密码、PSK、SSH 私钥、恢复码或 Cookie。最新事件在前"))),
        h("div", { class: "row wrap" }, tabs, search)),
      h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, [t("时间"), t("动作"), t("资源"), t("结果"), t("详情（自动脱敏）")].map((x) => h("th", null, x)))), rowsHost)),
      moreHost));
    paintRows();
    // Reflect updated search/filter state in the input/tabs after paint.
    search.value = state.auditText;
  }

  // ---------------------------------------------------------------------------
  // Security settings
  // ---------------------------------------------------------------------------
  async function loadSecurity(seq) {
    let slotsRes, capsRes, settingsRes;
    try { [slotsRes, capsRes, settingsRes] = await Promise.all([api("GET", "/api/vault/slots"), api("GET", "/api/vault/capabilities"), api("GET", "/api/settings/security")]); }
    catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const slots = slotsRes.slots || [], caps = capsRes.capabilities || [], settings = settingsRes || {};
    state.autoLockSeconds = settings.auto_lock_seconds || state.autoLockSeconds; updateVaultPill();
    const content = contentEl();

    // Auto-lock form
    const autoSel = h("select", { class: "select" });
    const preset = [{ v: 300, l: t("5 分钟") }, { v: 900, l: t("15 分钟（默认）") }, { v: 1800, l: t("30 分钟") }, { v: 3600, l: t("1 小时") }, { v: 14400, l: t("4 小时") }];
    const current = state.autoLockSeconds;
    if (!preset.some((p) => p.v === current) && current >= 60) preset.push({ v: current, l: autoLockText(current) + t("（当前）") });
    preset.forEach((p) => autoSel.appendChild(h("option", { value: String(p.v), selected: p.v === current }, p.l)));
    const autoBtn = button(t("保存自动锁定时间"), "primary", async () => {
      setBusy(autoBtn, true, t("保存中…"));
      try { const res = await api("PUT", "/api/settings/security", { auto_lock_seconds: parseInt(autoSel.value, 10) }); state.autoLockSeconds = res.auto_lock_seconds; updateVaultPill(); toast(t("自动锁定时间已更新为 ") + autoLockText(res.auto_lock_seconds)); setBusy(autoBtn, false); }
      catch (e) { setBusy(autoBtn, false); handleActionError(e); }
    });
    const v1Slots = slots.filter((s) => s.kind === "password");
    const vaultCard = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, t("Vault 与自动锁定"))),
      h("div", { class: "card-body stack" },
        h("div", { class: "kv-table" },
          kv(t("Vault 状态"), badge(t("已解锁"), "success")),
          kv(t("存储格式"), "Envelope Encryption · v" + (state.status ? state.status.vault_format_version : 1)),
          kv(t("主密钥"), t("随机 256-bit，仅存于本进程内存；锁定后擦除（Go GC 下为尽力而为）")),
          kv(t("密码 KDF"), v1Slots.length && v1Slots[0].kdf ? v1Slots[0].kdf : t("Argon2id（参数随槽位记录）")),
          kv(t("记录加密"), t("XChaCha20-Poly1305 · 每次加密使用新鲜 192-bit nonce · AAD 绑定版本/类型/ID"))),
        h("div", { class: "inline-form" }, h("div", { class: "field" }, h("label", null, t("空闲自动锁定")), autoSel), autoBtn),
        h("div", { class: "hint" }, t("自动锁定由后台定时器执行；有部署任务运行时不会触发。锁定会清除主密钥、注销全部会话，但不会停止远程 sing-box 服务。"))));

    // Change password form
    const curPw = h("input", { class: "input", type: "password", autocomplete: "current-password", placeholder: t("当前 Vault 密码") });
    const newPw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: t("至少 12 个字符") });
    const cfPw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: t("再次输入新密码") });
    const pwErr = errorBox();
    const pwBtn = button(t("修改密码并轮换会话"), "primary", async () => {
      hideError(pwErr);
      if (Array.from(newPw.value).length < 12) { showError(pwErr, t("新密码至少需要 12 个字符。")); return; }
      if (newPw.value !== cfPw.value) { showError(pwErr, t("两次输入的新密码不一致。")); return; }
      setBusy(pwBtn, true, t("正在重新包装 Master Key…"));
      try {
        await api("POST", "/api/vault/change-password", { current_password: curPw.value, new_password: newPw.value, confirm_password: cfPw.value });
        curPw.value = newPw.value = cfPw.value = "";
        setBusy(pwBtn, false); toast(t("密码已修改；仅重新包装 Master Key，业务记录密文未变，其他会话已失效"));
      } catch (e) { setBusy(pwBtn, false); handleActionError(e, pwErr); }
    });
    const pwCard = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, t("修改 Vault 密码"))),
      h("div", { class: "card-body stack" },
        banner("info", t("只重新包装 Master Key"), t("修改密码会用 Argon2id 和新盐派生新 KEK 重新包装同一个随机 Master Key，不重新加密任何业务记录；完成后当前会话自动轮换，其他会话全部失效。")),
        h("div", { class: "field" }, h("label", null, t("当前密码")), curPw),
        h("div", { class: "form-grid" }, h("div", { class: "field" }, h("label", null, t("新密码")), newPw), h("div", { class: "field" }, h("label", null, t("确认新密码")), cfPw)),
        pwErr, h("div", { class: "form-actions" }, pwBtn)));

    // Unlock methods list
    const removeSlot = (slot) => confirmDialog({
      title: t("删除解锁方式：") + slotKindLabel(slot.kind) + " · " + (slot.label ? bt(slot.label) : slotKindLabel(slot.kind)),
      body: [h("p", null, t("删除后该解锁方式将无法再用于解锁 Vault。若它是最后一个有效槽位，RelayCat 会拒绝删除以防止 Vault 永久丢失。"))],
      confirmLabel: t("删除解锁方式"), danger: true, requireText: "REMOVE", requireHint: t("输入 REMOVE 以确认删除"),
      onConfirm: async () => { await api("DELETE", "/api/vault/slots/" + encodeURIComponent(slot.id)); },
      onSuccess: () => { toast(t("解锁方式已删除")); loadRouteFromHash(true); },
    });
    const slotRows = slots.map((slot) => h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
      h("div", { class: "grow" },
        h("div", { class: "row wrap" }, badge(slotKindLabel(slot.kind), slot.kind === "password" ? "success" : slot.kind === "recovery" ? "info" : "warn", true), h("span", { class: "strong" }, slot.label ? bt(slot.label) : slotKindLabel(slot.kind))),
        h("div", { class: "small muted mt-1" }, t("槽位 ID ") + slot.id + t(" · 创建 ") + fmtTime(slot.created_at ? new Date(slot.created_at * 1000) : null) + t(" · 最近使用 ") + fmtTime(slot.last_used_at ? new Date(slot.last_used_at * 1000) : null)),
        slot.kdf ? h("div", { class: "small muted" }, slot.kdf) : null),
      slot.kind === "password" ? h("span", { class: "small muted" }, t("通过「修改密码」轮换")) : button(t("删除"), "sm danger", () => removeSlot(slot), { icon: "trash", iconSize: 14 }))));
    const slotsCard = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, t("已注册的解锁方式")), h("div", { class: "card-sub" }, slots.length + t(" 个 Key Slot · 可随时添加、撤销和替换；禁止删除最后一个有效槽位")))),
      h("div", { class: "card-body stack-sm" }, slotRows));

    // Capability map & add methods
    const capByKind = Object.fromEntries(caps.map((c) => [c.kind, c]));
    function addSlotButton(kind, defaultLabel, needsTouch) {
      const cap = capByKind[kind] || { available: false, reason: t("当前构建未报告此能力") };
      const displayDefault = t(defaultLabel);
      const labelInput = h("input", { class: "input", type: "text", value: displayDefault, maxlength: 128, disabled: !cap.available });
      const btn = button(t("注册 ") + capName(kind) + t(" 槽位"), "primary", async () => {
        setBusy(btn, true, needsTouch ? t("请触摸 YubiKey…") : t("正在执行硬件操作…"));
        const entered = labelInput.value.trim();
        const label = entered && entered !== displayDefault ? entered : defaultLabel;
        try {
          const res = await api("POST", "/api/vault/slots", { kind, label }, {});
          toast(bt(res.notice) || (capName(kind) + t(" 槽位已注册")));
          loadRouteFromHash(true);
        } catch (e) { setBusy(btn, false); handleActionError(e); }
      }, { disabled: !cap.available });
      const panel = h("div", { class: "card" }, h("div", { class: "card-body stack-sm" },
        h("div", { class: "row between" }, h("div", { class: "strong" }, capName(kind)), badge(cap.available ? t("运行时可用") : t("不可用"), cap.available ? "success" : "muted")),
        cap.available ? banner("success", null, cap.detail ? bt(cap.detail) : t("硬件能力可用")) : banner("warn", t("不支持或不可用"), cap.reason ? bt(cap.reason) : t("当前平台不支持此解锁方式")),
        kind === "yubikey" ? h("div", { class: "hint" }, t("使用前请自行在 YubiKey OTP 槽位 2 配置 HMAC-SHA1 challenge-response（例如 ykman otp chalresp --generate --touch 2）。RelayCat 不会写入或修改你的 YubiKey 配置；注册与解锁需要插入同一支 YubiKey 并触摸。")) : null,
        kind === "secure_enclave" ? h("div", { class: "hint" }, t("使用 Secure Enclave 生成不可导出的 P-256 密钥，以 ECDH + HKDF-SHA256 包装主密钥；每次解锁需要通过 Touch ID 或系统登录密码确认（UserPresence）。不需要也不依赖服务器的 ECDSA P-521 SSH 私钥；密钥令牌绑定当前 Mac，无法迁移。")) : null,
        h("div", { class: "inline-form" }, h("div", { class: "field" }, h("label", null, t("槽位标签")), labelInput), btn)));
      return panel;
    }
    const recBtn = button(t("生成恢复码"), "primary", () => {
      const errBox = errorBox();
      confirmDialog({
        title: t("生成一次性恢复码"), body: [h("p", null, t("恢复码是一个随机 256-bit 密钥，可离线保存并直接解锁 Vault。它只会在生成后显示一次，RelayCat 不会保存明文恢复码。")), errBox],
        confirmLabel: t("生成恢复码"),
        onConfirm: async () => {
          const res = await api("POST", "/api/vault/slots", { kind: "recovery", label: "离线恢复码" });
          showOneTimeSecret(res); loadRouteFromHash(true); return res;
        },
      });
    });
    const recoveryPanel = h("div", { class: "card" }, h("div", { class: "card-body stack-sm" },
      h("div", { class: "row between" }, h("div", { class: "strong" }, t("恢复码")), badge(t("可选"), "info")),
      h("div", { class: "hint" }, t("适合离线保存的应急解锁方式。生成后只显示一次；可随时像其他槽位一样撤销。")), h("div", { class: "row" }, recBtn)));
    const addCard = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, t("添加解锁方式")), h("div", { class: "card-sub" }, t("硬件解锁必须真正执行硬件保护的密码学操作；运行时能力检测会如实显示不可用原因")))),
      h("div", { class: "card-body stack" }, h("div", { class: "grid grid-2" }, addSlotButton("yubikey", "YubiKey 5", true), addSlotButton("secure_enclave", "内置 Secure Enclave", false)), recoveryPanel));

    const lockCard = h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
      h("div", null, h("div", { class: "card-title" }, t("手动锁定")), h("div", { class: "card-sub" }, t("立即清除内存主密钥并注销所有 Dashboard 会话；远程 sing-box 服务继续独立运行。"))),
      button(t("锁定 Vault"), "danger", lockVaultAction, { icon: "lock" })));

    content.replaceChildren(h("div", { class: "grid grid-2" }, vaultCard, pwCard), slotsCard, addCard, lockCard);
  }

  function showOneTimeSecret(res) {
    const code = res.one_time_secret || "";
    const box = h("div", { class: "secret-box" }, code);
    const copyBtn = button(t("复制恢复码"), "", async () => { const ok = await copyText(code); toast(ok ? t("恢复码已复制") : t("复制失败，请手动选择复制"), ok ? "info" : "error"); }, { icon: "copy" });
    let saved = false;
    const closeBtn = button(t("我已离线保存"), "primary", () => { saved = true; modal.close(); });
    closeBtn.disabled = true;
    const cb = h("input", { type: "checkbox", onchange: (e) => { closeBtn.disabled = !e.target.checked; } });
    const modal = openModal({
      title: t("一次性恢复码"), subtitle: res.slot && res.slot.label ? bt(res.slot.label) : t("离线恢复码"), dismissible: false, size: "wide",
      body: [
        banner("danger", t("只显示这一次"), t("关闭此窗口后将无法再次查看此恢复码。任何获得它的人都可以解锁你的 Vault，请离线妥善保存（例如密码管理器或离线纸质备份），不要截图上传或发送到聊天工具。")),
        box,
        h("label", { class: "check" }, cb, h("span", null, t("我已将恢复码保存在安全位置"))),
      ],
      footer: [copyBtn, closeBtn],
      onClose: () => { if (!saved) box.textContent = ""; },
    });
  }

  // ---------------------------------------------------------------------------
  // Start
  // ---------------------------------------------------------------------------
  applyDocumentLanguage();
  boot();
})();
