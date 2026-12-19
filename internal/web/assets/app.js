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
      btn.appendChild(h("span", null, busyLabel || "处理中…"));
    } else {
      btn.disabled = false;
      clear(btn);
      btn.appendChild(h("span", null, btn.dataset.orig || "提交"));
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
    return d.toLocaleString("zh-CN", opts);
  }
  function fmtDuration(start, end) {
    if (!start) return "—";
    const a = new Date(start).getTime();
    const b = end ? new Date(end).getTime() : Date.now();
    if (isNaN(a) || isNaN(b) || b < a) return "—";
    const sec = Math.round((b - a) / 100) / 10;
    if (sec < 60) return sec.toFixed(1) + " 秒";
    return Math.floor(sec / 60) + " 分 " + Math.round(sec % 60) + " 秒";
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
  function serverStatusBadge(st) {
    const map = {
      bootstrapping: ["引导中", "info"], bootstrapped: ["待安装 sing-box", "warn"], installing: ["部署中", "info"],
      ready: ["运行就绪", "success"], error: ["异常", "danger"],
    };
    const [label, tone] = map[st] || [st || "未知", "muted"];
    return badge(label, tone);
  }
  function serviceBadge(st) {
    if (st === "active") return badge("active", "success");
    if (st === "inactive") return badge("inactive", "muted");
    if (!st) return badge("未知", "muted");
    return badge(st, "warn");
  }
  function deviceBadge(st) {
    const map = { active: ["启用", "success"], disabled: ["已停用", "warn"], revoked: ["已撤销", "danger"] };
    const [label, tone] = map[st] || [st, "muted"];
    return badge(label, tone);
  }
  function effectiveBadge(st) {
    const map = { active: ["生效中", "success"], disabled: ["设备已停用", "warn"], pending: ["部署中", "info"], revoked: ["已撤销", "danger"] };
    const [label, tone] = map[st] || [st, "muted"];
    return badge(label, tone);
  }
  function taskStatusBadge(st) {
    const map = { queued: ["排队中", "muted"], running: ["执行中", "info"], succeeded: ["成功", "success"], failed: ["失败", "danger"] };
    const [label, tone] = map[st] || [st, "muted"];
    return badge(label, tone);
  }
  function outcomeBadge(outcome) {
    if (outcome === "success") return badge("成功", "success");
    if (outcome === "failure") return badge("失败", "danger");
    if (outcome === "denied") return badge("拒绝", "warn");
    return badge(outcome || "—", "muted");
  }
  function slotKindLabel(kind) {
    return { password: "密码", yubikey: "YubiKey", secure_enclave: "Secure Enclave", recovery: "恢复码" }[kind] || kind;
  }
  function capName(kind) { return { password: "密码", yubikey: "YubiKey", secure_enclave: "Secure Enclave", recovery: "恢复码" }[kind] || kind; }

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------
  class ApiError extends Error {
    constructor(status, code, message) {
      super(message || "请求失败");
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
      throw new ApiError(0, "network_error", "无法连接到本地 RelayCat 服务，请确认 relaycat serve 仍在运行");
    }
    const text = await res.text();
    let data = null;
    if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }
    if (!res.ok) {
      const err = (data && data.error) || {};
      throw new ApiError(res.status, err.code || "request_failed", err.message || ("请求失败（HTTP " + res.status + "）"));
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
    if (errBox) showError(errBox, e.message || "操作失败");
    else toast(e.message || "操作失败", "error");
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
    const t = h("div", { class: "toast " + (tone === "error" ? "error" : tone === "warn" ? "warn" : "") },
      h("div", { class: "toast-text" }, message),
      h("button", { class: "icon-btn", type: "button", "aria-label": "关闭通知", onclick: () => t.remove() }, "×"));
    ensureToastWrap().appendChild(t);
    setTimeout(() => { if (t.isConnected) t.remove(); }, timeout);
  }
  function openModal(opts) {
    const { title, subtitle, body = [], footer = null, size = "", dismissible = true, onClose = null } = opts;
    const dlg = h("dialog", { class: "modal" + (size ? " " + size : "") });
    const bodyEl = h("div", { class: "modal-body" });
    appendChildren(bodyEl, Array.isArray(body) ? body : [body]);
    const closeBtn = h("button", { class: "modal-close", type: "button", "aria-label": "关闭", onclick: () => close() }, "×");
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
    const { title, subtitle, body = [], confirmLabel = "确认", danger = false, requireText = null, requireHint = null, onConfirm, onSuccess = null } = opts;
    let inputEl = null, errBox = null, confirmBtn = null, cancelBtn = null;
    const dlgRef = {};
    const content = Array.isArray(body) ? body.slice() : [body];
    if (requireText !== null) {
      inputEl = h("input", { class: "input mono", type: "text", autocomplete: "off", spellcheck: false, placeholder: requireText });
      content.push(h("div", { class: "field" },
        h("label", null, requireHint || ("请输入 " + requireText + " 以确认此操作")),
        inputEl,
        h("div", { class: "hint" }, "需要准确输入 " + requireText + "。")));
    }
    errBox = errorBox();
    content.push(errBox);
    confirmBtn = button(confirmLabel, danger ? "danger-solid" : "primary", submit);
    confirmBtn.disabled = requireText !== null;
    cancelBtn = button("取消", "", () => dlgRef.modal && dlgRef.modal.close());
    async function submit() {
      if (inputEl && inputEl.value.trim() !== requireText) {
        showError(errBox, "确认文本不匹配，请输入 " + requireText);
        return;
      }
      hideError(errBox);
      confirmBtn.disabled = true; cancelBtn.disabled = true;
      const orig = confirmBtn.textContent; clear(confirmBtn); confirmBtn.appendChild(spinner(true)); confirmBtn.appendChild(h("span", null, "处理中…"));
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
    const titleEl = h("div", { class: "task-dock-title" }, task.title || "部署任务");
    const msgEl = h("div", { class: "task-dock-msg" }, "任务已排队…");
    const spinEl = spinner();
    const iconSlot = h("div", { class: "task-dock-icon" }, spinEl);
    const closeBtn = h("button", { class: "btn sm", type: "button", onclick: () => dock.remove() }, "关闭");
    closeBtn.hidden = true;
    const viewBtn = h("button", { class: "btn sm", type: "button", onclick: () => { location.hash = "#/tasks"; } }, "查看任务");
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
        const t = data.task;
        if (!t) { finish({ status: "failed", error: "任务记录不存在", title: task.title }); return; }
        msgEl.textContent = t.error ? t.error : (t.message || "执行中…");
        if (t.status === "succeeded" || t.status === "failed") { finish(t); return; }
        setTimeout(poll, 1000);
      } catch (e) {
        if (e.status === 401 || e.status === 423) { if (epoch === state.lockEpoch) enterLockedScreen(); return; }
        msgEl.textContent = "正在重试获取任务状态…";
        setTimeout(poll, 1800);
      }
    };
    const finish = (t) => {
      state.activeTasks.delete(task.id); updateTaskNavBadge();
      clear(iconSlot);
      const ok = t.status === "succeeded";
      iconSlot.appendChild(h("span", { style: null, class: "cap-dot " + (ok ? "on" : "off") }));
      dock.classList.add(ok ? "ok" : "err");
      msgEl.textContent = ok ? (t.message || "已完成") : (t.error || t.message || "任务失败");
      closeBtn.hidden = false;
      viewBtn.remove();
      if (ok) {
        toast("任务完成：" + (task.title || ""), "info", 4200);
      } else {
        const rb = t.rolled_back ? "（远端配置已自动回滚）" : "";
        toast("任务失败：" + (task.title || "") + rb, "error", 7500);
      }
      const seq = state.routeSeq;
      if (state.shellActive && epoch === state.lockEpoch) {
        // Refresh the current page once the task settles.
        if (seq === state.routeSeq) loadRouteFromHash(true);
      }
      if (opts.onFinish) { try { opts.onFinish(t); } catch (e) { /* ignore */ } }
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
        h("h1", null, "你的代理服务器，", h("br"), "由你在本机掌控。"),
        h("p", null, "RelayCat 是一个面向个人与小团队的开源中心化代理服务器管理工具，使用 Shadowsocks 2022 与 sing-box。")),
      h("div", { class: "hero-points" }, HERO_POINTS.map((p) => h("div", { class: "hero-point" }, h("span", { class: "dot" }), h("span", null, p)))));
    const side = h("div", { class: "lock-side" }, sideContent);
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
    const pw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: "至少 12 个字符", maxlength: 256 });
    const confirm = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: "再次输入密码", maxlength: 256 });
    const seCap = capByKind.secure_enclave || { available: false, reason: "当前构建未报告 Secure Enclave 能力" };
    const ykCap = capByKind.yubikey || { available: false, reason: "当前构建未报告 YubiKey 能力" };
    const seCheck = h("input", { type: "checkbox", checked: !!seCap.available, disabled: !seCap.available });
    const ykCheck = h("input", { type: "checkbox", disabled: !ykCap.available });
    const hwOption = (kind, cap, check, title, availableText, unavailableText) => h("div", { class: "cap-item" },
      h("span", { class: "cap-dot " + (cap.available ? "on" : "off") }),
      h("div", { class: "grow" },
        h("label", { class: "check" }, check, h("span", { class: "strong" }, title)),
        h("div", { class: "cap-reason" }, cap.available ? availableText : (unavailableText + "：" + (cap.reason || "当前环境不可用")))));
    const hwBox = h("div", { class: "stack-sm" },
      h("div", { class: "strong small" }, "同时注册硬件解锁方式（推荐）"),
      h("div", { class: "hint" }, "RelayCat 会先创建密码槽位作为应急后备，并在同一次初始化中把同一个 Master Key 用硬件密钥包装。之后可在「安全设置」中删除密码槽位，只保留硬件解锁。"),
      hwOption("secure_enclave", seCap, seCheck, "Secure Enclave（本机 Mac 硬件密钥 + Touch ID / 系统密码）", "使用 Secure Enclave 内不可导出的 P-256 密钥；每次解锁都需要 Touch ID 或系统登录密码确认（UserPresence），仅绑定本机。", "不可用"),
      hwOption("yubikey", ykCap, ykCheck, "YubiKey（OTP 槽位 2 的 HMAC-SHA1 challenge-response）", "提交后请在提示时触摸 YubiKey。RelayCat 不会写入或修改 YubiKey 配置。", "不可用"));
    const submitBtn = button("创建本地 Vault 并解锁", "primary btn-block", submit);
    async function submit(e) {
      if (e) e.preventDefault();
      hideError(errBox);
      const p = pw.value, c = confirm.value;
      if (Array.from(p).length < 12) { showError(errBox, "Vault 密码至少需要 12 个字符。建议使用较长的口令短语。"); return; }
      if (p !== c) { showError(errBox, "两次输入的密码不一致。"); return; }
      const wantSE = seCheck.checked && seCap.available;
      const wantYK = ykCheck.checked && ykCap.available;
      const busyText = wantYK ? "正在创建 Vault 并注册硬件解锁（请在提示时触摸 YubiKey）…" : "正在标定 Argon2id 并创建 Vault…";
      setBusy(submitBtn, true, busyText);
      try {
        const data = await rawApi("POST", "/api/vault/setup", { password: p, confirm: c, register_secure_enclave: wantSE, register_yubikey: wantYK });
        state.csrf = data.csrf_token; state.autoLockSeconds = data.auto_lock_seconds || 900; state.appVersion = data.app_version || "dev";
        pw.value = ""; confirm.value = "";
        await enterShell();
        const added = (data.hardware_slots || []).map((x) => x.name || slotKindLabel(x.kind));
        if (added.length) toast("已同时注册硬件解锁方式：" + added.join("、") + "。下次锁定后可直接用硬件解锁。", "info", 7000);
        for (const w of (data.hardware_warnings || [])) toast(w, "warn", 9000);
      } catch (err) {
        setBusy(submitBtn, false);
        showError(errBox, err.message || "初始化失败");
      }
    }
    const form = h("form", { class: "stack", onsubmit: submit },
      h("div", { class: "field" }, h("label", null, "Vault 应急密码（至少 12 个字符）"), pw,
        h("div", { class: "hint" }, "密码只用于派生 KEK 以包装随机 Master Key；不会离开本机，也不会上传或写入日志。即使主要使用硬件解锁，也建议先设置密码，成功注册硬件后再在安全设置中决定是否移除密码槽位。")),
      h("div", { class: "field" }, h("label", null, "确认密码"), confirm),
      hwBox,
      errBox,
      submitBtn,
      h("div", { class: "hint" }, "遗失所有解锁方式将无法恢复 Vault。硬件注册失败不会影响密码解锁，可稍后在「安全设置」中重试。"));
    const side = [
      h("div", null, h("div", { class: "brand lock-brand-mobile" }, h("div", { class: "brand-mark" }), h("div", null, h("div", { class: "brand-name" }, "RelayCat")))),
      h("h2", null, "初始化本地 Vault"),
      h("p", { class: "lead" }, "这是首次启动。RelayCat 会在本机 SQLite 中创建一个使用 Envelope Encryption 的加密 Vault；可同时注册 Secure Enclave / YubiKey 硬件解锁。"),
      form,
      h("div", { class: "lock-foot" }, "所有数据保存在本机。没有云端账户、没有遥测。"),
    ];
    appEl.replaceChildren(lockLayout(side));
    setTimeout(() => pw.focus(), 30);
  }

  async function renderLock() {
    let methods;
    try {
      methods = await rawApi("GET", "/api/vault/unlock-methods");
    } catch (e) {
      appEl.replaceChildren(h("div", { class: "center-screen" }, h("div", { class: "boot-text" }, "无法读取 Vault 状态：" + e.message),
        button("重试", "primary", () => enterLockedScreen())));
      return;
    }
    if (!methods.initialized) { renderSetup(methods); return; }
    state.pinnedVersion = (state.status && state.status.singbox_pinned_version) || state.pinnedVersion;
    const slots = (methods.slots || []).filter((s) => s.kind !== "password");
    const caps = methods.capabilities || [];
    const hasPassword = (methods.slots || []).some((s) => s.kind === "password");
    const errBox = errorBox();
    const pw = h("input", { class: "input", type: "password", autocomplete: "current-password", placeholder: "输入 Vault 密码", maxlength: 256 });
    const submitBtn = button("解锁 Vault", "primary btn-block", submitPassword);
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
      if (btn) { clear(btn); btn.appendChild(spinner()); btn.appendChild(h("span", null, busyText || "正在解锁…")); }
      try {
        const data = await rawApi("POST", "/api/vault/unlock", payload);
        state.csrf = data.csrf_token; state.autoLockSeconds = data.auto_lock_seconds || 900; state.appVersion = data.app_version || state.appVersion;
        pw.value = "";
        await enterShell();
      } catch (err) {
        setAllBusy(false);
        if (btn) { clear(btn); btn.textContent = orig; }
        showError(errBox, err.message || "解锁失败");
      }
    }
    async function submitPassword(e) {
      if (e) e.preventDefault();
      if (!pw.value) { showError(errBox, "请输入 Vault 密码。"); return; }
      const payload = { method: "password", password: pw.value };
      pw.value = "";
      await doUnlock(payload, "正在派生密钥并解锁…", submitBtn);
    }
    if (pw) pw.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submitPassword(); } });

    function promptRecovery(slot, btn) {
      const input = h("input", { class: "input mono", type: "text", autocomplete: "off", spellcheck: false, placeholder: "RC1-XXXX-XXXX-…" });
      const modalErr = errorBox();
      const goBtn = button("解锁", "primary", async () => {
        if (!input.value.trim()) { showError(modalErr, "请输入恢复码。"); return; }
        const orig = goBtn.textContent; goBtn.disabled = true; clear(goBtn); goBtn.appendChild(spinner(true)); goBtn.appendChild(h("span", null, "正在解锁…"));
        try {
          const data = await rawApi("POST", "/api/vault/unlock", { method: "slot", slot_id: slot.id, secret: input.value.trim() });
          modal.close();
          state.csrf = data.csrf_token; state.autoLockSeconds = data.auto_lock_seconds || 900; state.appVersion = data.app_version || state.appVersion;
          await enterShell();
        } catch (err) {
          goBtn.disabled = false; clear(goBtn); goBtn.appendChild(h("span", null, orig || "解锁"));
          showError(modalErr, err.message || "恢复码无效");
        }
      });
      input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); goBtn.click(); } });
      const modal = openModal({ title: "使用恢复码解锁", subtitle: slot.label || "恢复码", body: [
        h("div", { class: "hint" }, "输入注册该槽位时保存的 256-bit 恢复码（RC1-…）。恢复码区分大小写不敏感，可包含连字符。"), input, modalErr],
        footer: [button("取消", "", () => modal.close()), goBtn] });
      setTimeout(() => input.focus(), 30);
    }

    const slotButtons = slots.map((slot) => {
      const label = slot.kind === "secure_enclave" ? "使用 Secure Enclave 解锁" : slot.kind === "yubikey" ? "使用 YubiKey 解锁（需触摸）" : "使用恢复码解锁";
      const b = h("button", { class: "btn", type: "button", "data-slot-unlock": "1", onclick: () => {
        if (slot.kind === "recovery") { promptRecovery(slot, b); return; }
        if (slot.kind === "yubikey") doUnlock({ method: "slot", slot_id: slot.id }, "请触摸 YubiKey…", b);
        else doUnlock({ method: "slot", slot_id: slot.id }, "请在 Touch ID 或系统密码提示中确认…", b);
      } }, icon(slot.kind === "secure_enclave" ? "shield" : slot.kind === "yubikey" ? "key" : "lock", 15), h("span", null, label + " · " + (slot.label || slotKindLabel(slot.kind))));
      return b;
    });

    const hardwareCaps = caps.filter((c) => c.kind === "yubikey" || c.kind === "secure_enclave");
    const capNodes = hardwareCaps.map((c) => h("div", { class: "cap-item" },
      h("span", { class: "cap-dot " + (c.available ? "on" : "off") }),
      h("div", null, h("div", { class: "cap-name" }, capName(c.kind) + " · " + (c.available ? "可用" : "不可用")),
        h("div", { class: "cap-reason" }, c.available ? (c.detail || "") : (c.reason || "当前环境不支持")))));

    const form = h("form", { class: "stack", onsubmit: submitPassword },
      hasPassword ? [
        h("div", { class: "field" }, h("label", null, "Vault 密码"), pw),
        submitBtn,
      ] : banner("warn", "未注册密码解锁方式", "请使用下方已注册的硬件或恢复码解锁方式。"),
      errBox,
      slotButtons.length ? [h("div", { class: "divider" }, "已注册的其他解锁方式"), h("div", { class: "stack-sm" }, slotButtons)] : null,
      capNodes.length ? [h("div", { class: "divider" }, "硬件解锁能力检测"), h("div", { class: "cap-list" }, capNodes)] : null);
    const side = [
      h("div", { class: "brand lock-brand-mobile" }, h("div", { class: "brand-mark" }), h("div", null, h("div", { class: "brand-name" }, "RelayCat"))),
      h("h2", null, "解锁 Vault"),
      h("p", { class: "lead" }, "Vault 当前处于锁定状态。解锁前，所有服务器、设备、密钥与配置导出 API 均会拒绝访问。"),
      form,
      h("div", { class: "lock-foot" }, "Alt+Tab 离开后，空闲超时会自动锁定并清除内存中的主密钥与所有 Dashboard 会话。"),
    ];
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
        h("div", { class: "boot-text" }, "无法启动 RelayCat Dashboard：" + (e.message || "未知错误")),
        button("重试", "primary", () => boot())));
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

  async function enterShell() {
    state.lockEpoch++;
    state.shellActive = true;
    appEl.replaceChildren();
    const navEl = h("nav", { class: "nav", "aria-label": "主导航" });
    for (const item of NAV) {
      if (item.group) { navEl.appendChild(h("div", { class: "nav-label" }, item.group)); continue; }
      const a = h("a", { class: "nav-item", href: "#/" + item.id, "data-nav": item.id }, icon(item.icon, 17), h("span", null, item.label));
      if (item.id === "tasks") a.appendChild(h("span", { class: "nav-badge", id: "nav-tasks-badge", hidden: true }));
      navEl.appendChild(a);
    }
    const sidebar = h("aside", { class: "sidebar" },
      h("div", { class: "sidebar-head" }, h("div", { class: "brand-mark" }), h("div", null, h("div", { class: "brand-name" }, "RelayCat"), h("div", { class: "brand-sub" }, "Local-first proxy manager"))),
      navEl,
      h("div", { class: "sidebar-foot" },
        h("div", { class: "vault-pill" }, h("span", { class: "cap-dot on" }), h("span", null, "Vault 已解锁 · 自动锁定 " + autoLockText(state.autoLockSeconds))),
        button("锁定 Vault", "sm sidebar-lock", lockVaultAction, { icon: "lock", iconSize: 14 }),
        h("div", { class: "sidebar-version" }, "v" + state.appVersion + " · sing-box " + state.pinnedVersion)));
    const topTitle = h("h1", { id: "topbar-title" }, "概览");
    const topSub = h("p", { id: "topbar-sub" }, "");
    const topbar = h("header", { class: "topbar" },
      h("div", { class: "topbar-title" }, topTitle, topSub),
      h("div", { class: "topbar-actions" }, button("刷新", "", () => loadRouteFromHash(true), { icon: "refresh", iconSize: 15 })));
    const content = h("main", { class: "content", id: "content" });
    const main = h("div", { class: "main" }, topbar, content);
    appEl.appendChild(h("div", { class: "shell" }, sidebar, main));
    updateVaultPill();
    if (!location.hash || location.hash === "#" || location.hash === "#/") {
      history.replaceState(null, "", "#/overview");
    }
    await loadRouteFromHash();
  }
  function autoLockText(sec) {
    if (sec % 3600 === 0) return (sec / 3600) + " 小时";
    if (sec % 60 === 0) return (sec / 60) + " 分钟";
    return sec + " 秒";
  }
  function updateVaultPill() {
    const pill = document.querySelector(".vault-pill span:last-child");
    if (pill) pill.textContent = "Vault 已解锁 · 自动锁定 " + autoLockText(state.autoLockSeconds);
  }
  function setTopbar(title, sub) {
    const t = document.getElementById("topbar-title"), s = document.getElementById("topbar-sub");
    if (t) t.textContent = title; if (s) s.textContent = sub || "";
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
    c.replaceChildren(h("div", { class: "card" }, h("div", { class: "empty" }, spinner(), h("div", { class: "empty-sub" }, text || "加载中…"))));
  }
  function errorPage(message, retry) {
    const c = contentEl(); if (!c) return;
    c.replaceChildren(h("div", { class: "card" }, h("div", { class: "empty" },
      h("div", { class: "empty-icon" }, icon("alert", 20)),
      h("div", { class: "empty-title" }, "加载失败"), h("div", { class: "empty-sub" }, message || "发生未知错误"),
      button("重试", "primary", retry || (() => loadRouteFromHash(true))))));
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
    if (route.name === "server-detail") setTopbar("服务器详情", "实时状态、配置版本历史与已授权设备");
    else { setTopbar(navItem ? navItem.title : "RelayCat", navItem ? navItem.sub : ""); if (!silent) loadingPage(); }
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
      if (seq === state.routeSeq) errorPage(e.message || "加载失败");
    }
  }
  window.addEventListener("hashchange", () => { if (state.shellActive) loadRouteFromHash(); });

  function lockVaultAction() {
    confirmDialog({
      title: "手动锁定 Vault", body: [h("p", null, "锁定后将立即清除内存中的 Vault 主密钥并注销所有 Dashboard 会话；正在远程运行的 sing-box 代理服务不受影响，会继续运行。")],
      confirmLabel: "锁定 Vault", danger: false,
      onConfirm: async () => {
        if (state.activeTasks.size > 0) throw new ApiError(409, "tasks_running", "有部署任务正在运行，请等待任务完成后再锁定 Vault。");
        return await api("POST", "/api/vault/lock", {});
      },
      onSuccess: () => { toast("Vault 已锁定"); enterLockedScreen(); },
    });
  }

  // ---------------------------------------------------------------------------
  // Common dialogs
  // ---------------------------------------------------------------------------
  function openProbeWizard(onDone) {
    let probe = null;
    const modal = openModal({ title: "添加服务器", subtitle: "通过现有 SSH 服务探测并引导，不新增公网管理端口", body: [], size: "wide" });
    function step1() {
      clear(modal.body);
      const errBox = errorBox();
      const host = h("input", { class: "input mono", type: "text", placeholder: "例如 server.example.com 或 203.0.113.10", autocomplete: "off", spellcheck: false });
      const port = h("input", { class: "input", type: "number", value: "22", min: "1", max: "65535" });
      const user = h("input", { class: "input mono", type: "text", placeholder: "例如 deploy", autocomplete: "off", spellcheck: false });
      const btn = button("探测服务器", "primary", async () => {
        hideError(errBox);
        if (!host.value.trim()) { showError(errBox, "请输入服务器地址。"); return; }
        const p = parseInt(port.value, 10);
        if (!Number.isInteger(p) || p < 1 || p > 65535) { showError(errBox, "SSH 端口必须在 1..65535 之间。"); return; }
        if (!user.value.trim()) { showError(errBox, "请输入 SSH 用户名。"); return; }
        setBusy(btn, true, "正在通过系统 SSH Agent 连接并探测…");
        try {
          probe = await api("POST", "/api/servers/probe", { host: host.value.trim(), port: p, username: user.value.trim() });
          step2();
        } catch (e) {
          setBusy(btn, false);
          handleActionError(e, errBox);
        }
      });
      modal.body.appendChild(h("div", { class: "stack" },
        banner("info", "初次认证使用系统 SSH Agent", "RelayCat 通过 SSH_AUTH_SOCK 请求 Agent 签名，不读取、不导出私钥，也不会启用 Agent Forwarding。若 Agent 未加载初始登录密钥，请先执行 ssh-add。"),
        h("div", { class: "form-grid three" },
          h("div", { class: "field" }, h("label", null, "服务器地址（IP 或主机名）"), host),
          h("div", { class: "field" }, h("label", null, "SSH 端口"), port),
          h("div", { class: "field" }, h("label", null, "SSH 用户名"), user)),
        h("div", { class: "hint" }, "RelayCat 仅探测系统信息、权限、磁盘、端口与 systemd 状态，不会在确认前写入任何内容。现有 SSH 服务是唯一管理传输层。"),
        errBox,
        h("div", { class: "form-actions" }, button("取消", "", () => modal.close()), btn)));
      setTimeout(() => host.focus(), 30);
    }
    function step2() {
      clear(modal.body);
      const p = probe;
      const validArch = p.arch === "amd64" || p.arch === "arm64";
      const eligible = validArch && p.systemd && p.sudo_available;
      const warnings = p.warnings || [];
      const toolChips = h("div", { class: "chips" }, (p.tools || []).map((t) => h("span", { class: "chip mono" }, t)));
      const fpBox = h("div", { class: "fingerprint" }, p.host_key_fingerprint);
      const fpInput = h("input", { class: "input mono", type: "text", autocomplete: "off", spellcheck: false, placeholder: "粘贴上方 Host Key 指纹以确认" });
      const checkHost = h("input", { type: "checkbox" });
      const checkSudo = h("input", { type: "checkbox" });
      const name = h("input", { class: "input", type: "text", placeholder: "例如 Tokyo Exit", maxlength: 64 });
      const method = h("select", { class: "select" },
        h("option", { value: "2022-blake3-aes-128-gcm" }, "2022-blake3-aes-128-gcm（16 字节，推荐）"),
        h("option", { value: "2022-blake3-aes-256-gcm" }, "2022-blake3-aes-256-gcm（32 字节）"));
      const suggested = p.suggested_proxy_port && p.suggested_proxy_port >= 1024 ? p.suggested_proxy_port : 18443;
      const proxyPort = h("input", { class: "input", type: "number", min: "1024", max: "65535", value: String(suggested) });
      const publicHost = h("input", { class: "input mono", type: "text", value: p.host, placeholder: "客户端连接地址（默认同服务器地址）", autocomplete: "off", spellcheck: false });
      const errBox = errorBox();
      const regBtn = button("确认并开始引导", "primary", submit);
      regBtn.disabled = !eligible;
      async function submit() {
        hideError(errBox);
        if (!eligible) { showError(errBox, "此服务器不满足首次引导条件（需要 Linux amd64/arm64、systemd 与免密 sudo）。"); return; }
        if (!checkHost.checked) { showError(errBox, "必须先核对并勾选确认 Host Key 指纹。"); return; }
        if (fpInput.value.trim() !== p.host_key_fingerprint) { showError(errBox, "输入的指纹与探测结果不一致，无法继续。"); return; }
        if (!checkSudo.checked) { showError(errBox, "必须明确确认允许使用 sudo 完成首次引导。"); return; }
        if (!name.value.trim()) { showError(errBox, "请填写服务器名称。"); return; }
        const pp = parseInt(proxyPort.value, 10);
        if (!Number.isInteger(pp) || pp < 1024 || pp > 65535) { showError(errBox, "代理端口必须在 1024..65535 之间（不使用 80/443）。"); return; }
        setBusy(regBtn, true, "正在生成管理密钥并创建服务器…");
        try {
          const res = await api("POST", "/api/servers/register", {
            name: name.value.trim(), probe_id: p.probe_id, method: method.value, proxy_port: pp,
            public_host: publicHost.value.trim() || p.host, host_key_fingerprint: fpInput.value.trim(),
            confirm_host_key: true, confirm_sudo: true,
          });
          modal.close();
          if (res.task) trackTask(res.task);
          toast("服务器已创建，正在引导受限管理账户…", "info");
          if (onDone) onDone(res); else loadRouteFromHash(true);
        } catch (e) {
          setBusy(regBtn, false);
          handleActionError(e, errBox);
        }
      }
      const listPorts = (arr) => arr.length ? arr.map((x) => String(x)).join(", ") : "无";
      modal.body.appendChild(h("div", { class: "stack" },
        h("div", { class: "steps" }, h("span", { class: "step-pill done" }, "1 探测完成"), h("span", { class: "step-pill active" }, "2 核对指纹并确认")),
        !eligible ? banner("danger", "目标服务器暂不满足条件", !validArch ? "不支持的系统架构：" + (p.arch || "未知") + "（仅支持 linux/amd64、linux/arm64）。" : !p.systemd ? "未检测到 systemd。" : "初始账户没有免密 sudo 权限。") : null,
        warnings.length ? banner("warn", "探测提示", warnings.join(" ")) : null,
        h("div", { class: "kv-table" },
          kv("操作系统", p.os + (p.os_version ? " · " + p.os_version : "")),
          kv("CPU 架构", p.arch + " · systemd " + (p.systemd ? "可用" : "不可用")),
          kv("初始账户", p.username + " · sudo " + (p.sudo_available ? "免密可用" : "不可用") + (p.is_root ? " · root" : "")),
          kv("可用磁盘", bytesToGiB(p.disk_avail_kb)),
          kv("当前监听端口", "TCP " + listPorts(p.listening_tcp || []) + " ／ UDP " + listPorts(p.listening_udp || [])),
          kv("检测到的命令", toolChips),
          p.existing_relaycat_paths && p.existing_relaycat_paths.length ? kv("已有 RelayCat 路径", h("span", { class: "mono break" }, p.existing_relaycat_paths.join(", "))) : null),
        h("div", { class: "card" }, h("div", { class: "card-body stack-sm" },
          h("div", { class: "strong" }, "验证 SSH Host Key 指纹"),
          h("div", { class: "hint" }, "这是服务器在本次 SSH 握手中提供的 Host Key 指纹（" + p.host_key_type + "）。请通过独立可信渠道核对，例如登录服务器后运行 ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub。未经你明确确认，RelayCat 不会信任该密钥。"),
          fpBox,
          h("label", { class: "check" }, checkHost, h("span", null, "我已通过独立可信渠道核对，确认该指纹属于目标服务器")),
          h("div", { class: "field" }, h("label", null, "再次粘贴指纹以确认"), fpInput))),
        h("div", { class: "banner warn" }, h("span", { class: "banner-icon" }, icon("alert", 16)),
          h("div", null, h("div", { class: "banner-title" }, "首次引导需要 sudo 权限（明确确认）"),
            h("div", null, "引导会使用 " + p.username + " 的 sudo 权限创建受限的 relaycat 系统账户、安装管理公钥（authorized_keys 使用 restrict + forced command）、安装 root 持有的受限 helper、写入专属 sudoers drop-in 与 relaycat-sing-box.service。引导阶段不会修改 sshd 配置、SSH 端口、防火墙或现有管理员账户的登录权限；后续部署配置时若检测到已启用的 UFW，会自动放行代理端口 TCP/UDP，不会启用或重置 UFW。"),
            h("label", { class: "check mt-1" }, checkSudo, h("span", null, "我确认允许使用 sudo 完成上述 RelayCat 首次引导")))),
        h("div", { class: "card" }, h("div", { class: "card-body stack" },
          h("div", { class: "strong" }, "代理服务参数"),
          h("div", { class: "form-grid" },
            h("div", { class: "field" }, h("label", null, "服务器名称"), name),
            h("div", { class: "field" }, h("label", null, "Shadowsocks 2022 方法"), method),
            h("div", { class: "field" }, h("label", null, "代理端口（TCP + UDP，≥1024，不使用 80/443）"), proxyPort),
            h("div", { class: "field" }, h("label", null, "客户端连接地址（可选）"), publicHost)),
          h("div", { class: "hint" }, "服务器将生成独立的 SS2022 服务器 PSK 和独立的 ECDSA P-521 管理密钥。每个设备之后会获得独立的 SIP023 用户密钥。"))),
        errBox,
        h("div", { class: "form-actions" }, button("上一步", "", () => step1()), regBtn)));
    }
    step1();
  }

  function openDeviceDialog(existing, onDone) {
    const editing = !!existing;
    const errBox = errorBox();
    const name = h("input", { class: "input", type: "text", value: existing ? existing.name : "", maxlength: 64, placeholder: "例如 MacBook Pro" });
    const type = h("select", { class: "select" }, Object.keys(DEVICE_TYPES).map((k) => h("option", { value: k, selected: (existing ? existing.type : "laptop") === k }, DEVICE_TYPES[k] + "（" + k + "）")));
    const notes = h("textarea", { class: "textarea", maxlength: 500, placeholder: "可选备注" }, existing ? (existing.notes || "") : "");
    const err2 = errBox;
    const submitBtn = button(editing ? "保存修改" : "添加设备", "primary", async () => {
      hideError(err2);
      if (!name.value.trim()) { showError(err2, "请输入设备名称。"); return; }
      setBusy(submitBtn, true, "正在保存…");
      try {
        const body = { name: name.value.trim(), type: type.value, notes: notes.value };
        if (editing) await api("PATCH", "/api/devices/" + encodeURIComponent(existing.id), body);
        else await api("POST", "/api/devices", body);
        modal.close(); toast(editing ? "设备已更新" : "设备已添加");
        if (onDone) onDone(); else loadRouteFromHash(true);
      } catch (e) { setBusy(submitBtn, false); handleActionError(e, err2); }
    });
    const modal = openModal({ title: editing ? "编辑设备" : "添加设备", subtitle: "每台设备使用独立身份与独立用户密钥",
      body: [h("div", { class: "stack" },
        h("div", { class: "form-grid" },
          h("div", { class: "field" }, h("label", null, "设备名称"), name),
          h("div", { class: "field" }, h("label", null, "设备类型"), type)),
        h("div", { class: "field" }, h("label", null, "备注（可选）"), notes), err2)],
      footer: [button("取消", "", () => modal.close()), submitBtn] });
    setTimeout(() => name.focus(), 30);
  }

  function openGrantDialog(preset, onDone) {
    const errBox = errorBox();
    let devices = [], servers = [], creds = [];
    const devSel = h("select", { class: "select" });
    const srvSel = h("select", { class: "select" });
    const info = h("div", { class: "hint" });
    const grantBtn = button("授权并部署", "primary", submit);
    grantBtn.disabled = true;
    function refreshOptions() {
      clear(devSel); clear(srvSel);
      devices.filter((d) => d.status === "active").forEach((d) => devSel.appendChild(h("option", { value: d.id, selected: preset && preset.deviceId === d.id }, d.name + "（" + (DEVICE_TYPES[d.type] || d.type) + "）")));
      const devId = devSel.value;
      const granted = new Set(creds.filter((c) => c.device_id === devId && (c.state === "active" || c.state === "pending")).map((c) => c.server_id));
      servers.filter((s) => s.status === "ready" && !granted.has(s.id)).forEach((s) => srvSel.appendChild(h("option", { value: s.id }, s.name + " · " + s.host + ":" + s.proxy_port)));
      if (!srvSel.options.length) {
        info.textContent = devId ? "该设备已拥有所有就绪服务器的授权，或尚无已就绪的服务器。" : "请先选择设备。";
        grantBtn.disabled = true;
      } else {
        info.textContent = "将为该设备在此服务器上生成独立的 SIP023 用户名与 SS2022 用户 PSK，部署后验证 TCP/UDP 连通性再写入 Vault。";
        grantBtn.disabled = false;
      }
    }
    devSel.addEventListener("change", refreshOptions);
    async function submit() {
      hideError(errBox);
      if (!devSel.value || !srvSel.value) { showError(errBox, "请选择设备和服务器。"); return; }
      setBusy(grantBtn, true, "正在加入部署队列…");
      try {
        const res = await api("POST", "/api/credentials", { device_id: devSel.value, server_id: srvSel.value });
        modal.close();
        if (res.task) trackTask(res.task);
        toast("授权任务已排队，正在部署新用户并验证代理…", "info");
        if (onDone) onDone(res);
      } catch (e) { setBusy(grantBtn, false); handleActionError(e, errBox); }
    }
    const modal = openModal({ title: "授予设备访问权限", subtitle: "独立设备 × 独立服务器 = 独立 SIP023 用户密钥",
      body: [h("div", { class: "stack" },
        h("div", { class: "form-grid" },
          h("div", { class: "field" }, h("label", null, "设备"), devSel),
          h("div", { class: "field" }, h("label", null, "服务器"), srvSel)),
        info, errBox)],
      footer: [button("取消", "", () => modal.close()), grantBtn] });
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
      statCard("服务器", c.servers_ready || 0, "/ " + (c.servers || 0), "运行就绪 / 已登记"),
      statCard("设备", c.devices_active || 0, "/ " + (c.devices || 0), "启用中 / 全部设备"),
      statCard("生效凭据", c.credentials_active || 0, "", (c.credentials_revoked || 0) + " 个已撤销"),
      statCard("配置部署版本", totalVersions, "", "已成功部署并验证的版本总数"));
    const quick = h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
      h("div", null, h("div", { class: "card-title" }, "快速操作"), h("div", { class: "card-sub" }, "从零开始：添加服务器 → 安装 sing-box → 添加设备并授权 → 按设备导出配置")),
      h("div", { class: "row wrap" },
        button("添加服务器", "primary", () => openProbeWizard(), { icon: "plus" }),
        linkButton("添加设备", "#/devices", "", { icon: "devices" }),
        linkButton("导出配置", "#/export", "", { icon: "export" }))));
    const onboarding = servers.length === 0 ? banner("info", "欢迎使用 RelayCat",
      "当前还没有服务器。点击「添加服务器」，使用系统 SSH Agent 探测并引导第一台 Linux 服务器。之后安装 sing-box，添加设备并为其授权，即可导出客户端配置。") : null;

    const serverRows = servers.map((s) => h("tr", null,
      h("td", null, h("div", { class: "cell-title" }, s.name), h("div", { class: "cell-sub mono" }, s.host + ":" + s.port)),
      h("td", null, h("div", null, s.os || "—"), h("div", { class: "cell-sub" }, (s.arch || "—") + " · " + (METHOD_LABELS[s.method] || s.method || "—"))),
      h("td", null, serverStatusBadge(s.status)),
      h("td", null, serviceBadge(s.service_status)),
      h("td", null, h("div", { class: "mono" }, s.singbox_version || "—"), h("div", { class: "cell-sub" }, "配置 v" + (s.config_version || 0))),
      h("td", null, h("div", null, fmtTime(s.last_deployed_at)), h("div", { class: "cell-sub" }, "端口 " + s.proxy_port + " · TCP/UDP")),
      h("td", null, h("div", { class: "table-actions" }, linkButton("详情", "#/servers/" + encodeURIComponent(s.id), "sm")))));
    const serverCard = h("div", { class: "card" },
      h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, "服务器"), h("div", { class: "card-sub" }, "已登记的代理服务器")), linkButton("管理服务器", "#/servers", "sm")),
      servers.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, ["服务器", "系统 / 协议", "状态", "代理服务", "sing-box / 配置", "最近部署", ""].map((x) => h("th", null, x)))),
        h("tbody", null, serverRows))) : h("div", { class: "empty" },
        h("div", { class: "empty-icon" }, icon("servers", 20)), h("div", { class: "empty-title" }, "还没有服务器"),
        h("div", { class: "empty-sub" }, "使用已有 SSH 服务引导一台 Linux 服务器，RelayCat 会在其上部署受限 helper 与 sing-box。"),
        button("添加服务器", "primary", () => openProbeWizard(), { icon: "plus" })));

    const taskList = (data.recent_tasks || []).length ? h("div", { class: "stack-sm" }, (data.recent_tasks || []).map((t) => h("div", { class: "row between top" },
      h("div", { class: "grow" }, h("div", { class: "strong" }, t.title || TASK_TYPE_LABELS[t.type] || t.type),
        h("div", { class: "small muted" }, fmtTime(t.created_at) + (t.error ? " · " + (t.rolled_back ? "已自动回滚" : t.error) : ""))),
      taskStatusBadge(t.status)))) : h("div", { class: "empty" }, h("div", { class: "empty-sub" }, "暂无部署任务"));
    const auditList = (data.recent_audit || []).length ? h("div", { class: "stack-sm" }, (data.recent_audit || []).map((ev) => h("div", { class: "row between top" },
      h("div", { class: "grow" }, h("div", { class: "strong mono small" }, ev.action), h("div", { class: "small muted" }, fmtTime(ev.ts ? new Date(ev.ts * 1000) : null) + (ev.resource_type ? " · " + ev.resource_type + ":" + shortId(ev.resource_id) : ""))),
      outcomeBadge(ev.outcome)))) : h("div", { class: "empty" }, h("div", { class: "empty-sub" }, "暂无审计事件"));

    setChildren(content, stats, onboarding, quick, serverCard,
      h("div", { class: "grid grid-2" },
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, "最近部署任务"), linkButton("全部任务", "#/tasks", "sm")), h("div", { class: "card-body" }, taskList)),
        h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, "最近审计事件"), linkButton("审计日志", "#/audit", "sm")), h("div", { class: "card-body" }, auditList))));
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
      h("div", null, h("div", { class: "card-title" }, "已登记的服务器"), h("div", { class: "card-sub" }, servers.length + " 台 · 所有远程操作通过现有 SSH 服务与受限 helper 完成")),
      button("添加服务器", "primary", () => openProbeWizard(), { icon: "plus" }));
    if (!servers.length) {
      content.replaceChildren(h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
        h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("servers", 20)), h("div", { class: "empty-title" }, "还没有服务器"),
          h("div", { class: "empty-sub" }, "RelayCat 使用服务器上已有的 OpenSSH 服务作为唯一管理通道。首次注册需要通过系统 SSH Agent 完成身份认证、核对 Host Key 指纹并明确确认 sudo 引导。"),
          button("添加第一台服务器", "primary", () => openProbeWizard(), { icon: "plus" }))));
      return;
    }
    const installAction = (s) => {
      if (s.status === "bootstrapped") {
        return button("安装 sing-box", "primary sm", () => confirmInstallServer(s), { icon: "export", iconSize: 14 });
      }
      if (s.status === "error") return button("重试安装/部署", "primary sm", () => confirmInstallServer(s), { icon: "refreshKey", iconSize: 14 });
      if (s.status === "ready") return linkButton("查看详情", "#/servers/" + encodeURIComponent(s.id), "primary sm");
      return linkButton("查看详情", "#/servers/" + encodeURIComponent(s.id), "sm");
    };
    const cards = servers.map((s) => h("div", { class: "card server-card" },
      h("div", { class: "server-card-head" },
        h("div", null, h("div", { class: "server-name" }, s.name), h("div", { class: "server-host" }, s.host + ":" + s.port + (s.public_host && s.public_host !== s.host ? " → " + s.public_host : ""))),
        serverStatusBadge(s.status)),
      s.last_error ? banner("danger", "最近错误", s.last_error) : null,
      h("div", { class: "server-facts" },
        h("div", null, h("div", { class: "fact-label" }, "系统 / 架构"), h("div", { class: "fact-value" }, (s.os || "—") + " · " + (s.arch || "—"))),
        h("div", null, h("div", { class: "fact-label" }, "sing-box 版本"), h("div", { class: "fact-value mono" }, s.singbox_version || "未安装")),
        h("div", null, h("div", { class: "fact-label" }, "代理服务"), h("div", { class: "fact-value" }, serviceBadge(s.service_status))),
        h("div", null, h("div", { class: "fact-label" }, "TCP / UDP 代理端口"), h("div", { class: "fact-value mono" }, String(s.proxy_port) + " · " + (METHOD_LABELS[s.method] || s.method))),
        h("div", null, h("div", { class: "fact-label" }, "配置版本"), h("div", { class: "fact-value" }, "v" + (s.config_version || 0))),
        h("div", null, h("div", { class: "fact-label" }, "最近部署"), h("div", { class: "fact-value" }, fmtTime(s.last_deployed_at))),
        h("div", { style: null, class: "span-2" }, h("div", { class: "fact-label" }, "Host Key 指纹"), h("div", { class: "fact-value mono small" }, shortFP(s.host_key_fingerprint))),
      ),
      h("div", { class: "row between wrap" },
        h("div", { class: "row wrap" }, installAction(s),
          s.status === "ready" ? button("重新部署", "sm", () => confirmApplyServer(s), { icon: "refreshKey", iconSize: 14 }) : null,
          button("重命名", "sm", () => openRenameServerDialog(s), { icon: "edit", iconSize: 14 })),
        linkButton("详情", "#/servers/" + encodeURIComponent(s.id), "sm ghost", { icon: "chevron" }))));
    content.replaceChildren(h("div", { class: "card" }, h("div", { class: "card-body" }, head)), h("div", { class: "server-grid" }, cards));
  }
  function confirmInstallServer(s) {
    confirmDialog({
      title: "安装 sing-box " + state.pinnedVersion + " 并首次部署",
      body: [h("p", null, "RelayCat 将从官方 GitHub Release 下载明确指定版本的 sing-box 发行包，校验内置 SHA-256 摘要后安装到 /usr/local/libexec/relaycat/sing-box，并通过 root 持有的受限 helper 部署初始 SS2022 配置。"),
        h("p", null, "不会运行任何 curl | sh 脚本，不会覆盖系统包管理器安装的 sing-box，也不会修改 80/443 端口或现有 Nginx/SSH/DNS 服务。")],
      confirmLabel: "安装并部署",
      onConfirm: async () => { const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/install", {}); if (res.task) trackTask(res.task); return res; },
      onSuccess: () => toast("安装任务已排队", "info"),
    });
  }
  function confirmApplyServer(s) {
    confirmDialog({
      title: "重新部署当前配置",
      body: [h("p", null, "将根据 Vault 中当前生效的设备授权重新生成候选配置，在服务器上依次执行 sing-box check、加密备份当前配置、原子替换、重启服务、验证监听与 TCP/UDP 代理连通性。任何一步失败都会自动回滚到上一版本。")],
      confirmLabel: "重新部署",
      onConfirm: async () => { const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/apply", {}); if (res.task) trackTask(res.task); return res; },
      onSuccess: () => toast("部署任务已排队", "info"),
    });
  }

  function openRenameServerDialog(s) {
    const errBox = errorBox();
    const name = h("input", { class: "input", type: "text", value: s.name, maxlength: "64", placeholder: "例如 🇨🇦 Tokyo Exit", autocomplete: "off" });
    const saveBtn = button("保存名称", "primary", async () => {
      hideError(errBox);
      const next = name.value.trim();
      if (!next) { showError(errBox, "请输入服务器名称。"); return; }
      setBusy(saveBtn, true, "正在保存…");
      try {
        await api("PATCH", "/api/servers/" + encodeURIComponent(s.id), { name: next });
        modal.close();
        toast("服务器名称已更新");
        loadRouteFromHash(true);
      } catch (e) { setBusy(saveBtn, false); handleActionError(e, errBox); }
    });
    const modal = openModal({
      title: "重命名服务器", subtitle: "仅修改 RelayCat 中的显示名称与导出节点名，不改服务器地址、端口或远程配置",
      body: [h("div", { class: "stack" },
        h("div", { class: "kv-table" }, kv("当前名称", s.name), kv("地址", s.host + ":" + s.port)),
        h("div", { class: "field" }, h("label", null, "新的服务器名称（支持中文、国旗 emoji 等 Unicode 字符）"), name),
        h("div", { class: "hint" }, "名称长度 1..64 个字符；导出时过长的名称会按策略名规则截断/清理。重命名不会修改正在运行的 sing-box 配置。"),
        errBox)],
      footer: [button("取消", "", () => modal.close()), saveBtn],
    });
    setTimeout(() => { name.focus(); name.select(); }, 30);
  }

  async function loadServerDetail(seq, id) {
    let data;
    try { data = await api("GET", "/api/servers/" + encodeURIComponent(id)); } catch (e) { if (isSessionError(e)) return; if (seq === state.routeSeq) errorPage(e.status === 404 ? "服务器不存在或已被移除。" : e.message); return; }
    if (seq !== state.routeSeq || !state.shellActive) return;
    const s = data.server;
    setTopbar(s.name, "服务器详情 · " + s.host + ":" + s.port);
    const content = contentEl();
    const installed = s.status === "ready";
    const refreshBtn = button("查询状态", "", async () => {
      hideError(errBox);
      setBusy(refreshBtn, true, "正在查询…");
      try {
        const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/refresh", {});
        const info = res.info || {};
        toast("查询完成：服务 " + (info.service_status || "未知") + " · sing-box " + (info.singbox_version || "未安装") + " · 配置用户 " + ((info.config && info.config.users) || 0) + " · 加密备份 " + (info.backups_count || 0) + " 个", "info", 6500);
        const ex = (info.existing_services || []).map((x) => x.name).join(", ");
        if (ex) toast("检测到的现有活动服务：" + ex + "（RelayCat 未做任何修改）", "info", 6500);
        loadRouteFromHash(true);
      } catch (e) { setBusy(refreshBtn, false); handleActionError(e, errBox); }
    }, { icon: "refresh", iconSize: 15 });
    const rotateBtn = installed ? button("轮换服务器密钥", "danger sm", () => confirmDialog({
      title: "轮换服务器 PSK 与全部用户密钥",
      body: [banner("warn", "所有客户端都需要重新导出配置", "此操作会生成新的服务器 PSK，并为每个未撤销的设备生成新的独立用户 PSK，在单次配置部署中原子切换。若部署或验证失败，服务器会自动回滚，Vault 保留旧密钥，现有客户端不会失去连接。成功后旧导出配置全部失效。")],
      confirmLabel: "轮换全部密钥", danger: true, requireText: s.name, requireHint: "输入服务器名称 " + s.name + " 以确认轮换",
      onConfirm: async () => { const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/rotate-server-key", {}); if (res.task) trackTask(res.task); return res; },
    }), { icon: "refreshKey", iconSize: 14 }) : null;
    const serviceBtn = (action, label, danger) => {
      if (!installed) return null;
      const opts = { title: "服务操作：" + label, body: [h("p", null, "将对 relaycat-sing-box.service 执行 systemctl " + action + "。该操作不会修改配置，也不会影响其他 systemd 服务。")],
        confirmLabel: label + "服务", danger: !!danger,
        onConfirm: async () => { const res = await api("POST", "/api/servers/" + encodeURIComponent(s.id) + "/service", { action }); if (res.task) trackTask(res.task); return res; } };
      if (danger) { opts.requireText = action.toUpperCase(); opts.requireHint = "输入 " + action.toUpperCase() + " 以确认" + label; }
      return button(label, (danger ? "danger " : "") + "sm", () => confirmDialog(opts));
    };
    const errBox = errorBox();
    const actions = h("div", { class: "row wrap" },
      (s.status === "bootstrapped" || s.status === "error") ? button(s.status === "error" ? "重试安装/部署" : "安装 sing-box", "primary", () => confirmInstallServer(s), { icon: "export" }) : null,
      installed ? button("重新部署配置", "primary", () => confirmApplyServer(s), { icon: "refreshKey" }) : null,
      installed ? serviceBtn("start", "启动服务", false) : null,
      installed ? serviceBtn("restart", "重启服务", true) : null,
      installed ? serviceBtn("stop", "停止服务", true) : null,
      button("重命名", "sm", () => openRenameServerDialog(s), { icon: "edit", iconSize: 14 }),
      rotateBtn, refreshBtn);
    const facts = h("div", { class: "meta-grid" },
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "IP / Hostname"), h("div", { class: "meta-value mono" }, s.host + ":" + s.port)),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "客户端连接地址"), h("div", { class: "meta-value mono" }, (s.public_host || s.host) + ":" + s.proxy_port)),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "操作系统"), h("div", { class: "meta-value" }, (s.os || "—") + (s.os_version ? " · " + s.os_version : ""))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "CPU 架构"), h("div", { class: "meta-value mono" }, s.arch || "—")),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "SSH 状态"), h("div", { class: "meta-value" }, s.status === "error" ? "需要关注" : "受管 · ECDSA P-521")),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "SSH 管理用户"), h("div", { class: "meta-value mono" }, s.relaycat_user + " · 强制命令 / restrict")),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "Host Key 指纹"), h("div", { class: "meta-value mono small" }, s.host_key_fingerprint)),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "管理公钥指纹"), h("div", { class: "meta-value mono small" }, s.ssh_key_fingerprint)),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "sing-box 版本"), h("div", { class: "meta-value mono" }, s.singbox_version || "未安装")),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "代理服务状态"), h("div", { class: "meta-value" }, serviceBadge(s.service_status))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "TCP / UDP 端口"), h("div", { class: "meta-value mono" }, String(s.proxy_port) + " · " + (METHOD_LABELS[s.method] || s.method))),
      h("div", { class: "meta-cell" }, h("div", { class: "meta-label" }, "配置版本 / 最近部署"), h("div", { class: "meta-value" }, "v" + (s.config_version || 0) + " · " + fmtTime(s.last_deployed_at))));
    const versions = data.config_history || [];
    const historyTable = versions.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", null, h("tr", null, ["版本", "状态", "部署时间", "说明", "用户数", "连通性验证", "上一版本备份 ID"].map((x) => h("th", null, x)))),
      h("tbody", null, versions.map((v) => h("tr", null,
        h("td", null, h("span", { class: "strong mono" }, "v" + v.version)),
        h("td", null, badge(v.status === "deployed" ? "已部署" : v.status, v.status === "deployed" ? "success" : "muted")),
        h("td", null, fmtTime(v.created_at, true)),
        h("td", null, v.note || "—"),
        h("td", null, String(v.user_count)),
        h("td", null, h("div", { class: "row wrap" },
          badge(v.listener_verified ? "监听 ✓" : "监听 ?", v.listener_verified ? "success" : "muted", true),
          v.user_count > 0 ? badge(v.proxy_verified ? "TCP/UDP ✓" : "TCP/UDP ?", v.proxy_verified ? "success" : "warn", true) : badge("无用户仅监听检查", "muted", true))),
        h("td", { class: "mono small" }, v.backup_id ? shortId(v.backup_id) : "—")))))) : h("div", { class: "empty" }, h("div", { class: "empty-sub" }, "尚无配置版本历史。"));
    const devices = data.authorized_devices || [];
    const devTable = devices.length ? h("div", { class: "table-wrap" }, h("table", { class: "data" },
      h("thead", null, h("tr", null, ["设备", "SIP023 用户名", "方法", "状态", "密钥轮换时间", "创建时间"].map((x) => h("th", null, x)))),
      h("tbody", null, devices.map((d) => h("tr", null,
        h("td", null, h("div", { class: "cell-title" }, d.device_name || "—"), h("div", { class: "cell-sub" }, d.device_status || "")),
        h("td", { class: "mono" }, d.user_name),
        h("td", { class: "mono small" }, d.method || "—"),
        h("td", null, effectiveBadge(d.effective)),
        h("td", null, fmtTime(d.rotated_at)),
        h("td", null, fmtTime(d.created_at))))))) : h("div", { class: "empty" }, h("div", { class: "empty-sub" }, "尚未授权任何设备。前往「设备」页添加设备并授予此服务器的访问权限。"), linkButton("前往设备页", "#/devices", "sm primary"));
    setChildren(content,
      h("div", { class: "row between wrap" },
        h("div", { class: "row wrap" }, linkButton("返回服务器", "#/servers", "sm ghost", { icon: "back" }), serverStatusBadge(s.status), installed ? serviceBadge(s.service_status) : badge("sing-box 未部署", "warn")),
        actions),
      s.last_error ? banner("danger", "最近一次远程操作未完成", s.last_error) : null,
      errBox,
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, "服务器信息"), h("div", { class: "card-sub" }, "所有敏感字段均加密存储于本地 Vault；页面不显示 SSH 私钥与 PSK")), h("span", { class: "small muted" }, "登记于 " + fmtTime(s.created_at))),
        h("div", { class: "card-body" }, facts)),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, "已授权设备"), h("div", { class: "card-sub" }, "每个设备在此服务器上拥有独立 SIP023 用户名与用户 PSK（不在此处显示）"))), h("div", { class: "card-body flush" }, devTable)),
      h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, "配置版本历史"), h("div", { class: "card-sub" }, "仅保留成功部署并通过验证的版本；旧配置在服务器端以 AES-256-GCM 加密备份，最多保留 10 份"))), h("div", { class: "card-body flush" }, historyTable)));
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
      h("div", null, h("div", { class: "card-title" }, "设备管理"), h("div", { class: "card-sub" }, "为每台设备独立授权服务器；停用会从所有服务器配置中移除该设备，撤销不可恢复")),
      button("添加设备", "primary", () => openDeviceDialog(null), { icon: "plus" }));
    if (!devices.length) {
      content.replaceChildren(h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
        h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("devices", 20)), h("div", { class: "empty-title" }, "还没有设备"),
          h("div", { class: "empty-sub" }, "先添加你的笔记本、手机、平板或路由器，再为它授权需要访问的服务器。每台设备在每个服务器上都会获得独立密钥，不会全网复用。"),
          button("添加第一台设备", "primary", () => openDeviceDialog(null), { icon: "plus" }))));
      return;
    }
    const rows = devices.map((d) => {
      const dcreds = creds.filter((c) => c.device_id === d.id && (c.state === "active" || c.state === "pending"));
      const active = dcreds.filter((c) => c.effective === "active");
      const grantChips = dcreds.length ? h("div", { class: "chips" }, dcreds.map((c) => h("span", { class: "chip" }, (c.server_name || "未知服务器") + " · ", effectiveBadge(c.effective)))) : h("span", { class: "muted small" }, "尚未授权任何服务器");
      const actions = [];
      if (d.status !== "revoked") {
        actions.push(button("编辑", "sm ghost", () => openDeviceDialog(d), { icon: "edit", iconSize: 14 }));
        if (d.status === "active") actions.push(button("授权服务器", "sm", () => openGrantDialog({ deviceId: d.id }), { icon: "plus", iconSize: 14 }));
      }
      if (d.status === "active") {
        actions.push(button("停用", "sm", () => confirmDialog({
          title: "停用设备 " + d.name,
          body: [banner("warn", "将立即撤销运行中的代理访问", "停用后，该设备在所有服务器上的用户会被从运行配置中移除并验证连通性。凭据本身保留但不可用，可稍后重新启用；停用期间不能进行配置导出。若任一服务器更新失败，已更新的服务器会被补偿回滚，设备保持启用。")],
          confirmLabel: "停用设备", requireText: d.name, requireHint: "输入设备名称 " + d.name + " 以确认停用",
          onConfirm: async () => { const res = await api("POST", "/api/devices/" + encodeURIComponent(d.id) + "/status", { action: "disable" }); if (res.task) trackTask(res.task); return res; },
        })));
      }
      if (d.status === "disabled") {
        actions.push(button("启用", "sm primary", () => confirmDialog({
          title: "重新启用设备 " + d.name,
          body: [h("p", null, "将把该设备仍有效的授权重新部署到所有相关服务器并验证连通性。此操作不会自动轮换此前使用过的密钥；如需更换密钥，请在启用后轮换。")],
          confirmLabel: "启用设备",
          onConfirm: async () => { const res = await api("POST", "/api/devices/" + encodeURIComponent(d.id) + "/status", { action: "enable" }); if (res.task) trackTask(res.task); return res; },
        })));
      }
      if (d.status !== "revoked") {
        actions.push(button("撤销", "sm danger", () => confirmDialog({
          title: "撤销设备 " + d.name,
          body: [banner("danger", "不可恢复操作", "将立即从此设备拥有凭据的全部服务器配置中移除对应用户，把所有凭据标记为已撤销，并阻止再次导出或授权。设备记录保留用于审计。若多台服务器中的任意一台部署失败，已变更的服务器会补偿回滚。"),
            h("p", null, "关联凭据数量：" + (dcredCount(d, creds)))],
          confirmLabel: "撤销设备", danger: true, requireText: d.name, requireHint: "输入设备名称 " + d.name + " 以确认永久撤销",
          onConfirm: async () => { const res = await api("POST", "/api/devices/" + encodeURIComponent(d.id) + "/revoke", {}); if (res.task) trackTask(res.task); return res; },
        })));
      }
      return h("tr", null,
        h("td", null, h("div", { class: "cell-title" }, d.name), h("div", { class: "cell-sub" }, (DEVICE_TYPES[d.type] || d.type) + " · " + shortId(d.id))),
        h("td", null, deviceBadge(d.status)),
        h("td", null, h("div", { class: "small strong" }, active.length + " 个生效"), grantChips),
        h("td", null, d.notes ? h("span", { class: "small soft break" }, d.notes) : h("span", { class: "muted" }, "—")),
        h("td", null, h("div", { class: "table-actions" }, actions)));
    });
    content.replaceChildren(h("div", { class: "card" }, h("div", { class: "card-head" }, head),
      h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, ["设备", "状态", "授权服务器", "备注", "操作"].map((x) => h("th", null, x)))),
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
      h("div", null, h("div", { class: "card-title" }, "已有节点（无法管理）"), h("div", { class: "card-sub" }, "手动添加的外部 Shadowsocks 节点；RelayCat 仅加密保管凭据并纳入导出，无法部署、轮换或撤销其服务端配置")),
      button("添加已有节点", "primary", () => openExistingNodeDialog(), { icon: "plus" }));
    const note = banner("info", "这些节点不受 RelayCat 管理", "它们不出现在服务器、凭据或任务列表中，也不能执行安装、轮换、撤销等远程操作。导出 Mihomo YAML / Surge / SIP002 / Shadowrocket 时可与其他节点一样选中并写入；密码保存后不再显示。");
    if (!nodes.length) {
      content.replaceChildren(note, h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
        h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("link", 20)), h("div", { class: "empty-title" }, "还没有已有节点"),
          h("div", { class: "empty-sub" }, "如果你已经有其他服务商或个人搭建的节点，可手动填写名称、地址、端口、加密方式与密码，随后在「配置导出」中与 RelayCat 托管节点一起输出。"),
          button("添加第一个已有节点", "primary", () => openExistingNodeDialog(), { icon: "plus" }))));
      return;
    }
    const rows = nodes.map((n) => {
      const deleteBtn = button("删除", "sm danger", () => confirmDialog({
        title: "删除已有节点：" + n.name,
        body: [banner("warn", "仅删除本地保存的节点凭据", "将从此 Vault 删除该外部节点的地址与密码，之后不能再被导出；不会也无法影响该节点在外部服务上的实际运行。"),
          h("div", { class: "kv-table" }, kv("节点", n.name), kv("地址", n.host + ":" + n.port), kv("方法", n.method))],
        confirmLabel: "删除已有节点", danger: true, requireText: "DELETE", requireHint: "输入 DELETE 以删除此已有节点凭据",
        onConfirm: async () => { await api("DELETE", "/api/existing-nodes/" + encodeURIComponent(n.id)); },
        onSuccess: () => { toast("已有节点已删除"); loadRouteFromHash(true); },
      }));
      return h("tr", null,
        h("td", null, h("div", { class: "cell-title" }, n.name), h("div", { class: "row wrap" }, badge("无法管理", "warn", true), h("span", { class: "small muted" }, "外部节点"))),
        h("td", { class: "mono small" }, n.host + ":" + n.port),
        h("td", { class: "mono small" }, n.method),
        h("td", { class: "small" }, fmtTime(n.created_at)),
        h("td", null, h("div", { class: "table-actions" }, deleteBtn)));
    });
    content.replaceChildren(note, h("div", { class: "card" }, h("div", { class: "card-head" }, head),
      h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, ["节点", "地址", "加密方式", "添加时间", "操作"].map((x) => h("th", null, x)))),
        h("tbody", null, rows)))));
  }

  function openExistingNodeDialog(onDone) {
    const errBox = errorBox();
    const name = h("input", { class: "input", type: "text", maxlength: 48, placeholder: "例如 公司旧节点", autocomplete: "off" });
    const host = h("input", { class: "input mono", type: "text", placeholder: "域名 / IPv4 / IPv6", autocomplete: "off", spellcheck: false });
    const port = h("input", { class: "input", type: "number", min: "1", max: "65535", value: "8388" });
    const methods = ["2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305"];
    const methodList = h("datalist", { id: "existing-node-methods" }, methods.map((m) => h("option", { value: m })));
    const method = h("input", { class: "input mono", type: "text", list: "existing-node-methods", value: "2022-blake3-aes-128-gcm", placeholder: "加密方式", autocomplete: "off", spellcheck: false });
    const password = h("input", { class: "input mono", type: "password", placeholder: "SS2022 为 serverPSK:userPSK 或单个 Base64 密钥", autocomplete: "new-password", spellcheck: false });
    const submitBtn = button("保存已有节点", "primary", async () => {
      hideError(errBox);
      const p = parseInt(port.value, 10);
      if (!name.value.trim()) { showError(errBox, "请输入节点名称。"); return; }
      if (!host.value.trim()) { showError(errBox, "请输入节点地址。"); return; }
      if (!Number.isInteger(p) || p < 1 || p > 65535) { showError(errBox, "端口必须在 1..65535 之间。"); return; }
      if (!method.value.trim()) { showError(errBox, "请输入加密方式。"); return; }
      if (!password.value) { showError(errBox, "请输入节点密码。"); return; }
      setBusy(submitBtn, true, "正在加密保存…");
      try {
        await api("POST", "/api/existing-nodes", { name: name.value.trim(), host: host.value.trim(), port: p, method: method.value.trim(), password: password.value });
        password.value = "";
        modal.close();
        toast("已有节点已加密保存");
        if (onDone) onDone();
        if (state.currentRoute.name === "existing") loadRouteFromHash(true);
      } catch (e) { setBusy(submitBtn, false); handleActionError(e, errBox); }
    });
    const modal = openModal({
      title: "添加已有节点", subtitle: "手动录入外部节点；保存后标记为无法管理，仅参与配置导出",
      body: [h("div", { class: "stack" },
        banner("info", "密码将加密保存在本地 Vault", "保存后界面与 API 不再返回明文密码；请确认你拥有该节点的使用权限。"),
        h("div", { class: "form-grid" },
          h("div", { class: "field" }, h("label", null, "节点名称"), name),
          h("div", { class: "field" }, h("label", null, "加密方式"), method, methodList),
          h("div", { class: "field" }, h("label", null, "节点地址"), host),
          h("div", { class: "field" }, h("label", null, "端口"), port)),
        h("div", { class: "field" }, h("label", null, "节点密码（SS2022 常为 serverPSK:userPSK）"), password),
        h("div", { class: "hint" }, "名称最多 48 个字符，不能包含逗号、等号、引号、#、; 或换行。密码不能包含双引号、反斜杠或逗号。SS2022 密码必须是合法 Base64 密钥或 serverPSK:userPSK 组合。"),
        errBox)],
      footer: [button("取消", "", () => modal.close()), submitBtn],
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
      h("div", null, h("div", { class: "card-title" }, "代理用户密钥"), h("div", { class: "card-sub" }, "每个用户对应一个独立 SIP023 身份与 SS2022 用户 PSK；客户端密码为 服务器PSK:用户PSK")),
      button("授予访问权限", "primary", () => openGrantDialog(null), { icon: "plus" }));
    const note = banner("info", "页面默认不显示明文 PSK 与 SSH 私钥", "PSK 以 AEAD 加密保存在 Vault 中。需要客户端配置时，请前往「配置导出」选择设备并再次确认后导出；轮换或撤销失败时远端会自动回滚，现有连接不会丢失。");
    if (!creds.length) {
      content.replaceChildren(note, h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
        h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("key", 20)), h("div", { class: "empty-title" }, "还没有代理凭据"),
          h("div", { class: "empty-sub" }, "先在「设备」页添加设备，然后为它授权至少一台已部署好 sing-box 的服务器。每台设备在每个服务器上都会生成不同的密钥。"),
          h("div", { class: "row wrap" }, linkButton("前往设备页", "#/devices", "primary"), button("直接授予访问权限", "", () => openGrantDialog(null))))));
      return;
    }
    const rows = creds.map((c) => {
      const actions = [];
      if (c.state === "active" && c.effective === "active") {
        actions.push(button("轮换密钥", "sm", () => confirmDialog({
          title: "轮换设备密钥：" + c.device_name + " @ " + c.server_name,
          body: [h("p", null, "将为该设备生成新的 SS2022 用户 PSK，在同一服务器上以一次原子部署切换并验证 TCP/UDP 连通性。其他设备的密钥和服务器 PSK 保持不变。"),
            banner("warn", "轮换成功后旧配置失效", "只有在新配置部署并验证成功后，Vault 才会保存新密钥；失败时服务器自动回滚，旧密钥继续有效，客户端只需重新导出配置。")],
          confirmLabel: "轮换密钥", requireText: "ROTATE", requireHint: "输入 ROTATE 以确认轮换",
          onConfirm: async () => { const res = await api("POST", "/api/credentials/" + encodeURIComponent(c.id) + "/rotate", {}); if (res.task) trackTask(res.task); return res; },
        })));
      }
      if (c.state !== "revoked") {
        actions.push(button("撤销", "sm danger", () => confirmDialog({
          title: "撤销凭据：" + c.device_name + " @ " + c.server_name,
          body: [banner("warn", "仅影响此设备在此服务器上的访问", "将从此服务器的运行配置中移除该 SIP023 用户并验证连通性；其他设备和服务器不受影响。若远端部署失败或超时，服务器自动回滚，凭据保持生效。"),
            h("p", null, "SIP023 用户名：" + c.user_name)],
          confirmLabel: "撤销凭据", danger: true, requireText: "REVOKE", requireHint: "输入 REVOKE 以确认撤销",
          onConfirm: async () => { const res = await api("DELETE", "/api/credentials/" + encodeURIComponent(c.id)); if (res.task) trackTask(res.task); return res; },
        })));
      }
      return h("tr", null,
        h("td", null, h("div", { class: "cell-title" }, c.device_name || "—"), h("div", { class: "cell-sub" }, c.device_status ? "设备 " + ({ active: "启用", disabled: "已停用", revoked: "已撤销" }[c.device_status] || c.device_status) : "")),
        h("td", null, h("div", { class: "cell-title" }, c.server_name || "—"), h("div", { class: "cell-sub mono" }, c.method || "")),
        h("td", null, h("span", { class: "mono" }, c.user_name), h("div", { class: "cell-sub" }, "深度防御：每设备独立密钥")),
        h("td", null, effectiveBadge(c.effective)),
        h("td", null, h("div", { class: "small" }, "创建 " + fmtTime(c.created_at)), h("div", { class: "cell-sub" }, c.rotated_at ? "轮换 " + fmtTime(c.rotated_at) : (c.revoked_at ? "撤销 " + fmtTime(c.revoked_at) : "尚未轮换"))),
        h("td", null, h("div", { class: "table-actions" }, actions.length ? actions : h("span", { class: "muted small" }, "—"))));
    });
    content.replaceChildren(note, h("div", { class: "card" }, h("div", { class: "card-head" }, head),
      h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, ["设备", "服务器 / 方法", "SIP023 用户名", "状态", "时间", "操作"].map((x) => h("th", null, x)))),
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
        h("div", { class: "empty-icon" }, icon("export", 20)), h("div", { class: "empty-title" }, "没有可导出的节点"),
        h("div", { class: "empty-sub" }, "配置导出按设备或已有节点生成。请先添加并启用设备、授权服务器，或在「已有节点」页手动添加外部节点。"),
        h("div", { class: "row wrap" }, linkButton("前往设备页", "#/devices", "primary"), linkButton("前往已有节点", "#/existing", "")))));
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
      if (snap.overrideActive) return "由输出覆写模式自动生成逐节点 Transit 组";
      if (!sel.policy.enabled) return "未启用";
      if (!snap.anyChainFormat) return "已勾选，但当前格式不支持入口策略（不会写入）";
      if (sel.policy.mode === "include_all") return "include_all（全部非落地节点 + DIRECT）· 落地 " + sel.policy.landing.size + " 个";
      return "selected（指定入口候选 + DIRECT）· 落地 " + sel.policy.landing.size + " / 入口 " + sel.policy.entry.size + " 个";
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
        if (!devices.length) addProblem("没有启用中的设备；请切换为批量导出或使用已有节点");
        else if (!entries.length) addProblem("请选择设备");
        else if (nodeCount === 0) addProblem("请至少勾选一个节点");
      } else {
        if (!sel.batchDevices.size && !existingSelected.length) addProblem("请至少选择一台设备或一个已有节点");
        for (const entry of entries) if (!entry.servers.length) addProblem("设备「" + entry.device.name + "」尚未勾选任何节点");
        if (!entries.length && !existingSelected.length) addProblem("请至少勾选一个节点");
      }
      const overrideGroupClean = sel.overrideGroup.trim() || "Proxies";
      if (sel.override && sel.format !== "mihomo") addProblem("输出覆写配置仅支持 Mihomo YAML");
      if (sel.override && overrideGroupClean.length > 128) addProblem("覆写目标主策略组名称不能超过 128 个字符");
      if (sel.format === "mihomo" && !overrideActive) warnings.push("Mihomo YAML 会为每个节点自动输出 ip-version（双栈/单栈判断），并包含 dns.fake-ip-filter。");
      if (sel.format === "sip002") warnings.push("SIP002 / SIP022 分享链接不包含入口策略信息；SS2022 客户端必须支持 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm，且本机时间与服务器相差不超过约 30 秒。");
      if (sel.format === "shadowrocket") warnings.push("Shadowrocket 兼容格式使用 URL-safe Base64 userinfo（绕过部分版本对百分号编码 SS2022 链接的解析问题），不包含入口策略；请在目标客户端导入后实际验证连通性。");
      if (sel.format === "surge") warnings.push("Surge 需要支持 Shadowsocks 2022 的版本；确保 udp-relay=true 已启用 UDP 中继。");
      if (overrideActive) {
        warnings.push("输出覆写配置：生成 [YAML] 增量补丁，为每个节点创建独立 Transit 组（include-all + 排除自身 + DIRECT），并将节点追加到主策略组「" + overrideGroupClean + "」的 +proxies。");
        if (sel.policy.enabled) warnings.push("已勾选入口策略，但输出覆写配置模式会自动生成逐节点 Transit 组，手动入口策略不会写入。");
      } else {
        if (sel.policy.enabled && !anyChainFormat) warnings.push("已勾选入口策略，但当前所选格式（" + exportFormatName(sel.format) + "）不支持 dialer-proxy / underlying-proxy，入口策略不会写入导出文件。");
        const policyActive = sel.policy.enabled && anyChainFormat;
        if (policyActive) {
          warnings.push("入口策略组「" + (sel.policy.name.trim() || EXPORT_DEFAULT_TRANSIT) + "」（" + (sel.policy.mode === "include_all" ? "include_all" : "selected") + "）仅写入 Mihomo YAML / Surge 文件；非链式格式会自动忽略。");
          if (sel.policy.landing.size === 0) addProblem("已启用入口策略，请至少选择一个落地节点");
          if (sel.policy.mode === "selected") {
            if (sel.policy.entry.size === 0) addProblem("selected 入口策略至少需要选择一个入口候选节点");
            for (const id of sel.policy.entry) if (sel.policy.landing.has(id)) addProblem("落地节点不能同时作为入口候选节点（会形成代理环）");
          }
          const targetIds = [];
          for (const entry of entries) for (const s of entry.servers) targetIds.push(s.id);
          for (const n of existingSelected) targetIds.push(n.id);
          const landingNodes = targetIds.filter((id) => sel.policy.landing.has(id)).length;
          const entryNodes = targetIds.filter((id) => sel.policy.entry.has(id)).length;
          if (sel.policy.mode === "selected" && landingNodes > 0 && entryNodes === 0) addProblem("落地节点缺少可用的入口候选节点（需同时在已选节点中）");
          if (sel.policy.mode === "include_all" && nodeCount > 0 && landingNodes >= nodeCount) addProblem("全部已选节点都是落地节点，include_all 至少需要一个非落地入口候选节点");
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
          }, h("span", { class: "fmt-name" }, f.name), h("span", { class: "fmt-desc" }, f.desc));
        }));
      }

      const modeTabs = h("div", { class: "tabs" },
        h("button", { type: "button", class: "tab" + (sel.mode === "single" ? " active" : ""), "aria-pressed": sel.mode === "single" ? "true" : "false", disabled: !devices.length, onclick: () => { if (!devices.length) { toast("没有启用中的设备，请使用批量导出或前往已有节点页", "warn"); return; } if (sel.mode !== "single") { sel.mode = "single"; paint(); } } }, "单设备导出"),
        h("button", { type: "button", class: "tab" + (sel.mode === "batch" ? " active" : ""), "aria-pressed": sel.mode === "batch" ? "true" : "false", onclick: () => { if (sel.mode !== "batch") { sel.mode = "batch"; paint(); } } }, "批量导出（单文件）"));

      const card1Children = [];
      if (sel.mode === "single") {
        if (devices.length) {
          const deviceSelect = h("select", { class: "select", onchange: (e) => {
            sel.deviceId = e.target.value;
            sel.selected.clear();
            authorizedFor(sel.deviceId).forEach((s) => sel.selected.add(s.id));
            paint();
          } }, devices.map((d) => h("option", { value: d.id, selected: d.id === sel.deviceId }, d.name + "（" + (DEVICE_TYPES[d.type] || d.type) + "）")));
          card1Children.push(h("div", { class: "field" }, h("label", null, "设备"), deviceSelect));
        } else {
          card1Children.push(h("div", { class: "hint" }, "没有启用中的设备；请改用批量导出，或前往「已有节点」页管理外部节点。"));
        }
      } else {
        if (!devices.length) {
          card1Children.push(h("div", { class: "hint" }, "没有启用中的设备；可直接勾选下方已有节点并导出为一个配置文件。"));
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
                h("span", { class: "small muted" }, "  " + (DEVICE_TYPES[d.type] || d.type) + " · " + authD.length + " 个已授权节点"))),
              h("span", { class: "small muted" }, checked ? "已选 " + set.size + " 个节点" : "未选中")));
          });
          card1Children.push(h("div", { class: "field" }, h("label", null, "设备（可多选，合并到同一配置文件）"), h("div", { class: "stack-sm" }, deviceCards)));
        }
        card1Children.push(h("div", { class: "hint" }, "批量导出会把所选设备的节点、下方勾选的已有节点以及入口策略写入同一个配置文件（默认单 YAML），不再拆分为多个文件或 ZIP。"));
      }
      card1Children.push(h("div", { class: "field" }, h("label", null, "配置格式"), formatGrid()));
      const overrideCb = h("input", { type: "checkbox", checked: sel.override, disabled: sel.format !== "mihomo", onchange: (e) => { sel.override = e.target.checked; paint(); } });
      card1Children.push(h("div", { class: "export-policy-panel" },
        h("label", { class: "check" }, overrideCb, h("span", null,
          h("span", { class: "strong" }, "输出覆写配置"),
          h("div", { class: "small muted" }, "生成 [YAML] 增量覆写补丁（proxies+、proxy-groups+、proxy-groups*、dns.fake-ip-filter+），用于合并进已有 Mihomo 配置"))),
        sel.format !== "mihomo" ? h("div", { class: "hint" }, "仅 Mihomo YAML 支持输出覆写配置。") : null,
        sel.override && sel.format === "mihomo" ? h("div", { class: "field" },
          h("label", null, "覆写目标主策略组名称"),
          h("input", { class: "input mono", type: "text", value: sel.overrideGroup, maxlength: 128, placeholder: "Proxies", autocomplete: "off", spellcheck: false, oninput: (e) => { sel.overrideGroup = e.target.value; } }),
          h("div", { class: "hint" }, "所有导出节点会追加到该策略组的 +proxies；默认 Proxies，可填写你现有配置中的主策略组名称。")) : null));
      const card1 = h("div", { class: "card" },
        h("div", { class: "card-head export-card-head" },
          h("div", null, h("div", { class: "card-title" }, "1. 选择导出范围与格式"),
            h("div", { class: "card-sub" }, sel.mode === "single" ? "只导出该设备已授权节点 + 勾选的已有节点" : "多台设备与已有节点一起写入同一个配置文件")),
          modeTabs),
        h("div", { class: "card-body stack" }, card1Children));

      const nodeBody = [];
      if (sel.mode === "single") {
        if (!auth.length) {
          nodeBody.push(h("div", { class: "empty small" }, h("div", { class: "empty-sub" }, "该设备尚无已授权且就绪的托管节点" + (existingNodes.length ? "；你仍可勾选下方已有节点进行导出。" : "。请先在设备或凭据页授权服务器，或在「已有节点」页添加外部节点。"))));
        } else {
          nodeBody.push(h("div", { class: "stack-sm" }, auth.map((s) => {
            const cb = h("input", { type: "checkbox", checked: sel.selected.has(s.id), onchange: (e) => { if (e.target.checked) sel.selected.add(s.id); else sel.selected.delete(s.id); paint(); } });
            return h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
              h("label", { class: "check grow" }, cb, h("span", null,
                h("span", { class: "strong" }, s.name),
                h("span", { class: "mono small muted" }, "  " + (s.public_host || s.host) + ":" + s.proxy_port),
                h("div", { class: "small muted" }, "SIP023 用户由系统生成 · " + (METHOD_LABELS[s.method] || s.method))))));
          })));
        }
      } else {
        const selectedDevs = devices.filter((d) => sel.batchDevices.has(d.id));
        if (!selectedDevs.length) {
          nodeBody.push(h("div", { class: "hint" }, existingNodes.length ? "未选择 RelayCat 设备；将仅导出下方已选的已有节点。" : "请先选择至少一台设备或已有节点。"));
        } else {
          nodeBody.push(h("div", { class: "stack-sm" }, selectedDevs.map((d) => {
            const authD = authorizedFor(d.id);
            if (!sel.batchServers[d.id]) sel.batchServers[d.id] = new Set(authD.map((s) => s.id));
            const set = sel.batchServers[d.id];
            if (!authD.length) return h("div", { class: "card" }, h("div", { class: "card-body small muted" }, d.name + " 尚无已授权且就绪的节点，请先在设备或凭据页授权服务器。"));
            return h("div", { class: "card" },
              h("div", { class: "card-head" },
                h("div", null, h("div", { class: "card-title" }, d.name), h("div", { class: "card-sub" }, "选择此设备要合并导出的节点")),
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
            h("div", null, h("div", { class: "card-title" }, "已有节点（无法管理）"), h("div", { class: "card-sub" }, "手动添加的外部节点，随配置照常导出")),
            h("div", { class: "row wrap" }, badge(sel.existing.size + " / " + existingNodes.length, sel.existing.size ? "info" : "muted"), linkButton("管理", "#/existing", "sm"))),
          h("div", { class: "card-body stack-sm" }, existingNodes.map((n) => {
            const cb = h("input", { type: "checkbox", checked: sel.existing.has(n.id), onchange: (e) => { if (e.target.checked) sel.existing.add(n.id); else sel.existing.delete(n.id); paint(); } });
            return h("label", { class: "check" }, cb, h("span", null,
              h("span", { class: "strong" }, n.name), " ", badge("无法管理", "warn", true),
              h("span", { class: "mono small muted" }, "  " + n.host + ":" + n.port + " · " + n.method)));
          }))));
      }

      if (snap.overrideActive) {
        nodeBody.push(h("div", { class: "export-policy-panel" },
          banner("info", "输出覆写配置已启用", "自动为每个节点生成独立 Transit 组（include-all、exclude-filter 排除自身、包含 DIRECT），并写入 proxies+ / proxy-groups+ / proxy-groups* / dns.fake-ip-filter+；手动入口策略设置不会应用。")));
      } else {
        const policyPanel = (() => {
          const toggle = h("input", { type: "checkbox", checked: sel.policy.enabled, disabled: !snap.anyChainFormat, onchange: (e) => { sel.policy.enabled = e.target.checked; paint(); } });
          const children = [
            h("label", { class: "check" }, toggle, h("span", null,
              h("span", { class: "strong" }, "启用入口策略组（dialer-proxy / underlying-proxy）"),
              h("div", { class: "small muted" }, "Cathrix 风格：生成独立 Transit select 组（含 DIRECT），落地节点经由该组选择入口；Mihomo 生成 dialer-proxy，Surge 生成 underlying-proxy。"))),
          ];
          if (!snap.anyChainFormat) {
            children.push(h("div", { class: "hint" }, "当前所选格式不支持入口策略，仅 Mihomo YAML / Surge 可使用。"));
            if (sel.policy.enabled) children.push(banner("warn", null, "入口策略保持勾选，但不会被写入当前格式文件；切换为 Mihomo / Surge 后将生效。"));
            return h("div", { class: "export-policy-panel" }, children);
          }
          if (!sel.policy.enabled) {
            children.push(h("div", { class: "hint" }, "未启用时直接导出节点本身，不生成入口策略组，也不写入 dialer-proxy / underlying-proxy。"));
            return h("div", { class: "export-policy-panel" }, children);
          }
          children.push(h("div", { class: "form-grid" },
            h("div", { class: "field" },
              h("label", null, "策略组名称"),
              h("input", { class: "input mono", type: "text", value: sel.policy.name, maxlength: "48", placeholder: EXPORT_DEFAULT_TRANSIT, autocomplete: "off", oninput: (e) => { sel.policy.name = e.target.value; } }),
              h("div", { class: "hint" }, "留空使用 " + EXPORT_DEFAULT_TRANSIT + "；不能包含逗号、等号、引号、#、; 或换行，且不能与节点同名。")),
            h("div", { class: "field" },
              h("label", null, "入口策略模式"),
              h("select", { class: "select", onchange: (e) => {
                sel.policy.mode = e.target.value;
                if (sel.policy.mode !== "selected") sel.policy.entry.clear();
                paint();
              } },
                h("option", { value: "include_all", selected: sel.policy.mode === "include_all" }, "include_all（Cathrix 风格：全部非落地节点 + DIRECT）"),
                h("option", { value: "selected", selected: sel.policy.mode === "selected" }, "selected（仅指定入口候选节点 + DIRECT）")))));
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
            targets.push({ id: n.id, name: n.name + "（已有）", host: n.host, port: n.port });
          }
          children.push(h("div", { class: "field" },
            h("label", null, "落地节点（" + sel.policy.landing.size + "）"),
            !targets.length ? h("div", { class: "hint" }, "请先在节点选择中勾选至少一个节点，再选择落地节点。") :
              h("div", { class: "export-check-grid" }, targets.map((t) => {
                const cb = h("input", { type: "checkbox", checked: sel.policy.landing.has(t.id), onchange: (e) => {
                  if (e.target.checked) { sel.policy.landing.add(t.id); sel.policy.entry.delete(t.id); }
                  else sel.policy.landing.delete(t.id);
                  paint();
                } });
                return h("label", { class: "check" }, cb, h("span", null,
                  h("span", { class: "strong" }, t.name),
                  h("span", { class: "mono small muted" }, "  " + t.host + ":" + t.port)));
              })),
            h("div", { class: "hint" }, "落地节点会写入 dialer-proxy / underlying-proxy 指向入口策略组；必须同时在已选节点中。")));
          if (sel.policy.mode === "selected") {
            const candidates = targets.filter((t) => !sel.policy.landing.has(t.id));
            children.push(h("div", { class: "field" },
              h("label", null, "入口候选节点（" + sel.policy.entry.size + "）"),
              !candidates.length ? h("div", { class: "hint" }, "没有可选入口候选；请至少勾选一个非落地节点，或将模式改为 include_all。") :
                h("div", { class: "export-check-grid" }, candidates.map((t) => {
                  const cb = h("input", { type: "checkbox", checked: sel.policy.entry.has(t.id), onchange: (e) => { if (e.target.checked) sel.policy.entry.add(t.id); else sel.policy.entry.delete(t.id); paint(); } });
                  return h("label", { class: "check" }, cb, h("span", null,
                    h("span", { class: "strong" }, t.name),
                    h("span", { class: "mono small muted" }, "  " + t.host + ":" + t.port)));
                })),
              h("div", { class: "hint" }, "入口候选节点列入 Transit select 组（末尾附 DIRECT）；selected 模式至少选择一个，且不能与落地节点重合。")));
          }
          return h("div", { class: "export-policy-panel" }, children);
        })();
        nodeBody.push(policyPanel);
      }

      const card2 = h("div", { class: "card" },
        h("div", { class: "card-head" },
          h("div", null, h("div", { class: "card-title" }, "2. 选择节点与入口策略"),
            h("div", { class: "card-sub" }, snap.entries.length ? snap.entries.map((e) => e.device.name + " " + e.servers.length + " 个节点").join(" · ") + (snap.existingSelected.length ? " · 已有节点 " + snap.existingSelected.length + " 个" : "") : (snap.existingSelected.length ? "已有节点 " + snap.existingSelected.length + " 个" : "尚未选择节点")))),
        h("div", { class: "card-body stack" }, nodeBody));

      const summaryRows = [];
      if (sel.mode === "single") {
        summaryRows.push(kv("设备", device ? device.name : "—"));
        summaryRows.push(kv("格式", exportFormatName(sel.format)));
        summaryRows.push(kv("节点数量", String(snap.nodeCount)));
        if (snap.existingSelected.length) summaryRows.push(kv("其中已有节点", String(snap.existingSelected.length)));
        summaryRows.push(kv("输出模式", snap.overrideActive ? "覆写配置 ([YAML] · 目标组 " + snap.overrideGroupClean + ")" : "完整配置"));
        summaryRows.push(kv("入口策略", policySummaryText(snap)));
        summaryRows.push(kv("导出范围", "仅此设备已选托管节点与所选已有节点"));
      } else {
        summaryRows.push(kv("导出模式", "批量导出（写入同一文件）"));
        summaryRows.push(kv("设备", snap.entries.map((e) => e.device.name).join("、") || "—"));
        summaryRows.push(kv("格式", exportFormatName(sel.format)));
        summaryRows.push(kv("节点数量", String(snap.nodeCount)));
        if (snap.existingSelected.length) summaryRows.push(kv("其中已有节点", String(snap.existingSelected.length)));
        summaryRows.push(kv("输出模式", snap.overrideActive ? "覆写配置 ([YAML] · 目标组 " + snap.overrideGroupClean + ")" : "完整配置"));
        summaryRows.push(kv("入口策略", policySummaryText(snap)));
        summaryRows.push(kv("导出范围", "仅所选设备节点与所选已有节点"));
      }
      const summary = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, "导出摘要")),
        h("div", { class: "card-body stack" },
          h("div", { class: "kv-table" }, summaryRows),
          snap.warnings.length ? h("div", { class: "stack-sm" }, snap.warnings.map((w) => banner("warn", null, w))) : null,
          snap.problems.length ? h("div", { class: "stack-sm" }, snap.problems.map((p) => banner("danger", null, p))) : null,
          banner("danger", "导出的文件包含明文代理密钥", "导出前会再次确认。导出内容只保存在当前页面内存与本机下载文件中；请勿上传到网盘、聊天工具或在线订阅转换服务。下载后建议执行 chmod 600 <文件>。"),
          button(sel.mode === "batch" ? "批量导出明文配置…" : "导出明文配置…", "primary", openExportConfirm, { disabled: snap.problems.length > 0, icon: "export" }),
          snap.problems.length ? h("div", { class: "hint" }, "请先解决上方红色提示后再导出。") : null,
          h("div", { class: "hint" }, "所有配置均在本机生成，不会上传到任何第三方订阅转换服务。")));

      host.appendChild(h("div", { class: "export-layout" }, h("div", { class: "stack" }, card1, card2), summary));
    }

    function openExportConfirm() {
      const snap = makeSnapshot();
      if (snap.problems.length) { toast(snap.problems[0], "error"); paint(); return; }
      const isBatch = sel.mode === "batch";
      const rows = isBatch
        ? [
          kv("导出模式", "批量导出（写入同一文件）"),
          kv("设备", snap.entries.map((e) => e.device.name).join("、") || "—"),
          kv("格式", exportFormatName(sel.format)),
          kv("节点数量", String(snap.nodeCount)),
          kv("其中已有节点", String(snap.existingSelected.length)),
          kv("输出模式", snap.overrideActive ? "覆写配置 ([YAML] · 目标组 " + snap.overrideGroupClean + ")" : "完整配置"),
          kv("入口策略", policySummaryText(snap)),
        ]
        : [
          kv("设备", snap.entries[0].device.name),
          kv("格式", exportFormatName(sel.format)),
          kv("节点数量", String(snap.nodeCount)),
          kv("其中已有节点", String(snap.existingSelected.length)),
          kv("输出模式", snap.overrideActive ? "覆写配置 ([YAML] · 目标组 " + snap.overrideGroupClean + ")" : "完整配置"),
          kv("入口策略", policySummaryText(snap)),
        ];
      confirmDialog({
        title: isBatch ? "确认批量导出明文代理配置" : "确认导出明文代理配置",
        body: [
          banner("danger", "即将生成包含明文密钥的配置文件", "配置包含服务器凭据、用户 PSK 或已有节点密码，可直接用于连接代理服务器。请确保当前屏幕与下载目录由你本人控制。"),
          h("div", { class: "kv-table" }, rows),
          snap.overrideActive ? banner("info", null, "将输出 [YAML] 增量覆写配置，用于合并进已有 Mihomo 配置文件。") : null,
        ],
        confirmLabel: isBatch ? "确认并生成单文件" : "确认并导出明文配置",
        danger: true,
        requireText: "EXPORT",
        requireHint: isBatch ? "输入 EXPORT 以确认批量导出明文秘密配置" : "输入 EXPORT 以确认导出明文秘密配置",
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
    const area = h("textarea", { class: "code-area", readonly: true, spellcheck: false, "aria-label": "导出的客户端配置" });
    area.value = res.content;
    const warnings = res.warnings || [];
    const copyBtn = button("复制内容", "", async () => { const ok = await copyText(area.value); toast(ok ? "已复制到剪贴板" : "复制失败，请手动选择文本复制", ok ? "info" : "error"); }, { icon: "copy" });
    const dlBtn = button("下载文件", "primary", () => downloadText(res.filename, res.content, res.content_type), { icon: "export" });
    const closeBtn = button("关闭并清除", "", () => modal.close());
    const modal = openModal({
      title: "配置已生成", subtitle: res.filename, size: "wide", dismissible: false,
      body: [
        warnings.length ? h("div", { class: "stack-sm" }, warnings.map((w) => banner("warn", null, w))) : null,
        banner("danger", "此内容包含明文密钥", "仅保存在当前页面内存中；关闭此窗口后即从界面清除。请妥善保管下载后的文件（建议 chmod 600，覆写配置请合并到你的本地 Mihomo 配置文件），不要上传到第三方订阅转换服务。"),
        area,
      ],
      footer: [closeBtn, copyBtn, dlBtn],
      onClose: () => { area.value = ""; res.content = ""; },
    });
    downloadText(res.filename, res.content, res.content_type);
    toast("已生成 " + res.filename + "，并触发浏览器下载", "info", 5000);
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

    function targetLabel(t) {
      const parts = [];
      if (t.server_id) parts.push(serverName[t.server_id] || ("服务器 " + shortId(t.server_id)));
      if (t.device_id) parts.push(deviceName[t.device_id] || ("设备 " + shortId(t.device_id)));
      if (!parts.length && t.credential_id) parts.push("凭据 " + shortId(t.credential_id));
      return parts.join(" · ") || "—";
    }
    function paint() {
      clear(container);
      const filtered = tasks.filter((t) => state.taskFilter === "all" ? true : state.taskFilter === "active" ? (t.status === "running" || t.status === "queued") : t.status === state.taskFilter);
      const tabs = h("div", { class: "tabs" },
        [["all", "全部"], ["active", "进行中"], ["succeeded", "成功"], ["failed", "失败"]].map(([k, label]) =>
          h("button", { type: "button", class: "tab" + (state.taskFilter === k ? " active" : ""), onclick: () => { state.taskFilter = k; paint(); } }, label + "（" + (k === "all" ? tasks.length : k === "active" ? tasks.filter((t) => t.status === "running" || t.status === "queued").length : tasks.filter((t) => t.status === k).length) + "）")));
      const head = h("div", { class: "row between wrap" },
        h("div", null, h("div", { class: "card-title" }, "部署任务队列"), h("div", { class: "card-sub" }, "并发上限 2；任务进度自动刷新。每次配置部署均经过验证，失败时自动回滚并记录原因")),
        h("div", { class: "row wrap" }, data.active ? h("div", { class: "row small muted" }, spinner(), "任务执行中") : badge("队列空闲", "muted"), tabs));
      if (!filtered.length) {
        container.appendChild(h("div", { class: "card" }, h("div", { class: "card-head no-border" }, head),
          h("div", { class: "empty" }, h("div", { class: "empty-icon" }, icon("tasks", 20)), h("div", { class: "empty-title" }, "没有符合条件的任务"), h("div", { class: "empty-sub" }, "安装 sing-box、授权设备、轮换密钥等操作都会生成可审计的部署任务。"))));
        return;
      }
      const rows = filtered.map((t) => h("tr", null,
        h("td", null, h("div", { class: "row" }, (t.status === "running" || t.status === "queued") ? spinner() : null, taskStatusBadge(t.status))),
        h("td", null, h("div", { class: "cell-title" }, t.title || "—"), h("div", { class: "cell-sub mono" }, TASK_TYPE_LABELS[t.type] ? TASK_TYPE_LABELS[t.type] + " · " + t.type : t.type)),
        h("td", null, targetLabel(t)),
        h("td", { class: "small" }, t.status === "failed" ? h("div", { class: "error-text" }, t.error || "任务失败", t.rolled_back ? h("div", { class: "strong mt-1" }, "远端配置已自动回滚（rolled_back）") : null) : h("span", { class: "soft" }, t.message || "—")),
        h("td", { class: "nowrap small" }, fmtTime(t.created_at, true)),
        h("td", { class: "nowrap small" }, fmtDuration(t.started_at || t.created_at, t.finished_at)),
        h("td", null, button("详情", "sm", () => showTaskDetail(t, targetLabel(t))))));
      container.appendChild(h("div", { class: "card" },
        h("div", { class: "card-head" }, head),
        h("div", { class: "table-wrap" }, h("table", { class: "data" },
          h("thead", null, h("tr", null, ["状态", "任务", "对象", "进度 / 错误", "创建时间", "耗时", ""].map((x) => h("th", null, x)))),
          h("tbody", null, rows)))));
      if (data.active) container.appendChild(h("div", { class: "small muted row" }, spinner(), "检测到进行中的任务，列表将自动刷新…"));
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
  function showTaskDetail(t, target) {
    let resultText = "—";
    if (t.result && Object.keys(t.result).length) { try { resultText = JSON.stringify(t.result, null, 2); } catch (e) { resultText = String(t.result); } }
    const body = h("div", { class: "stack" },
      h("div", { class: "kv-table" },
        kv("任务 ID", h("span", { class: "mono break" }, t.id)),
        kv("类型", h("span", { class: "mono" }, t.type)),
        kv("状态", taskStatusBadge(t.status)),
        kv("对象", target),
        kv("创建时间", fmtTime(t.created_at, true)),
        kv("开始时间", fmtTime(t.started_at, true)),
        kv("完成时间", fmtTime(t.finished_at, true)),
        kv("耗时", fmtDuration(t.started_at || t.created_at, t.finished_at)),
        kv("进度信息", t.message || "—")),
      t.status === "failed" ? banner("danger", t.rolled_back ? "任务失败 · 远端配置已自动回滚" : "任务失败", t.error || "未知错误") : null,
      h("div", { class: "field" }, h("label", null, "结果（非敏感部署元数据）"), h("pre", { class: "secret-box" }, resultText)));
    const modal = openModal({ title: t.title || "任务详情", subtitle: TASK_TYPE_LABELS[t.type] || t.type, size: "wide", body, footer: [button("关闭", "primary", () => modal.close())] });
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
        return (ev.action + " " + ev.resource_type + " " + ev.resource_id + " " + JSON.stringify(ev.details || {})).toLowerCase().includes(text);
      });
      if (!filtered.length) {
        rowsHost.appendChild(h("tr", null, h("td", { colspan: "5" }, h("div", { class: "empty" }, h("div", { class: "empty-title" }, "没有匹配的审计事件"), h("div", { class: "empty-sub" }, "调整筛选条件或等待新的安全事件。")))));
      } else {
        for (const ev of filtered) {
          const detail = fmtJSON(ev.details || {});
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
        const btn = button("加载更早的事件", "", async () => {
          const last = state.auditEvents[state.auditEvents.length - 1];
          if (!last) return;
          setBusy(btn, true, "加载中…");
          try {
            const d = await api("GET", "/api/audit?limit=200&before_id=" + encodeURIComponent(String(last.id)));
            const evs = d.events || [];
            state.auditEvents = state.auditEvents.concat(evs); state.auditHasMore = evs.length >= 200; paintRows();
          } catch (e) { setBusy(btn, false); handleActionError(e); }
        });
        moreHost.appendChild(btn);
      } else if (state.auditEvents.length > 0) {
        moreHost.appendChild(h("span", { class: "small muted" }, "已加载全部 " + state.auditEvents.length + " 条审计事件"));
      }
    }
    const search = h("input", { class: "input search-input", type: "search", placeholder: "筛选动作、资源或详情…", value: state.auditText,
      oninput: (e) => { state.auditText = e.target.value; paintRows(); } });
    const tabs = h("div", { class: "tabs" }, [["all", "全部"], ["success", "成功"], ["failure", "失败"], ["denied", "拒绝"]].map(([k, label]) =>
      h("button", { type: "button", class: "tab" + (state.auditOutcome === k ? " active" : ""), onclick: (e) => { state.auditOutcome = k; tabs.querySelectorAll(".tab").forEach((b) => b.classList.remove("active")); e.currentTarget.classList.add("active"); paintRows(); } }, label)));
    content.replaceChildren(h("div", { class: "card" },
      h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, "审计日志"), h("div", { class: "card-sub" }, "只追加写入 SQLite；不记录密码、PSK、SSH 私钥、恢复码或 Cookie。最新事件在前")),
        h("div", { class: "row wrap" }, tabs, search)),
      h("div", { class: "table-wrap" }, h("table", { class: "data" },
        h("thead", null, h("tr", null, ["时间", "动作", "资源", "结果", "详情（自动脱敏）"].map((x) => h("th", null, x)))), rowsHost)),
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
    const preset = [{ v: 300, l: "5 分钟" }, { v: 900, l: "15 分钟（默认）" }, { v: 1800, l: "30 分钟" }, { v: 3600, l: "1 小时" }, { v: 14400, l: "4 小时" }];
    const current = state.autoLockSeconds;
    if (!preset.some((p) => p.v === current) && current >= 60) preset.push({ v: current, l: autoLockText(current) + "（当前）" });
    preset.forEach((p) => autoSel.appendChild(h("option", { value: String(p.v), selected: p.v === current }, p.l)));
    const autoBtn = button("保存自动锁定时间", "primary", async () => {
      setBusy(autoBtn, true, "保存中…");
      try { const res = await api("PUT", "/api/settings/security", { auto_lock_seconds: parseInt(autoSel.value, 10) }); state.autoLockSeconds = res.auto_lock_seconds; updateVaultPill(); toast("自动锁定时间已更新为 " + autoLockText(res.auto_lock_seconds)); setBusy(autoBtn, false); }
      catch (e) { setBusy(autoBtn, false); handleActionError(e); }
    });
    const v1Slots = slots.filter((s) => s.kind === "password");
    const vaultCard = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, "Vault 与自动锁定")),
      h("div", { class: "card-body stack" },
        h("div", { class: "kv-table" },
          kv("Vault 状态", badge("已解锁", "success")),
          kv("存储格式", "Envelope Encryption · v" + (state.status ? state.status.vault_format_version : 1)),
          kv("主密钥", "随机 256-bit，仅存于本进程内存；锁定后擦除（Go GC 下为尽力而为）"),
          kv("密码 KDF", v1Slots.length && v1Slots[0].kdf ? v1Slots[0].kdf : "Argon2id（参数随槽位记录）"),
          kv("记录加密", "XChaCha20-Poly1305 · 每次加密使用新鲜 192-bit nonce · AAD 绑定版本/类型/ID")),
        h("div", { class: "inline-form" }, h("div", { class: "field" }, h("label", null, "空闲自动锁定"), autoSel), autoBtn),
        h("div", { class: "hint" }, "自动锁定由后台定时器执行；有部署任务运行时不会触发。锁定会清除主密钥、注销全部会话，但不会停止远程 sing-box 服务。")));

    // Change password form
    const curPw = h("input", { class: "input", type: "password", autocomplete: "current-password", placeholder: "当前 Vault 密码" });
    const newPw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: "至少 12 个字符" });
    const cfPw = h("input", { class: "input", type: "password", autocomplete: "new-password", placeholder: "再次输入新密码" });
    const pwErr = errorBox();
    const pwBtn = button("修改密码并轮换会话", "primary", async () => {
      hideError(pwErr);
      if (Array.from(newPw.value).length < 12) { showError(pwErr, "新密码至少需要 12 个字符。"); return; }
      if (newPw.value !== cfPw.value) { showError(pwErr, "两次输入的新密码不一致。"); return; }
      setBusy(pwBtn, true, "正在重新包装 Master Key…");
      try {
        await api("POST", "/api/vault/change-password", { current_password: curPw.value, new_password: newPw.value, confirm_password: cfPw.value });
        curPw.value = newPw.value = cfPw.value = "";
        setBusy(pwBtn, false); toast("密码已修改；仅重新包装 Master Key，业务记录密文未变，其他会话已失效");
      } catch (e) { setBusy(pwBtn, false); handleActionError(e, pwErr); }
    });
    const pwCard = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", { class: "card-title" }, "修改 Vault 密码")),
      h("div", { class: "card-body stack" },
        banner("info", "只重新包装 Master Key", "修改密码会用 Argon2id 和新盐派生新 KEK 重新包装同一个随机 Master Key，不重新加密任何业务记录；完成后当前会话自动轮换，其他会话全部失效。"),
        h("div", { class: "field" }, h("label", null, "当前密码"), curPw),
        h("div", { class: "form-grid" }, h("div", { class: "field" }, h("label", null, "新密码"), newPw), h("div", { class: "field" }, h("label", null, "确认新密码"), cfPw)),
        pwErr, h("div", { class: "form-actions" }, pwBtn)));

    // Unlock methods list
    const removeSlot = (slot) => confirmDialog({
      title: "删除解锁方式：" + slotKindLabel(slot.kind) + " · " + slot.label,
      body: [h("p", null, "删除后该解锁方式将无法再用于解锁 Vault。若它是最后一个有效槽位，RelayCat 会拒绝删除以防止 Vault 永久丢失。")],
      confirmLabel: "删除解锁方式", danger: true, requireText: "REMOVE", requireHint: "输入 REMOVE 以确认删除",
      onConfirm: async () => { await api("DELETE", "/api/vault/slots/" + encodeURIComponent(slot.id)); },
      onSuccess: () => { toast("解锁方式已删除"); loadRouteFromHash(true); },
    });
    const slotRows = slots.map((slot) => h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
      h("div", { class: "grow" },
        h("div", { class: "row wrap" }, badge(slotKindLabel(slot.kind), slot.kind === "password" ? "success" : slot.kind === "recovery" ? "info" : "warn", true), h("span", { class: "strong" }, slot.label || slotKindLabel(slot.kind))),
        h("div", { class: "small muted mt-1" }, "槽位 ID " + slot.id + " · 创建 " + fmtTime(slot.created_at ? new Date(slot.created_at * 1000) : null) + " · 最近使用 " + fmtTime(slot.last_used_at ? new Date(slot.last_used_at * 1000) : null)),
        slot.kdf ? h("div", { class: "small muted" }, slot.kdf) : null),
      slot.kind === "password" ? h("span", { class: "small muted" }, "通过「修改密码」轮换") : button("删除", "sm danger", () => removeSlot(slot), { icon: "trash", iconSize: 14 }))));
    const slotsCard = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, "已注册的解锁方式"), h("div", { class: "card-sub" }, slots.length + " 个 Key Slot · 可随时添加、撤销和替换；禁止删除最后一个有效槽位"))),
      h("div", { class: "card-body stack-sm" }, slotRows));

    // Capability map & add methods
    const capByKind = Object.fromEntries(caps.map((c) => [c.kind, c]));
    function addSlotButton(kind, labelPlaceholder, defaultLabel, needsTouch) {
      const cap = capByKind[kind] || { available: false, reason: "当前构建未报告此能力" };
      const labelInput = h("input", { class: "input", type: "text", value: defaultLabel, maxlength: 128, disabled: !cap.available });
      const btn = button("注册 " + capName(kind) + " 槽位", "primary", async () => {
        setBusy(btn, true, needsTouch ? "请触摸 YubiKey…" : "正在执行硬件操作…");
        try {
          const res = await api("POST", "/api/vault/slots", { kind, label: labelInput.value.trim() || defaultLabel }, {});
          toast(res.notice || (capName(kind) + " 槽位已注册"));
          loadRouteFromHash(true);
        } catch (e) { setBusy(btn, false); handleActionError(e); }
      }, { disabled: !cap.available });
      const panel = h("div", { class: "card" }, h("div", { class: "card-body stack-sm" },
        h("div", { class: "row between" }, h("div", { class: "strong" }, capName(kind)), badge(cap.available ? "运行时可用" : "不可用", cap.available ? "success" : "muted")),
        cap.available ? banner("success", null, cap.detail || "硬件能力可用") : banner("warn", "不支持或不可用", cap.reason || "当前平台不支持此解锁方式"),
        kind === "yubikey" ? h("div", { class: "hint" }, "使用前请自行在 YubiKey OTP 槽位 2 配置 HMAC-SHA1 challenge-response（例如 ykman otp chalresp --generate --touch 2）。RelayCat 不会写入或修改你的 YubiKey 配置；注册与解锁需要插入同一支 YubiKey 并触摸。") : null,
        kind === "secure_enclave" ? h("div", { class: "hint" }, "使用 Secure Enclave 生成不可导出的 P-256 密钥，以 ECDH + HKDF-SHA256 包装主密钥；每次解锁需要通过 Touch ID 或系统登录密码确认（UserPresence）。不需要也不依赖服务器的 ECDSA P-521 SSH 私钥；密钥令牌绑定当前 Mac，无法迁移。") : null,
        h("div", { class: "inline-form" }, h("div", { class: "field" }, h("label", null, "槽位标签"), labelInput), btn)));
      return panel;
    }
    const recBtn = button("生成恢复码", "primary", () => {
      const errBox = errorBox();
      confirmDialog({
        title: "生成一次性恢复码", body: [h("p", null, "恢复码是一个随机 256-bit 密钥，可离线保存并直接解锁 Vault。它只会在生成后显示一次，RelayCat 不会保存明文恢复码。"), errBox],
        confirmLabel: "生成恢复码",
        onConfirm: async () => {
          const res = await api("POST", "/api/vault/slots", { kind: "recovery", label: "离线恢复码" });
          showOneTimeSecret(res); loadRouteFromHash(true); return res;
        },
      });
    });
    const recoveryPanel = h("div", { class: "card" }, h("div", { class: "card-body stack-sm" },
      h("div", { class: "row between" }, h("div", { class: "strong" }, "恢复码"), badge("可选", "info")),
      h("div", { class: "hint" }, "适合离线保存的应急解锁方式。生成后只显示一次；可随时像其他槽位一样撤销。"), h("div", { class: "row" }, recBtn)));
    const addCard = h("div", { class: "card" }, h("div", { class: "card-head" }, h("div", null, h("div", { class: "card-title" }, "添加解锁方式"), h("div", { class: "card-sub" }, "硬件解锁必须真正执行硬件保护的密码学操作；运行时能力检测会如实显示不可用原因"))),
      h("div", { class: "card-body stack" }, h("div", { class: "grid grid-2" }, addSlotButton("yubikey", "", "YubiKey 5", true), addSlotButton("secure_enclave", "", "内置 Secure Enclave", false)), recoveryPanel));

    const lockCard = h("div", { class: "card" }, h("div", { class: "card-body row between wrap" },
      h("div", null, h("div", { class: "card-title" }, "手动锁定"), h("div", { class: "card-sub" }, "立即清除内存主密钥并注销所有 Dashboard 会话；远程 sing-box 服务继续独立运行。")),
      button("锁定 Vault", "danger", lockVaultAction, { icon: "lock" })));

    content.replaceChildren(h("div", { class: "grid grid-2" }, vaultCard, pwCard), slotsCard, addCard, lockCard);
  }

  function showOneTimeSecret(res) {
    const code = res.one_time_secret || "";
    const box = h("div", { class: "secret-box" }, code);
    const copyBtn = button("复制恢复码", "", async () => { const ok = await copyText(code); toast(ok ? "恢复码已复制" : "复制失败，请手动选择复制", ok ? "info" : "error"); }, { icon: "copy" });
    let saved = false;
    const closeBtn = button("我已离线保存", "primary", () => { saved = true; modal.close(); });
    closeBtn.disabled = true;
    const cb = h("input", { type: "checkbox", onchange: (e) => { closeBtn.disabled = !e.target.checked; } });
    const modal = openModal({
      title: "一次性恢复码", subtitle: res.slot && res.slot.label ? res.slot.label : "离线恢复码", dismissible: false, size: "wide",
      body: [
        banner("danger", "只显示这一次", "关闭此窗口后将无法再次查看此恢复码。任何获得它的人都可以解锁你的 Vault，请离线妥善保存（例如密码管理器或离线纸质备份），不要截图上传或发送到聊天工具。"),
        box,
        h("label", { class: "check" }, cb, h("span", null, "我已将恢复码保存在安全位置")),
      ],
      footer: [copyBtn, closeBtn],
      onClose: () => { if (!saved) box.textContent = ""; },
    });
  }

  // ---------------------------------------------------------------------------
  // Start
  // ---------------------------------------------------------------------------
  boot();
})();
