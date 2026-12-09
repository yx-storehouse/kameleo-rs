/* ==========================================================================
   Kameleo Local Rust Edition — RoxyBrowser v4.1.4 1:1 Interactive Controller
   Zero inline JS/handlers -> 100% compliant with kameleo-server strict CSP.
   Hardened against non-string DB fields, DOM XSS, and running-profile races.
   ========================================================================== */

(function () {
  "use strict";

  const A = window.RoxyAdapter;
  const $ = (s, root = document) => root.querySelector(s);
  const $$ = (s, root = document) => Array.from(root.querySelectorAll(s));

  // Roxy component.rainbow: the 8 colour labels, the same in every theme (the neutral grey is drawn
  // #6a757c in dim/dark through the .is-neutral class). Used for window colours and tag colours.
  const RAINBOW = Object.freeze([
    { val: "#f53838", label: "红色" },
    { val: "#fd9f12", label: "橙色" },
    { val: "#ffdd19", label: "黄色" },
    { val: "#1dc94d", label: "绿色" },
    { val: "#11a3fd", label: "蓝色" },
    { val: "#0064d6", label: "靛蓝" },
    { val: "#9747ff", label: "紫色" },
    { val: "#afb7bb", label: "灰色" },
  ]);
  const NEUTRAL_COLOR = "#afb7bb";
  const LIGHT_COLORS = new Set(["#ffdd19"]); // a selected mark on these needs a dark check
  const TAG_PALETTE = RAINBOW.map((c) => c.val);
  const DEFAULT_TAG_COLOR = "#11a3fd";
  const WIN_COLORS = [{ val: "", label: "清除颜色" }, ...RAINBOW];
  // Colours stored by earlier versions (old window marks and old tag palette) -> nearest rainbow colour.
  const LEGACY_COLOR_MAP = Object.freeze(Object.assign(Object.create(null), {
    "#ef4444": "#f53838", "#f59e0b": "#fd9f12", "#22c55e": "#1dc94d", "#38bdf8": "#11a3fd",
    "#818cf8": "#0064d6", "#8b949e": "#afb7bb", "#7c3aed": "#9747ff",
    "#f04438": "#f53838", "#8b5cf6": "#9747ff", "#6366f1": "#0064d6",
  }));

  const ALL_FOLDER = "";
  const PAGE_SIZE_OPTIONS = Object.freeze([5, 10, 20, 50, 100, 500]); // matches #pg-size and adapter PAGE_SIZES
  const HEX_COLOR_RE =/^(?:#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6}|#[0-9a-fA-F]{8})$/;

  const state = {
    profiles: [],
    recycleBin: [],
    trashMode: "unknown", // the engine's recycle bin: server (/api/trash) | legacy (config snapshots) | unknown
    recycleBusy: false,
    recycleBusyIds: new Map(), // bin row id -> "restore" | "purge" while the engine works on it
    runWarnShown: Object.create(null), // id -> startedAt of the run whose start warnings were shown
    runWarnList: Object.create(null), // id -> { key, list }: this page's start answer warnings (fallback when the status has none)
    folders: [],
    kernels: [],
    health: null,
    activeNav: "windows",
    activeTab: "all",
    activeViewFilters: null,
    // Tri-state sort: "" = none (default order: 编号 newest first), else asc / desc on sortKey.
    sortKey: "",
    sortDir: "",
    page: 1,
    pageSize: 20, // restored from extras.pageSize in start()
    selected: new Set(),
    anchorId: null, // Shift-range anchor (row id, never an index); reset when the view changes
    rangeBase: null, // selection outside the current Shift range (Set); each extension replaces the range
    rangeSel: null, // selection right after the last anchor / range step (detects changes made elsewhere)
    lastViewSig: "",
    pageIds: [], // row ids of the rendered page, in display order (range selection, keyboard)
    focusRowId: null, // roving tabindex target in #profiles-tbody
    ctxRowId: null, // row highlighted (.is-ctx) while its context menu / quick menu is open
    busyIds: new Set(),
    busyKind: Object.create(null), // id -> "start" | "stop" while busy
    launchErr: Object.create(null), // id -> { msg, level: "err" | "warn" } until the next start
    launchErrId: null,
    loaded: false, // false until the first refreshAll settles (skeleton rows meanwhile)
    loadError: "",
    refreshing: false,
    refreshQueued: false,
    refreshBtns: new Set(), // refresh buttons showing the in-flight manual refresh (owner clears them)
    lastRefreshAt: 0,
    sortClickBlockedUntil: 0, // a column-resize drag swallows the click that ends it
    tipTimer: null,
    tipAnchor: null,
    testingAllProxies: false,
    testingProxyIds: new Set(),
    testingPoolIds: new Set(), // proxy-pool entry ids with a 测活 in flight (proxies page)
    rotatingProxy: new Set(), // rotKey()s with a 刷新代理 IP in flight: one per window / pool entry
    sysProxySeq: 0, // 系统设置 › 刷新代理 IP status reads: only the newest one of an opening shows
    sysProxy: { loading: false, data: null }, // its last answer (null: failed / none yet)
    updater: {
      config: null, // masked GET/PUT /api/update/config answer (NEVER holds Bearer token)
      configDirty: false,
      configSeq: 0,
      wasSupported: false,
      saving: false,
      checking: false,
      clearingToken: false,
      check: null, // last successful POST /api/update/check response
      checkAt: 0,
      error: "",
      lastErrRoute: "",
      status: null, // last GET /api/update/status response
      statusAt: 0,
      pollTimer: 0,
      pollInFlight: false,
      lastDoneJobId: "",
      restarting: false,
      restartTimer: 0,
      autoChecked: false,
      hasAvailable: false,
      selectedRoute: "auto",
      applyingComp: "",
      rollingBackComp: "",
    },
    deletingKernelIds: new Set(),
    syncLive: {
      status: null,
      monitors: [],
      monitorsLoaded: false,
      monitorsLoading: false,
      pollTimer: 0,
      pollInFlight: false,
      busy: false,
      bcastBusy: false,
      optTimer: 0,
      wasActive: false,
      lastStopKey: "",
    },
    cdp: {
      subTab: "gateway",
      snippetTab: "playwright-chroma",
      snippetProfileId: "",
      ports: Object.create(null),
      portFetching: new Set(),
    },
    scripts: {
      loaded: false,
      loading: false,
      remoteBlocked: false,
      runtimes: null,
      runtimesLoading: false,
      templates: [],
      items: [],
      selectedId: "",
      dirty: false,
      saving: false,
      deleting: false,
      starting: false,
      stopping: false,
      selectedTargets: new Set(),
      runs: [],
      activeRunId: "",
      activeRun: null,
      logEntries: [],
      nextSeq: 0,
      truncated: false,
      clearedBeforeSeq: 0,
      logFilterProfileId: "",
      autoScroll: true,
      pollTimer: 0,
      pollInFlight: false,
      pollRunId: "",
      loadSeq: 0,
      runLogSeq: 0,
    },
    legacyBusy: false, // 原版迁移 import in flight (re-entry guard)
    legacyImported: false, // an import ran in this session: hide the header hint dot
    flashIds: new Set(),
    proxyLatency: Object.create(null),
    ctxId: null,
    pxMenuId: null,
    acctMenuId: null,
    inspId: null,
    inspReqSeq: 0,
    editingFp: null,
    editingProfile: null,
    editingInitial: null,
    editingFpRerolled: false,
    editingUaDirty: false,
    editorOpenSeq: 0,
    fpReqSeq: 0,
    pendingFpPromise: null,
    pendingFpKey: "",
    lastProxyGeo: null,
    lastProxyGeoKey: "",
    edGeoSyncedKey: "", // proxy sig whose 同步出口 Geo values were applied in the open editor
    edUaBase: "", // the UA the editor last wrote itself (generated / loaded); a manual edit differs from it
    edTestSeq: 0,
    epLastGeo: null,
    epLastGeoKey: "",
    epSyncGeoFlag: false,
    epIpVer: "ipv4",
    epTestSeq: 0,
    cookieProfileId: null,
    cookieModalReqSeq: 0,
    cookiePageReqSeq: 0,
    cookiePageLoadedId: "",
    popNoteId: null,
    popTagId: null,
    popTagColor: DEFAULT_TAG_COLOR,
    popNoteOrig: "",
    popNoteDrafts: Object.create(null), // id → quick-note text whose save failed after the popover closed
    popTrigger: null, // element that opened the current popover (focus leaving to it is not a dismissal)
    ctxIds: [], // rows the open context menu acts on: the right-clicked row, or the whole selection
    menuReturnFocus: null, // element focused before a menu opened (keyboard users get it back)
    menuReturnKey: null, // its { rowId, key } when it is in a list row (found again after a re-render)
    menuKbdItem: null, // keyboard cursor (.is-focus) inside the open menu
    filteredCount: 0, // rows in the current filtered list (batch bar "n / total")
    editorFormSig: "", // #drawer-editor form values when it opened (backdrop-click discard guard)
    editorLoading: 0,
    editorTriggers: new Set(), // buttons showing .is-loading for a pending openEditor
    cmdIndex: 0,
    cmdItems: [],
    cmdRanAt: -1e9, // performance.now() of the last palette command run by Enter (double-Enter guard)
    actionModalSubmit: null,
    actionModalBusy: false, // #btn-ma-confirm submit in flight (re-entry guard)
    actionModalEnter: true, // Enter in a field of #modal-action confirms (false for irreversible actions)
    batchBusy: false, // a batch-bar action in flight (re-entry guard)
    refreshSeq: 0, // refreshAll request order: an older snapshot never overwrites a newer one
    appliedRefreshSeq: 0,
    pollInFlight: false, // the 5s background poll never stacks requests
    pollFailures: 0, // consecutive failed refreshes (2+ = engine offline banner)
    engineOffline: false,
    pendingRowFocus: null, // { rowId, key }: re-focus that row control once it is usable again
    tagOverlay: Object.create(null), // id -> Map(tag -> on): quick-tag toggles still being saved
    tagPending: Object.create(null), // id -> count of quick-tag saves in flight
    resizingCol: false,
    ttTimer: null,
    ttAnchor: null,
    ttHoverSeq: 0,
    overlayStack: [],
    lastTbodyHtml: "",
    lastTheadSig: "",
    lastStorageErrAt: 0,
    savingEditor: false,
    savingEditProxy: false,
    quickCreating: false,
    qpPwAck: "", // 快速创建偏好: the changed endpoint the user confirmed to save without a password
    acctRenderSeq: 0,
  };

  // --------------------------------------------------------------------------
  // Defensive Type Guards, Safe Dictionaries, Escaping & Vector Icons
  // --------------------------------------------------------------------------
  function hasOwn(obj, key) {
    return obj != null && Object.prototype.hasOwnProperty.call(obj, key);
  }

  function safeGet(obj, key, fallback = undefined) {
    return hasOwn(obj, key) ? obj[key] : fallback;
  }

  function safeSet(obj, key, val) {
    if (!obj || typeof obj !== "object") return;
    Object.defineProperty(obj, key, {
      value: val,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  function safeDel(obj, key) {
    if (hasOwn(obj, key)) delete obj[key];
  }

  function safeCssColor(val, fallback = "") {
    const s = asStr(val).trim();
    return HEX_COLOR_RE.test(s) ? s : fallback;
  }

  // A stored window / tag colour as drawn now: legacy palette values map to the rainbow, and the
  // result always goes through safeCssColor (T11).
  function uiColor(val, fallback = "") {
    const s = safeCssColor(val, "");
    if (!s) return fallback;
    return safeCssColor(safeGet(LEGACY_COLOR_MAP, s.toLowerCase(), s), fallback);
  }

  // Extra classes for a colour swatch / mark: the neutral grey turns darker in dim/dark, and a
  // selected yellow gets a dark check.
  function colorClasses(col) {
    const c = asLow(col);
    return `${c === NEUTRAL_COLOR ? " is-neutral" : ""}${LIGHT_COLORS.has(c) ? " is-light" : ""}`;
  }

  function safeColWidth(val, fallback = 120) {
    const n = Number(val);
    return Number.isFinite(n) ? Math.max(60, Math.min(600, Math.round(n))) : fallback;
  }

  function asStr(v, fallback = "") {
    if (v === null || v === undefined) return fallback;
    if (typeof v === "string") return v;
    if (typeof v === "number" || typeof v === "boolean") return String(v);
    return fallback;
  }

  function asLow(v, fallback = "") {
    return asStr(v, fallback).trim().toLowerCase();
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => (
      { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
    ));
  }

  function safeTagsList(p) {
    if (!Array.isArray(p?.tags)) return [];
    return p.tags.map((t) => asStr(t).trim()).filter(Boolean);
  }

  // Optional engine features (2.1.3+): profileIdSnapshot, proxyRefresh, profileLastOpenedAt, and
  // (2.1.4+) proxyRefreshSystemProxy, from the flags of /api/health (adapter engineCap). Off on an
  // older engine, which keeps the v2.1.2 behaviour: 复制刷新链接 only, the 最后更新 column (and
  // without proxyRefreshSystemProxy no 刷新代理 IP route setting or route text).
  const cap = (name) => Boolean(A.engineCap?.(name));
  // 最后打开 without a stamp: opens before 2.1.3 were never recorded (not back-filled).
  const LAST_OPENED_WHY = "v2.1.3 起开始记录，之前的打开不显示";
  const LAST_OPENED_NONE = `暂无打开记录\n${LAST_OPENED_WHY}`;

  function hasValidProxy(p) {
    const px = p?.proxy && typeof p.proxy === "object" ? p.proxy : {};
    const sc = asLow(px.scheme, "none");
    const host = asStr(px.host).trim();
    const port = Number(px.port);
    return ["http", "https", "socks5", "ssh"].includes(sc) && A.isValidProxyHost(host) && Number.isInteger(port) && port >= 1 && port <= 65535;
  }

  function hasIncompleteProxy(p) {
    const px = p?.proxy && typeof p.proxy === "object" ? p.proxy : {};
    const sc = asLow(px.scheme, "none");
    return Boolean(sc) && sc !== "none" && !hasValidProxy(p);
  }

  function proxySig(px) {
    if (!px || typeof px !== "object") return "none||||";
    const sc = asLow(px.scheme, "none") || "none";
    if (sc === "none") return "none||||";
    return `${sc}|${A.stripHostBrackets(asStr(px.host))}|${Number(px.port) || 0}|${asStr(px.username)}|${asStr(px.password)}`;
  }

  function validateProxyFields(schemeRaw, hostRaw, portRaw) {
    const scheme = asLow(schemeRaw, "none") || "none";
    if (scheme === "none") {
      return { ok: true, scheme: "none", host: "", port: 0, error: "", field: "" };
    }
    if (!["http", "https", "socks5", "ssh"].includes(scheme)) {
      return { ok: false, error: `不支持的代理协议 "${scheme}"，仅支持 none / http / https / socks5 / ssh`, field: "scheme" };
    }
    const host = asStr(hostRaw).trim();
    if (!host) {
      return { ok: false, error: `已选择 ${scheme.toUpperCase()} 代理，请填写有效的代理主机地址（如需直连请切换为 None）`, field: "host" };
    }
    if (!A.isValidProxyHost(host)) {
      return { ok: false, error: "代理主机地址无效（需为合法 RFC 1123 域名或 IPv4/IPv6 地址）", field: "host" };
    }
    const portStr = asStr(portRaw).trim();
    const port = Number(portStr);
    if (!portStr || !/^\d+$/.test(portStr) || !Number.isInteger(port) || port < 1 || port > 65535) {
      return { ok: false, error: `已选择 ${scheme.toUpperCase()} 代理，端口必须为 1–65535 之间的整数（拒绝降级为直连）`, field: "port" };
    }
    return { ok: true, scheme, host: A.stripHostBrackets(host), port, error: "", field: "" };
  }

  // Inline field validation (Roxy: #e90c10 border and a 12px red line under the field). A field in a
  // [scheme | host : port] combo marks the whole combo. The message goes in via textContent; editing
  // the field (input / change), a smart-paste fill or reopening the drawer clears it.
  function fieldErrBox(input) {
    return input.closest(".proxy-combo") || input.closest(".sp-field") || input.closest(".sel-wrap") || input;
  }

  // Native selects (filter strip, drawers, dialogs, sub-pages) get Roxy's thin chevron instead of
  // the bold system arrow: the <select> (same element, id and listeners) moves into a .sel-wrap
  // that draws an inline svg chevron (no data: URI: the CSP forbids it). Idempotent.
  const SELECT_CHEV_SVG = `<svg class="sel-chev" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 6l4 4 4-4"/></svg>`;
  function decorateSelects(root = document) {
    $$("select.f-select, select.input, select.seg-inline-select", root).forEach((sel) => {
      if (!sel.parentNode || sel.parentElement?.classList.contains("sel-wrap")) return;
      const wrap = document.createElement("span");
      wrap.className = sel.classList.contains("input") ? "sel-wrap is-input" : "sel-wrap";
      sel.parentNode.insertBefore(wrap, sel);
      wrap.appendChild(sel);
      wrap.insertAdjacentHTML("beforeend", SELECT_CHEV_SVG);
    });
  }

  // opts.soft: a hint that never blocks (amber, not the error red); opts.detail: the full text behind
  // a short message (the note's title).
  function setFieldError(input, msg, opts = {}) {
    if (!input) return;
    const box = fieldErrBox(input);
    box.classList.add("is-invalid");
    box.classList.toggle("is-soft", Boolean(opts.soft));
    input.setAttribute("aria-invalid", "true");
    let err = box.nextElementSibling;
    if (!err || !err.classList.contains("js-field-err")) {
      err = document.createElement("div");
      err.className = "field-err js-field-err";
      err.id = `${input.id || "field"}-err`;
      box.insertAdjacentElement("afterend", err);
    }
    err.classList.toggle("is-soft", Boolean(opts.soft));
    err.classList.toggle("is-clamp", Boolean(opts.clamp));
    err.textContent = asStr(msg);
    if (opts.detail) err.title = asStr(opts.detail); else err.removeAttribute("title");
    input.setAttribute("aria-describedby", err.id);
  }

  function clearFieldError(el) {
    if (!el) return;
    const box = fieldErrBox(el);
    box.classList.remove("is-invalid", "is-soft");
    const fields = box.matches("input, select, textarea") ? [box] : $$("input, select, textarea", box);
    fields.forEach((f) => {
      if (f.getAttribute("aria-invalid") === "true") f.removeAttribute("aria-invalid");
      if (/-err$/.test(f.getAttribute("aria-describedby") || "")) f.removeAttribute("aria-describedby");
    });
    const err = box.nextElementSibling;
    if (err && err.classList.contains("js-field-err")) err.remove();
  }

  function clearFieldErrors(scope) {
    if (scope) $$(".is-invalid", scope).forEach(clearFieldError);
  }

  // Timezone field: a soft client hint only (the browser's zone list can be older than the
  // engine's own table, which decides; saving is never blocked). Intl.DateTimeFormat accepts
  // every IANA name and alias the browser knows, case-insensitively.
  function tzLooksValid(v) {
    const s = asStr(v).trim();
    if (!s) return true;
    try {
      new Intl.DateTimeFormat("en-US", { timeZone: s });
      return true;
    } catch {
      return false;
    }
  }

  function hintEditorTimezone() {
    const el = $("#f-timezone");
    if (!el) return;
    const box = fieldErrBox(el);
    const mode = $("#f-tz-mode")?.value || "manual";
    const v = el.value.trim();
    if (mode !== "manual" || !v || tzLooksValid(v)) {
      if (el.classList.contains("is-invalid") || box.classList.contains("is-invalid")) clearFieldError(el);
      return;
    }
    setFieldError(el, "不像有效的 IANA 时区名（如 Europe/Berlin），以引擎校验为准", { soft: true });
  }

  // A 400 from the engine about an editor field (an invalid manual timezone on save, an invalid
  // timezone for 生成指纹): a short note under the field (the engine's own text in its title), on
  // the field's tab. Returns the short reason for the toast ("时区无效，见「高级指纹」"), or "".
  function showEditorServerError(e) {
    const msg = asStr(e?.message).trim();
    if (Number(e?.status) !== 400 || !msg) return "";
    let el = null;
    const isTzErr = /timezone/i.test(msg);
    if (isTzErr) el = $("#f-timezone");
    if (!el || !$("#drawer-editor")?.classList.contains("open")) return "";
    const tab = el.closest(".fpane")?.dataset.fpane;
    if (tab) {
      $$("#drawer-editor .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.ftab === tab));
      $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === tab));
    }
    if (isTzErr) {
      const tzModeEl = $("#f-tz-mode");
      if (tzModeEl && tzModeEl.value !== "manual") tzModeEl.value = "manual";
      syncSpoofModeUI();
    }
    // The engine's text is authoritative and shown as it is, after a short Chinese note saying what
    // to enter (the note comes first, so the 2-line clamp never cuts the actionable part; all of it
    // is in the tooltip).
    setFieldError(el, `需为有效的 IANA 时区名（如 Europe/Berlin）。引擎：${msg}`, { detail: `引擎拒绝：不是有效的 IANA 时区名（如 Europe/Berlin）\n${msg}`, clamp: true });
    if (isTzErr) {
      const tzBtn = $("#f-tz-picker-btn");
      if (tzBtn) {
        tzBtn.scrollIntoView?.({ block: "nearest" });
        try { tzBtn.focus({ preventScroll: true }); } catch {}
      }
    }
    const tabName = tab ? asStr($(`#drawer-editor .d-tab[data-ftab="${CSS.escape(tab)}"]`)?.textContent).trim() : "";
    return `时区无效${tabName ? `（见「${tabName}」）` : ""}：${shortErr(msg, 56)}`;
  }

  // The toast for a failed editor request: short when the reason is already shown on a field.
  function editorFailToast(prefix, e) {
    const where = showEditorServerError(e);
    toast(where ? `${prefix}：${where}` : `${prefix}: ${asStr(e?.message)}`, "err");
  }

  // A failed validateProxyFields() result on its form: mark the field it names.
  function markProxyFieldError(v, ids) {
    const el = $(`#${v.field === "port" ? ids.port : v.field === "scheme" ? ids.scheme : ids.host}`);
    clearFieldError(el); // one message per combo, for the field at fault now
    setFieldError(el, v.error);
    return el;
  }

  function getProfileGeo(p) {
    if (p?.status?.resolvedGeo && typeof p.status.resolvedGeo === "object") return p.status.resolvedGeo;
    const cached = safeGet(A.getExtras().proxyGeoCache, p?.id, null);
    return cached && typeof cached === "object" ? cached : null;
  }

  // The exit a proxy config leads to: scheme, host, port and username (a rotating-session username
  // is another exit); a password-only change keeps the exit.
  function proxyExitSig(px) {
    return proxySig(px).split("|").slice(0, 4).join("|");
  }

  // Proxy change (another proxy, 直连): the values derived from the OLD exit go stale and are reset
  // so the engine re-detects them from the new one (U2, UI half). A pinned WebRTC public IP is
  // always cleared (Manual IP → Automatic 防漏: the engine prefers a stored IP over the detected
  // exit); a manual timezone / geolocation / language is reset to automatic only when it equals what
  // the old exit reported (同步出口 Geo wrote it), so a value the user typed by hand stays.
  // Returns the new spoofing object, or null when nothing was derived from the old exit.
  function resetProxyDerivedSpoofing(sp, oldGeo) {
    if (!sp || typeof sp !== "object") return null;
    const out = { ...sp };
    let changed = false;
    const wr = (sp.webrtc && typeof sp.webrtc === "object") ? sp.webrtc : null;
    if (wr && asStr(wr.publicIp).trim()) {
      out.webrtc = { ...wr, mode: wr.mode === "manual" ? "automatic" : (asStr(wr.mode) || "automatic"), publicIp: "" };
      changed = true;
    }
    const g = (oldGeo && typeof oldGeo === "object") ? oldGeo : null;
    if (!g) return changed ? out : null;
    const tz = (sp.timezone && typeof sp.timezone === "object") ? sp.timezone : null;
    if (tz && tz.mode === "manual" && asStr(g.timezone) && asStr(tz.value) === asStr(g.timezone)) {
      out.timezone = { ...tz, mode: "automatic" };
      changed = true;
    }
    const geo = (sp.geolocation && typeof sp.geolocation === "object") ? sp.geolocation : null;
    const near = (a, b) => Number.isFinite(Number(a)) && Number.isFinite(Number(b)) && Math.abs(Number(a) - Number(b)) < 1e-3;
    if (geo && geo.mode === "manual" && near(geo.latitude, g.latitude) && near(geo.longitude, g.longitude)) {
      out.geolocation = { mode: "automatic" };
      changed = true;
    }
    if (asStr(g.language) && asStr(sp.language) === asStr(g.language)) {
      out.language = "automatic";
      out.languages = "";
      changed = true;
    }
    return changed ? out : null;
  }

  // Patches a window's proxy and, when the exit changes, drops the old exit's derived values
  // (resetProxyDerivedSpoofing). Resolves to true when such values were reset.
  async function patchProfileProxy(id, proxy) {
    const full = await A.getProfile(id);
    const patch = { proxy };
    if (proxyExitSig(full?.proxy) !== proxyExitSig(proxy)) {
      const cur = state.profiles.find((x) => x.id === id);
      const sp = resetProxyDerivedSpoofing(full?.spoofing, getProfileGeo(cur || full));
      if (sp) patch.spoofing = sp;
    }
    await A.patchProfileQuick(id, patch);
    return Boolean(patch.spoofing);
  }
  const STALE_GEO_NOTE = "已清除旧代理的 WebRTC IP / 时区 / 定位，启动时按新出口重新检测";
  const DIRECT_PROXY = Object.freeze({ scheme: "none", host: "", port: 0, username: "", password: "", useLocalTunnel: true, webrtcSocks5Udp: true, quicSocks5Udp: true });

  // 解除代理绑定 (one name in the proxy menu, the context menu and a multi-selection): the windows go
  // direct, after a confirm. Windows without a proxy are left out; running ones are skipped (the
  // engine refuses the write) and reported. A proxy-pool entry is never touched.
  async function unbindProxies(idsIn) {
    const cands = idsIn.map((x) => state.profiles.find((p) => p.id === x)).filter((t) => t && (hasValidProxy(t) || hasIncompleteProxy(t)));
    if (!cands.length) return toast(idsIn.length > 1 ? "所选窗口均未绑定代理 IP" : "该窗口未绑定代理 IP", "warn");
    const targets = cands.filter((t) => !isRunLocked(t.id));
    if (!targets.length) return runLockedToast(cands.map((t) => t.id), "解除代理绑定");
    const skipped = cands.length - targets.length;
    const one = targets.length === 1 ? targets[0] : null;
    const addr = one && hasValidProxy(one) ? `${asStr(one.proxy?.host)}:${asStr(one.proxy?.port)}` : "";
    const r = await confirmDialog({
      title: "解除代理绑定",
      message: `确认解除${confirmNameList(targets.map((t) => t.name), targets.length)}的代理 IP${addr ? `（${addr}）` : ""}？
窗口将切换为直连，代理地址和账号密码会从窗口中移除；代理池中的代理不受影响。${skipped ? `
另有 ${skipped} 个窗口正在运行，将跳过。` : ""}`,
      okText: "解除绑定",
      danger: true,
    });
    if (!r.ok) return;
    let ok = 0, fail = 0, locked = skipped, firstErr = "", resetCnt = 0;
    for (const t of targets) {
      if (isRunLocked(t.id)) { locked++; continue; }
      try {
        if (await patchProfileProxy(t.id, { ...DIRECT_PROXY })) resetCnt++;
        A.cacheProxyGeo(t.id, null);
        safeDel(state.proxyLatency, t.id);
        safeDel(A.getExtras().proxyMeta, t.id);
        ok++;
      } catch (err) {
        if (err?.status === 409) locked++;
        else { fail++; if (!firstErr) firstErr = asStr(err?.message, "未知错误"); }
      }
    }
    A.saveExtras();
    if (idsIn.length === 1 && ok === 1) toast(resetCnt ? `已解除代理绑定，切换为直连；${STALE_GEO_NOTE}` : "已解除代理绑定，切换为直连");
    else {
      batchEditToast(ok, fail, locked, firstErr, `已为 ${ok} 个窗口解除代理绑定`, "解除代理绑定失败");
      if (resetCnt) toast(STALE_GEO_NOTE);
    }
    await refreshAll(true);
  }

  // Toasts (Roxy rx-toast): white card, filled 16px severity icon, message, close X. Inserted
  // synchronously; top-centre; at most 3 (a 4th drops the oldest). ok/info live 3s, warn/err 5s,
  // +2s for long messages. A toast with the same text and type already on screen just restarts
  // its timer (DOM-based dedupe only, T12). The message always goes in through textContent.
  const TOAST_ICONS = Object.freeze({
    ok: `<svg class="t-ic" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor"/><path d="M5 8.2l2 2 4-4.2" fill="none" stroke="#fff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
    info: `<svg class="t-ic" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor"/><path d="M8 7.2v4" stroke="#fff" stroke-width="1.6" stroke-linecap="round"/><circle cx="8" cy="4.9" r=".95" fill="#fff"/></svg>`,
    warn: `<svg class="t-ic" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor"/><path d="M8 4.6v4.2" stroke="#fff" stroke-width="1.6" stroke-linecap="round"/><circle cx="8" cy="11.2" r=".95" fill="#fff"/></svg>`,
    err: `<svg class="t-ic" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor"/><path d="M5.6 5.6l4.8 4.8M10.4 5.6l-4.8 4.8" stroke="#fff" stroke-width="1.6" stroke-linecap="round"/></svg>`,
  });
  const ICON_X_SVG = `<svg class="ic-x" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>`;
  const toastTimers = new WeakMap();
  const toastTexts = new WeakMap(); // toast element -> the text it was made from (dedupe)
  let toastLast = null; // the element the last toast() call showed or refreshed (toast() itself returns nothing: many handlers "return toast(...)")

  function dismissToast(el) {
    if (!el || !el.isConnected || el.classList.contains("leaving")) return;
    clearTimeout(toastTimers.get(el));
    el.classList.add("leaving");
    setTimeout(() => { if (el.isConnected) el.remove(); }, 260);
  }

  function armToast(el, life) {
    clearTimeout(toastTimers.get(el));
    toastTimers.set(el, setTimeout(() => { if (el.isConnected) dismissToast(el); }, life));
  }

  // opts.list: the first line is a one-line title and every further line a bullet ("· " prefix:
  // the dot is drawn in the hanging indent, so a long unbroken line never leaves a lone '·' line);
  // such a toast is never line-clamped (each line is information that must stay readable: start
  // warnings), is a little wider and stays longer (2s per line, or opts.life).
  // opts.replace: a toast of this page to update in place (same slot in the stack, no new toast).
  // opts.oneLine (list only): every bullet stays one row, a too long one ends in an ellipsis (a
  // summary whose height must not grow over the rows: the 刷新代理 IP restart notice).
  // opts.rows (with oneLine): bullet i is built from rows[i] (toastRow: a window, its result), when
  // given, instead of its text (msg still holds that line as plain text).
  // opts.wrapTitle (list only): the title is a whole sentence that must stay readable (a 刷新代理 IP
  // result with its new exit, then its route line): it wraps instead of ending in an ellipsis, up
  // to 3 lines (a long engine error still never grows the toast over the rows).
  // toastLast is the element shown (or refreshed) by this call.
  function toast(msg, type = "ok", opts = {}) {
    const stack = $("#toast");
    if (!stack) { toastLast = null; return; }
    const kind = hasOwn(TOAST_ICONS, type) ? type : "ok";
    const text = String(msg ?? "");
    const list = Boolean(opts?.list);
    const lines = list ? text.split("\n") : [];
    const life = Number(opts?.life) > 0 ? Number(opts.life) : list
      ? Math.min(16000, 6000 + 2000 * Math.max(1, lines.length - 1))
      : (kind === "warn" || kind === "err" ? 5000 : 3000) + (text.length > 40 ? 2000 : 0);
    const dup = Array.from(stack.children).find((el) => el.classList.contains(kind)
      && !el.classList.contains("leaving") && (toastTexts.get(el) ?? el.querySelector(".t-msg")?.textContent) === text);
    if (dup) { armToast(dup, life); toastLast = dup; return; }
    const old = opts?.replace;
    const inPlace = Boolean(old && old.parentNode === stack && !old.classList.contains("leaving"));
    if (inPlace) clearTimeout(toastTimers.get(old));
    else while (stack.children.length >= 3) stack.firstElementChild.remove();
    const el = document.createElement("div");
    el.className = `toast-item ${kind}${list ? " is-list" : ""}${list && opts?.oneLine ? " is-oneline" : ""}`;
    el.setAttribute("role", kind === "err" ? "alert" : "status");
    el.innerHTML = `${TOAST_ICONS[kind]}<span class="t-msg"></span><button type="button" class="t-close" aria-label="关闭">${ICON_X_SVG}</button>`;
    const msgEl = el.querySelector(".t-msg");
    if (list) {
      const head = document.createElement("span");
      head.className = opts.wrapTitle ? "t-title is-wrap" : "t-title";
      head.textContent = lines[0];
      msgEl.appendChild(head);
      const rows = opts.oneLine && Array.isArray(opts.rows) ? opts.rows : [];
      for (const [i, ln] of lines.slice(1).entries()) {
        const li = document.createElement("span");
        const dot = ln.startsWith("· ");
        li.className = dot ? "t-li has-dot" : "t-li";
        if (rows[i] && typeof rows[i] === "object") toastRow(li, rows[i]);
        else li.textContent = dot ? ln.slice(2) : ln;
        msgEl.appendChild(li);
      }
      if (opts.foot) {
        const foot = document.createElement("span");
        foot.className = "t-foot";
        foot.textContent = String(opts.foot);
        msgEl.appendChild(foot);
      }
    } else {
      msgEl.textContent = text;
    }
    toastTexts.set(el, text);
    if (inPlace) {
      el.classList.add("is-update"); // no second entry animation for an update in place
      stack.replaceChild(el, old);
    } else stack.appendChild(el);
    fitToastCuts(el);
    armToast(el, life);
    toastLast = el;
  }

  // Text split into the characters a reader sees (an emoji flag or a combined mark stays whole).
  const graphemes = (s) => (typeof Intl.Segmenter === "function"
    ? Array.from(new Intl.Segmenter().segment(asStr(s)), (x) => x.segment)
    : Array.from(asStr(s)));

  // A one-row line of a oneLine list toast, KM-3 「name」：result detail, from row = { code, cut, end,
  // res, more } (plain text; the name is cut + end). The result (res) always shows in full and only
  // the name part (.t-row-name) gives way, by the layout (styles.css), not by counting characters:
  // the name's middle (cut) ends in an ellipsis, so the KM code and the name's end stay (past that,
  // fitToastCuts). more (a detail after res) shows only when the whole row fits (else it wraps onto
  // a second row the row's height hides).
  function toastRow(li, row) {
    const part = (cls, text = "") => {
      const s = document.createElement("span");
      if (cls) s.className = cls;
      s.textContent = asStr(text);
      return s;
    };
    const name = part("t-row-name");
    name.append(part("", row.code), part("", row.code ? " 「" : "「"), part("t-cut", row.cut), part("", row.end), part("", "」："));
    const main = part("t-row-main");
    main.append(name, part("t-row-res", row.res));
    li.classList.add("t-row");
    li.append(main);
    if (asStr(row.more)) li.append(part("t-row-more", row.more));
  }

  // The name part of a toastRow line, once shown: the CSS ellipsis of its cut ends at a whole
  // character and leaves the rest of the box blank (a gap before the name's end), so the cut is set
  // to the characters its box holds and "…", measured (the CSS one stays the fallback). A result too
  // long to leave room for even 「…end」 (an IPv6 exit) then drops the name's end, then the name,
  // then the KM code (「KM-3…：」, 「…：」, then nothing): never a clipped code or end that could read
  // as another window's. A result wider than the whole row (an IPv6 exit in a wide font) first drops
  // its label (新出口 / 未变化) and keeps its last word, the IP, whose end tells the windows apart.
  function fitToastCuts(el) {
    // Sub-pixel widths (clientWidth / scrollWidth round): a box and its text.
    const textWidth = (node) => { const r = document.createRange(); r.selectNodeContents(node); return r.getBoundingClientRect().width; };
    const fits = (node) => textWidth(node) <= node.getBoundingClientRect().width + 0.01;
    for (const name of el.querySelectorAll(".t-row-name")) {
      if (name.children.length !== 5) continue;
      const [code, open, cut, end, close] = name.children;
      const res = name.parentElement?.querySelector(":scope > .t-row-res");
      if (res && !fits(res)) res.textContent = res.textContent.replace(/^.*\s/, "");
      if (!fits(cut)) {
        const room = cut.getBoundingClientRect().width;
        const cs = graphemes(cut.textContent);
        const set = (n) => { cut.textContent = `${cs.slice(0, n).join("").replace(/[-_.#·\s]+$/, "")}…`; };
        let lo = 0;
        let hi = cs.length - 1;
        while (lo < hi) {
          const mid = (lo + hi + 1) >> 1;
          set(mid);
          if (textWidth(cut) <= room) lo = mid;
          else hi = mid - 1;
        }
        set(lo);
      }
      const steps = [
        () => { end.textContent = ""; },
        () => { open.textContent = ""; close.textContent = "："; },
        () => { code.textContent = ""; },
        () => { cut.textContent = ""; close.textContent = ""; },
      ];
      for (const step of steps) {
        if (fits(name) && fits(cut)) break; // (the cut shrinks first: its overflow hides under the rest)
        step();
      }
    }
  }

  // Busy state of a button whose request is in flight: aria-busy + aria-disabled and the delayed
  // .is-loading dim, but never the disabled property: Chrome moves focus off a focused button that
  // becomes disabled (to <body>), so a keyboard user pressing it would lose their place. The
  // button's handler ignores a press meanwhile (isBtnBusy).
  function setBtnBusy(btn, on) {
    if (!btn) return;
    btn.classList.toggle("is-loading", on);
    if (on) {
      btn.setAttribute("aria-busy", "true");
      btn.setAttribute("aria-disabled", "true");
    } else {
      btn.removeAttribute("aria-busy");
      btn.removeAttribute("aria-disabled");
    }
  }
  const isBtnBusy = (btn) => btn?.getAttribute("aria-busy") === "true";

  // One run at a time for a button that starts a request (测活, 保存 …): busy (setBtnBusy) until it
  // settles; a click meanwhile (a double-click, Enter again) does nothing.
  async function withBusy(btn, fn) {
    if (!btn) return fn();
    if (btn.disabled || isBtnBusy(btn)) return undefined;
    setBtnBusy(btn, true);
    try {
      return await fn();
    } finally {
      setBtnBusy(btn, false);
    }
  }

  function fallbackExecCopy(str) {
    const ta = document.createElement("textarea");
    ta.value = str;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try { ta.setSelectionRange(0, str.length); } catch {}
    let ok = false;
    try { ok = Boolean(document.execCommand("copy")); } catch { ok = false; }
    ta.remove();
    return ok;
  }

  // opts.quiet: no success toast (the caller says what was copied); a failure still says so.
  async function copyText(text, label, opts = {}) {
    const str = asStr(text);
    if (!str) {
      toast(label ? `${label}为空，未复制` : "内容为空，未复制", "warn");
      return false;
    }
    let ok = false;
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(str);
        ok = true;
      } catch {
        ok = fallbackExecCopy(str);
      }
    } else {
      ok = fallbackExecCopy(str);
    }
    if (ok) {
      // Never print raw sensitive values into Toast when label is omitted
      if (!opts.quiet) toast(label ? `已复制 ${label}` : "已复制到剪贴板");
    } else {
      toast(label ? `复制${label}失败，请手动复制` : "复制失败，请手动复制", "err");
    }
    return ok;
  }

  // Focus management for drawers and dialogs: opening remembers the focused element and moves focus
  // inside (an [autofocus]/[data-autofocus] element, else the first enabled field, else the panel);
  // closing gives focus back to the remembered element; Tab cycles inside the topmost one.
  const maskReturnFocus = new WeakMap();
  const maskReturnKey = new WeakMap(); // its rowReturnKey (a save's refresh can replace that row)
  // The last element focused inside each open drawer / dialog (focusin, bound in bindEvents): when a
  // layer on top of it closes with nothing to return to (e.g. the discard prompt opened by a
  // backdrop click, which had already blurred the field), the caret goes back where the user was.
  const maskLastFocus = new WeakMap();
  const FOCUSABLE_SEL = "a[href], button, input, select, textarea, [tabindex]";

  function isShown(el) {
    return Boolean(el) && el.getClientRects().length > 0 && getComputedStyle(el).visibility !== "hidden";
  }

  function focusablesIn(root) {
    return $$(FOCUSABLE_SEL, root).filter((el) => !el.disabled && el.tabIndex >= 0 && !el.closest("[inert]") && isShown(el));
  }

  function maskPanel(mask) {
    return $(".drawer, .modal-box, .cmd-box", mask) || mask;
  }

  function focusIntoMask(mask) {
    if (!mask.classList.contains("open") || mask.contains(document.activeElement)) return;
    const shown = (el) => el && !el.disabled && isShown(el);
    const auto = $$("[autofocus], [data-autofocus]", mask).find(shown);
    // A visible [data-autofocus] field wins (#drawer-editor → #f-name: naming the window comes
    // first). Centre dialogs otherwise put the caret in their first field; other side drawers (like
    // Roxy's) focus the panel itself so the form opens calm while Tab / Esc still work inside it.
    const isDialog = mask.classList.contains("center") || !mask.querySelector(".drawer");
    const field = auto || (isDialog ? $$("input.input, select.input, textarea.input, .proxy-combo input, .proxy-combo select", mask).find((el) => shown(el) && !el.readOnly) : null);
    if (field) { field.focus({ preventScroll: true }); return; }
    const panel = maskPanel(mask);
    if (!panel.hasAttribute("tabindex")) panel.setAttribute("tabindex", "-1");
    panel.focus({ preventScroll: true });
  }

  // Focus back into a drawer / dialog that is open again on top: its last focused element when it
  // still exists and is usable, else its usual entry point.
  function restoreMaskFocus(mask) {
    if (!mask || !mask.classList.contains("open")) return;
    const last = maskLastFocus.get(mask);
    if (last && last.isConnected && mask.contains(last) && !last.disabled && isShown(last)) {
      try { last.focus({ preventScroll: true }); return; } catch {}
    }
    focusIntoMask(mask);
  }

  function topOpenMask() {
    for (let i = state.overlayStack.length - 1; i >= 0; i--) {
      const el = document.getElementById(state.overlayStack[i]);
      if (el && el.classList.contains("open")) return el;
    }
    const open = $$(".drawer-mask.open");
    return open.length ? open[open.length - 1] : null;
  }

  // Tab / Shift+Tab stay inside the topmost open drawer or dialog.
  function trapTabInMask(e) {
    const ae = document.activeElement;
    if (ae?.closest?.(".popover.open")) return false;
    const mask = topOpenMask();
    if (!mask) return false;
    const items = focusablesIn(maskPanel(mask));
    if (!items.length) { e.preventDefault(); maskPanel(mask).focus?.({ preventScroll: true }); return true; }
    const first = items[0], last = items[items.length - 1];
    if (!mask.contains(ae)) { e.preventDefault(); (e.shiftKey ? last : first).focus(); return true; }
    if (e.shiftKey && (ae === first || !items.includes(ae) && ae === maskPanel(mask))) { e.preventDefault(); last.focus(); return true; }
    if (!e.shiftKey && ae === last) { e.preventDefault(); first.focus(); return true; }
    return false;
  }

  function openMask(selOrEl) {
    const el = typeof selOrEl === "string" ? $(selOrEl) : selOrEl;
    if (!el) return;
    // A drawer / dialog never opens under a menu (the menu's click shield would sit on top of it,
    // e.g. "?" pressed with the context menu open): close menus and popovers first, which also hands
    // focus back to the menu's trigger so closing this layer later returns there.
    if ($(".rx-menu.open, .popover.open")) closeAllMenus();
    const wasOpen = el.classList.contains("open");
    // The themed confirm is modal: a layer whose opening finishes while it is up (an awaited load)
    // goes under it, in the stack (Esc / Tab act on the confirm first) and for focus.
    const underConfirm = el.id !== "modal-confirm" && Boolean($("#modal-confirm.open"));
    if (!wasOpen) {
      const ae = document.activeElement;
      maskReturnFocus.set(el, !underConfirm && ae && ae !== document.body && !el.contains(ae) ? ae : null);
      maskReturnKey.set(el, rowReturnKey(maskReturnFocus.get(el)));
      clearFieldErrors(el); // a fresh form never opens with last time's validation marks
    }
    el.classList.add("open");
    if (el.id) {
      state.overlayStack = state.overlayStack.filter((id) => id !== el.id);
      const ci = underConfirm ? state.overlayStack.indexOf("modal-confirm") : -1;
      if (ci >= 0) state.overlayStack.splice(ci, 0, el.id);
      else state.overlayStack.push(el.id);
    }
    hideTooltip();
    if (!wasOpen && !underConfirm) requestAnimationFrame(() => focusIntoMask(el));
  }

  function closeMask(selOrEl) {
    const el = typeof selOrEl === "string" ? $(selOrEl) : selOrEl;
    if (!el) return;
    const wasOpen = el.classList.contains("open");
    el.classList.remove("open");
    if (wasOpen) {
      // Give focus back to what had it before this layer opened (if it still exists and is not
      // behind another drawer / dialog that is still open), unless the user already moved it
      // somewhere outside this layer.
      const back = maskReturnFocus.get(el);
      const backKey = maskReturnKey.get(el);
      maskReturnFocus.delete(el);
      maskReturnKey.delete(el);
      maskLastFocus.delete(el);
      const under = topOpenMask(); // the layer on top now (el is no longer .open)
      const ae = document.activeElement;
      const free = !ae || ae === document.body || el.contains(ae);
      if (back && back.isConnected && free && !back.closest(".drawer-mask:not(.open)") && (!under || under.contains(back))) {
        try { back.focus({ preventScroll: true }); } catch {}
      } else {
        if (el.contains(ae)) ae.blur();
        // The row control it came from was replaced meanwhile (a poll re-rendered that row): the
        // same control in the row's current node (or the row) takes it.
        if (back && !back.isConnected && backKey && free && !under) focusReturnTarget(null, backKey);
      }
      // Nothing to return to but another drawer / dialog is still open underneath: focus goes back
      // into it (its last focused field), never to <body> where typing would go nowhere.
      let now = document.activeElement;
      if (now && now !== document.body && el.contains(now)) { now.blur(); now = document.activeElement; }
      if ((!now || now === document.body) && under && under !== el) restoreMaskFocus(under);
    }
    if (el.id === "modal-confirm") settleConfirm(false);
    if (el.id) {
      state.overlayStack = state.overlayStack.filter((id) => id !== el.id);
      if (el.id === "drawer-editor") {
        closeSearchPicker({ restoreFocus: false });
        state.editorOpenSeq++;
        state.fpReqSeq++;
        state.edTestSeq++;
        state.pendingFpPromise = null;
        state.pendingFpKey = "";
        // A closed editor keeps no proxy password, refresh URL (vault secrets) or pasted connection
        // string (every open fills the fields again; a save reads them before it awaits).
        $$("#f-px-pass, #f-px-refresh-url, #f-px-smart").forEach((f) => { f.value = ""; });
        $$("#f-px-pass, #f-px-refresh-url").forEach((f) => { f.type = "password"; });
        $$("#btn-f-px-toggle-pass, #btn-f-px-toggle-refresh").forEach((b) => { b.setAttribute("aria-pressed", "false"); });
      } else if (el.id === "drawer-edit-proxy") {
        state.epTestSeq++;
        // A closed drawer keeps no proxy password, refresh URL (vault secrets) or pasted connection
        // string (every open fills the fields again; a save reads them before it awaits).
        $$("#ep-pass, #ep-refresh-url, #ep-smart-input").forEach((f) => { f.value = ""; });
        $$("#ep-pass, #ep-refresh-url").forEach((f) => { f.type = "password"; });
        $$("#btn-ep-toggle-pass, #btn-ep-toggle-refresh").forEach((b) => { b.setAttribute("aria-pressed", "false"); });
      } else if (el.id === "drawer-inspector") {
        state.inspId = null;
        state.inspReqSeq++;
        // A closed inspector keeps no account data in the DOM: its body is emptied once the
        // slide-out (0.5s) is over, unless it was opened again meanwhile.
        if (wasOpen) {
          setTimeout(() => {
            if (!el.classList.contains("open")) { const b = $("#insp-body"); if (b) b.innerHTML = ""; }
          }, 560);
        }
      } else if (el.id === "modal-cookies") {
        state.cookieModalReqSeq++;
        state.cookieProfileId = null;
      } else if (el.id === "modal-action") {
        // A closed dialog keeps no typed secret (account password, 2FA seed, pool host:port:user:pass):
        // those fields are emptied now, the whole body once the fade-out is over (unless reopened).
        $$("#ma-body input[type=password], #ma-a2, #ma-px-raw").forEach((f) => { f.value = ""; });
        if (wasOpen) {
          setTimeout(() => {
            if (!el.classList.contains("open")) { const b = $("#ma-body"); if (b) b.innerHTML = ""; }
          }, 400);
        }
      } else if (el.id === "modal-quick-prefs") {
        // No typed password / refresh URL (or a full string holding them) stays in a closed dialog.
        $$("#qp-proxy-pw, #qp-proxy-refresh, #qp-proxy").forEach((f) => { f.value = ""; });
      } else if (el.id === "modal-health") {
        // Never leave a typed updater Bearer token inside a closed settings dialog.
        const tok = $("#upd-token");
        if (tok) { tok.value = ""; tok.type = "password"; }
        state.updater.configDirty = false;
        state.updater.configSeq++;
        if (!state.updater.status?.active) stopUpdaterPoll();
      }
    }
  }

  function closeTopMask() {
    while (state.overlayStack.length) {
      const topId = state.overlayStack[state.overlayStack.length - 1];
      const el = $(`#${topId}`);
      if (el && el.classList.contains("open")) {
        closeMask(el);
        return true;
      }
      state.overlayStack.pop();
    }
    const openMasks = $$(".drawer-mask.open");
    if (openMasks.length) {
      closeMask(openMasks[openMasks.length - 1]);
      return true;
    }
    return false;
  }

  // Themed confirm (Roxy ConfirmDialog): 384px dialog, title + message (textContent), optional
  // checkbox, Cancel + OK (.btn.danger for destructive actions, Cancel focused first).
  // Enter and the focus ring never disagree, and Enter's meaning depends on the dialog only:
  //  - reversible (the default), opened with the mouse (the usual case): Cancel holds the focus
  //    without a ring (.no-ring) and Enter confirms;
  //  - reversible, opened from the keyboard: OK holds the focus with the ring, Enter confirms;
  //  - irreversible (enterConfirms:false): Cancel shows the ring (.force-ring) and Enter on it
  //    keeps its native meaning, cancel;
  //  - any other key (Tab, arrows ...) in a mouse-opened dialog reveals the ring, and from then on
  //    Enter on a ringed Cancel / X cancels too.
  // Escape / X / Cancel resolve { ok: false }. The four native confirm() sites tests drive (T1)
  // stay native.
  let confirmResolve = null;
  let confirmTabbed = false;
  let confirmEnterOk = true;
  // Whether the focused Cancel / X shows the ring (see above).
  let confirmRing = false;
  // Input modality (bindEvents, capture phase): a pointer press is held / the latest press was a key.
  let pointerHeld = false;
  let lastInputWasKey = false;

  function settleConfirm(ok) {
    const resolve = confirmResolve;
    if (!resolve) return;
    confirmResolve = null;
    const checked = Boolean($("#cf-check")?.checked);
    const m = $("#modal-confirm");
    if (m && m.classList.contains("open")) closeMask(m);
    resolve({ ok: Boolean(ok), checked: ok ? checked : false });
  }

  function confirmDialog({ title = "确认", message = "", okText = "确认", cancelText = "取消", danger = true, checkbox = null, enterConfirms = true } = {}) {
    const m = $("#modal-confirm");
    if (!m) return Promise.resolve({ ok: false, checked: false });
    settleConfirm(false); // a newer request replaces (cancels) a pending one
    $("#cf-title").textContent = asStr(title, "确认");
    $("#cf-msg").textContent = asStr(message);
    const okBtn = $("#btn-confirm-ok"), cancelBtn = $("#btn-confirm-cancel");
    okBtn.textContent = asStr(okText, "确认");
    cancelBtn.textContent = asStr(cancelText, "取消");
    okBtn.className = `btn ${danger ? "danger solid" : "primary"}`;
    confirmTabbed = false;
    confirmEnterOk = enterConfirms !== false;
    // What Enter does depends on the dialog only (reversible: confirm; irreversible: cancel), never
    // on how it was opened. A keyboard-opened reversible dialog therefore starts on the ringed OK
    // (Enter confirms, the ring says so); opened with the mouse it rests on Cancel without a ring
    // and Enter still confirms.
    const kbdOpened = lastInputWasKey;
    const focusOk = !danger || (kbdOpened && confirmEnterOk);
    okBtn.toggleAttribute("data-autofocus", focusOk);
    cancelBtn.toggleAttribute("data-autofocus", !focusOk);
    const wrap = $("#cf-check-wrap");
    wrap.classList.toggle("hidden", !checkbox);
    $("#cf-check").checked = Boolean(checkbox?.checked);
    $("#cf-check-label").textContent = checkbox ? asStr(checkbox.label) : "";
    const quiet = confirmEnterOk && !kbdOpened;
    confirmRing = !quiet;
    m.classList.toggle("no-ring", quiet);
    m.classList.toggle("force-ring", !quiet);
    return new Promise((resolve) => {
      confirmResolve = resolve;
      openMask(m);
    });
  }

  function fmtTime(iso) {
    const raw = asStr(iso);
    if (!raw) return "-";
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) return raw.slice(0, 19);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  // Disk size of a deleted window (大小未知 when the engine did not report one).
  function fmtBytes(n) {
    const v = Number(n);
    if (n === null || n === undefined || n === "" || !Number.isFinite(v) || v < 0) return "大小未知";
    if (v < 1024) return `${Math.round(v)} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let x = v / 1024;
    let i = 0;
    while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
    return `${x >= 100 ? Math.round(x) : x.toFixed(1).replace(/\.0$/, "")} ${units[i]}`;
  }

  function fmtRelTime(iso) {
    const raw = asStr(iso);
    if (!raw) return "未检测";
    const ts = new Date(raw).getTime();
    if (Number.isNaN(ts)) return "已检测";
    const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diff < 60) return "刚刚";
    if (diff < 3600) return `${Math.floor(diff / 60)}分钟前`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
    return `${Math.floor(diff / 86400)}天前`;
  }

  const OS_SVG = Object.assign(Object.create(null), {
    windows: `<svg width="16" height="16" viewBox="0 0 24 24" fill="#11a3fd"><path d="M2 3.8l8.8-1.2v8.6H2V3.8zm9.8-1.3L22 1v10.2h-10.2V2.5zM2 12.2h8.8v8.6L2 19.6v-7.4zm9.8 0H22V23l-10.2-1.5v-9.3z"/></svg>`,
    macos: `<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M18.7 19.5c-.8 1.2-1.7 2.4-3 2.4-1.3 0-1.7-.8-3.2-.8-1.5 0-2 .8-3.2.8-1.3 0-2.3-1.3-3.1-2.5-1.7-2.5-3-7-1.2-10.1.9-1.5 2.4-2.5 4.1-2.5 1.3 0 2.5.9 3.3.9.8 0 2.2-1.1 3.8-.9.6 0 2.5.3 3.7 2-3.2 1.9-2.7 6.1.6 7.3-.5 1.3-1.1 2.5-1.8 3.4zM15.4 5.4c.7-.8 1.1-2 1-3.1-1 .1-2.2.7-2.9 1.5-.6.7-1.2 1.9-1 3 1.1.1 2.2-.6 2.9-1.4z"/></svg>`,
    ios: `<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><path d="M18.7 19.5c-.8 1.2-1.7 2.4-3 2.4-1.3 0-1.7-.8-3.2-.8-1.5 0-2 .8-3.2.8-1.3 0-2.3-1.3-3.1-2.5-1.7-2.5-3-7-1.2-10.1.9-1.5 2.4-2.5 4.1-2.5 1.3 0 2.5.9 3.3.9.8 0 2.2-1.1 3.8-.9.6 0 2.5.3 3.7 2-3.2 1.9-2.7 6.1.6 7.3-.5 1.3-1.1 2.5-1.8 3.4zM15.4 5.4c.7-.8 1.1-2 1-3.1-1 .1-2.2.7-2.9 1.5-.6.7-1.2 1.9-1 3 1.1.1 2.2-.6 2.9-1.4z"/></svg>`,
    android: `<svg width="16" height="16" viewBox="0 0 24 24" fill="#1dc94d"><path d="M6 18c0 .55.45 1 1 1h1v3.5c0 .83.67 1.5 1.5 1.5s1.5-.67 1.5-1.5V19h2v3.5c0 .83.67 1.5 1.5 1.5s1.5-.67 1.5-1.5V19h1c.55 0 1-.45 1-1V8H6v10zM16.6 5.1l1.3-2.2c.1-.2 0-.5-.2-.6-.2-.1-.5 0-.6.2l-1.4 2.3C14.6 4.3 13.3 4 12 4s-2.6.3-3.7.8L6.9 2.5c-.1-.2-.4-.3-.6-.2-.2.1-.3.4-.2.6l1.3 2.2C5.9 6 5 7.4 5 9h14c0-1.6-.9-3-2.4-3.9z"/></svg>`,
    linux: `<svg width="16" height="16" viewBox="0 0 24 24" fill="#64748b"><circle cx="12" cy="12" r="9"/><circle cx="9.5" cy="10" r="1.4" fill="#fff"/><circle cx="14.5" cy="10" r="1.4" fill="#fff"/><path d="M9 14.5c1 .9 5 .9 6 0" stroke="#fff" stroke-width="1.6" fill="none" stroke-linecap="round"/></svg>`,
  });

  // Display names for the lowercase OS / browser ids (ids stay the values; users read these).
  const OS_NAMES = Object.freeze(Object.assign(Object.create(null), {
    windows: "Windows", macos: "macOS", linux: "Linux", android: "Android", ios: "iOS",
  }));
  const BROWSER_NAMES = Object.freeze(Object.assign(Object.create(null), {
    chrome: "Chrome", edge: "Edge", firefox: "Firefox", safari: "Safari",
  }));
  function osName(v, fallback = "") {
    const raw = asStr(v, fallback);
    return safeGet(OS_NAMES, raw.toLowerCase(), "") || raw;
  }
  function browserName(v, fallback = "") {
    const raw = asStr(v, fallback);
    return safeGet(BROWSER_NAMES, raw.toLowerCase(), "") || raw;
  }

  function browserSvg(product) {
    const bp = asLow(product, "chrome");
    if (bp === "firefox") return `<svg width="16" height="16" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#fff1e6"/><circle cx="12" cy="12" r="8.2" fill="none" stroke="#ea580c" stroke-width="2.5"/><path d="M12 6.5a5.5 5.5 0 1 1-4.8 8.2" fill="none" stroke="#f97316" stroke-width="2.1" stroke-linecap="round"/><circle cx="12" cy="12" r="2.5" fill="#ea580c"/></svg>`;
    if (bp === "safari") return `<svg width="16" height="16" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#e0f2fe"/><circle cx="12" cy="12" r="8.2" fill="none" stroke="#0284c7" stroke-width="2.3"/><polygon points="15.8,8.2 13.4,13.4 8.2,15.8 10.6,10.6" fill="#ef4444"/></svg>`;
    if (bp === "edge") return `<svg width="16" height="16" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#ecfeff"/><circle cx="12" cy="12" r="8.2" fill="none" stroke="#0891b2" stroke-width="2.5"/><path d="M8.5 13.5c0-2.4 2-4.2 4.6-4.2 1.7 0 3 .7 3.8 1.8" fill="none" stroke="#0e7490" stroke-width="2.2" stroke-linecap="round"/></svg>`;
    return `<svg width="16" height="16" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#e3f4ff"/><circle cx="12" cy="12" r="8.2" fill="none" stroke="#11a3fd" stroke-width="2.5"/><circle cx="12" cy="12" r="3.3" fill="#11a3fd"/></svg>`;
  }

  // --------------------------------------------------------------------------
  // Honest proxy state (never guessed): the flag only comes from a real detection
  // (status.resolvedGeo or a proxy test result cached in extras.proxyGeoCache).
  // --------------------------------------------------------------------------
  const FLAG_CODES = new Set(["vn", "us", "cn", "de", "jp", "sg", "uk"]);

  function proxyFlagState(p) {
    if (hasIncompleteProxy(p)) return { kind: "bad", cc: "" };
    if (!hasValidProxy(p)) return { kind: "direct", cc: "" };
    // failed: the last proxy test of this session failed (the reason is in proxyFailReason)
    const failed = Boolean(proxyFailReason(p?.id));
    const cc = asLow(getProfileGeo(p)?.countryCode);
    if (/^[a-z]{2}$/.test(cc)) return { kind: "geo", cc: cc === "gb" ? "uk" : cc, failed };
    return { kind: "unknown", cc: "", failed };
  }

  // Why the last proxy test of a window failed ("" when untested or passing). Plain text: callers
  // escape it (HTML) or put it in a data-tip (textContent).
  function proxyFailReason(id) {
    const lat = id ? safeGet(state.proxyLatency, id, null) : null;
    if (!lat || lat.ok) return "";
    return asStr(lat.err).trim() || asStr(lat.label).trim() || "代理连接失败";
  }

  // Latency label ("9ms") of the last passing proxy test of this session ("" when untested or failing).
  // A pass without a location (status partial_success, geo null: the GeoIP probe was unreachable)
  // is still a pass: the UI says 已连通, never 未检测.
  function proxyOkLatency(id) {
    const lat = id ? safeGet(state.proxyLatency, id, null) : null;
    return lat && lat.ok ? (asStr(lat.label).trim() || "—") : "";
  }

  // Common engine / network failure details of a proxy test, in words (the raw text follows in
  // parentheses). Checked in order: the first match wins.
  const PROXY_ERR_ZH = [
    [/\b407\b|auth|credential|unauthori[sz]ed|password|username/i, "账号或密码错误"],
    [/early eof|unexpected eof|connection (?:reset|closed|aborted)|reset by peer|broken pipe|closed by (?:remote|peer)/i, "代理服务器提前断开连接"],
    [/empty (?:http )?(?:proxy )?response|no response|empty reply/i, "代理无响应"],
    [/timed? ?out|timeout|deadline/i, "连接超时"],
    [/refused/i, "连接被拒绝（端口未开放或代理未运行）"],
    [/dns|resolve|lookup|no such host|name or service/i, "无法解析代理主机名"],
    [/unreachable|no route/i, "网络不可达"],
    // A handshake: SSH's first, TLS's only when the text says so, else neither. The engine writes
    // exactly "SSH handshake failed: …" / "TLS handshake failed: …"; matching the phrase (not "ssh"
    // anywhere) keeps a TLS error about a host like sshgate.example.com labelled TLS.
    [/\bssh handshake\b/i, "SSH 握手失败"],
    [/tls|ssl|certificate/i, "TLS / 握手失败"],
    [/handshake/i, "握手失败"],
  ];
  // Why a proxy test failed, for people: Chinese engine / validation text as it is; a known English
  // detail as its Chinese reason with the raw text after it; anything else raw. "" when empty.
  function proxyErrReason(raw) {
    const t = asStr(raw).replace(/\s+/g, " ").trim();
    if (!t) return "";
    const clip = t.length > 120 ? `${t.slice(0, 119)}…` : t;
    if (/[\u4e00-\u9fff]/.test(t)) return clip;
    const hit = PROXY_ERR_ZH.find(([re]) => re.test(t));
    return hit ? `${hit[1]}（${clip}）` : clip;
  }
  // The verdict line of a failed test: 连接失败：<reason>.
  const proxyFailText = (reason) => {
    const r = asStr(reason).trim();
    if (!r || r === "代理连接失败" || r === "连接失败") return "连接失败";
    return /^(代理)?连接失败/.test(r) ? r : `连接失败：${r}`;
  };

  // The reason a proxy test failed, from the API result: the last failing diagnostic step.
  function proxyTestErrText(res) {
    const steps = Array.isArray(res?.steps) ? res.steps : [];
    const failStep = [...steps].reverse().find((s) => s && s.ok === false) || steps[steps.length - 1];
    return proxyErrReason(asStr(failStep?.detail).trim() || asStr(res?.error).trim()) || "代理连接失败";
  }

  // Tip of the row speed icon (the result lives here, not as text in the narrow 其他 cell).
  function proxyTestTip(st, lat, testing) {
    if (st.kind === "direct") return "未绑定代理 IP";
    if (testing) return "正在测试代理 IP…";
    if (!lat) return "测试代理 IP";
    if (lat.ok) return `延迟 ${asStr(lat.label)}${st.kind === "geo" ? "" : " · 地区未知"} · 点击重新测试`;
    return `检测失败：${asStr(lat.err).trim() || asStr(lat.label)} · 点击重试`;
  }

  // Node content for a proxyFlagState: a real flag (or a 2-letter ISO chip when we have no SVG),
  // a "no proxy" globe-with-slash, a grey "not yet detected" globe, or a red "!" for a broken config.
  function flagNodeHtml(st, size = 16) {
    const sz = Math.max(10, Math.min(64, Math.round(Number(size) || 16)));
    if (st.kind === "geo") {
      return FLAG_CODES.has(st.cc)
        ? flagSvg(st.cc, sz)
        : `<span class="cc-chip">${esc(st.cc.toUpperCase())}</span>`;
    }
    // The accessible name doubles as the T-contract hook (P0-1g: the row must say 代理配置不完整).
    if (st.kind === "bad") return `<span class="node-bad" role="img" aria-label="代理配置不完整">!</span>`;
    const globe = `<circle cx="8" cy="8" r="6.25"/><path d="M1.75 8h12.5M8 1.75c1.75 1.7 2.65 3.8 2.65 6.25S9.75 12.55 8 14.25M8 1.75C6.25 3.45 5.35 5.55 5.35 8s.9 4.55 2.65 6.25"/>`;
    if (st.kind === "direct") {
      // globe with a slash (no proxy bound); the halo stroke (node background) keeps the slash legible
      return `<svg class="flag-ico is-direct" width="${sz}" height="${sz}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" aria-hidden="true">${globe}<path class="halo" d="M2.6 2.6l10.8 10.8" stroke-width="3.4"/><path d="M2.6 2.6l10.8 10.8"/></svg>`;
    }
    return `<svg class="flag-ico is-unknown${st.failed ? " is-failed" : ""}" width="${sz}" height="${sz}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.2" aria-hidden="true">${globe}</svg>`;
  }

  // "US/New York", "US" or 地区未知 for a detected exit (plain text: callers escape it). Never a
  // dangling slash for a missing city, never a default country.
  function geoLabel(geo) {
    const cc = asStr(geo?.countryCode).trim().toUpperCase();
    const city = asStr(geo?.city).trim();
    if (!cc) return city || "地区未知";
    return city ? `${cc}/${city}` : cc;
  }

  // Plain-text proxy summary for tooltips / inspector: never guesses a location.
  // Returns { addr, note, warn }: note says why the last test failed, that it passed (with or
  // without a location), or 未检测 when this session has no test result.
  function proxyStateTip(p, st) {
    const px = (p?.proxy && typeof p.proxy === "object") ? p.proxy : {};
    const scheme = asLow(px.scheme, "none").toUpperCase();
    if (st.kind === "direct") return { addr: "未绑定代理 IP · 本机直连", note: "", warn: false };
    if (st.kind === "bad") return { addr: "代理配置不完整", note: "", warn: true };
    const host = A.stripHostBrackets(asStr(px.host).trim());
    const addr = `${scheme} ${host.includes(":") ? `[${host}]` : host}:${asStr(px.port)}`;
    const fail = proxyFailReason(p?.id);
    // A click on the flag opens the proxy menu (测活 is in there), so the hint says so.
    if (fail) return { addr, note: `检测失败：${fail} · 点击打开代理菜单可重新测活`, warn: true };
    const okLat = proxyOkLatency(p?.id);
    if (okLat) {
      return st.kind === "geo"
        ? { addr, note: `已连通 · 延迟 ${okLat}`, warn: false }
        : { addr, note: `已连通 · 延迟 ${okLat} · 未获取到出口地区（GeoIP 不可达）`, warn: false };
    }
    return { addr, note: "未检测 · 点击打开代理菜单可测活", warn: false };
  }

  function flagSvg(code, size = 18) {
    const sz = Math.max(10, Math.min(64, Math.round(Number(size) || 18)));
    if (code === "vn") return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#da251d"/><polygon points="12,6.2 13.5,10.5 18,10.5 14.3,13.1 15.7,17.4 12,14.8 8.3,17.4 9.7,13.1 6,10.5 10.5,10.5" fill="#ffdd00"/></svg>`;
    if (code === "us") return `<svg width="${sz}" height="${sz}" viewBox="2 2 20 20" style="border-radius:50%;overflow:hidden;display:block"><rect width="24" height="24" fill="#fff"/><rect y="2" width="24" height="2.4" fill="#dc2626"/><rect y="6.8" width="24" height="2.4" fill="#dc2626"/><rect y="11.6" width="24" height="2.4" fill="#dc2626"/><rect y="16.4" width="24" height="2.4" fill="#dc2626"/><rect y="21.2" width="24" height="2.4" fill="#dc2626"/><rect width="12" height="12" fill="#1d4ed8"/></svg>`;
    if (code === "cn") return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#dc2626"/><polygon points="9,7 9.9,9.6 12.6,9.6 10.4,11.2 11.2,13.8 9,12.2 6.8,13.8 7.6,11.2 5.4,9.6 8.1,9.6" fill="#facc15"/></svg>`;
    if (code === "de") return `<svg width="${sz}" height="${sz}" viewBox="2 2 20 20" style="border-radius:50%;overflow:hidden;display:block"><rect y="2" width="24" height="6.7" fill="#111827"/><rect y="8.7" width="24" height="6.7" fill="#dc2626"/><rect y="15.4" width="24" height="6.7" fill="#facc15"/></svg>`;
    if (code === "jp") return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#fff" stroke="#cbd5e1"/><circle cx="12" cy="12" r="4.5" fill="#dc2626"/></svg>`;
    if (code === "sg") return `<svg width="${sz}" height="${sz}" viewBox="2 2 20 20" style="border-radius:50%;overflow:hidden;display:block"><rect width="24" height="12" fill="#dc2626"/><rect y="12" width="24" height="12" fill="#fff"/><circle cx="8" cy="7" r="2.6" fill="#fff"/><circle cx="9.2" cy="7" r="2.2" fill="#dc2626"/></svg>`;
    if (code === "uk") return `<svg width="${sz}" height="${sz}" viewBox="2 2 20 20" style="border-radius:50%;overflow:hidden;display:block"><rect width="24" height="24" fill="#1e3a8a"/><path d="M0 0L24 24M24 0L0 24" stroke="#fff" stroke-width="3.4"/><path d="M12 0V24M0 12H24" stroke="#fff" stroke-width="4.8"/><path d="M12 0V24M0 12H24" stroke="#dc2626" stroke-width="2.5"/></svg>`;
    return `<svg width="${sz}" height="${sz}" viewBox="0 0 24 24" fill="none" stroke="var(--text-3)" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M3.5 9h17M3.5 15h17M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>`;
  }

  function tagColor(name) {
    const s = asStr(name);
    const ex = A.getExtras();
    const stored = uiColor(safeGet(ex.tagColors, s, ""), "");
    if (stored) return stored;
    let h = 0;
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
    return TAG_PALETTE[h % TAG_PALETTE.length];
  }

  // The row whose context menu / quick menu / quick popover is open keeps the hover band (.is-ctx).
  // Applied to existing nodes only (never in row HTML, T7); syncRowSelectedClasses() re-applies it.
  function setCtxRow(id) {
    state.ctxRowId = id ? String(id) : null;
    $$("#profiles-tbody tr.is-ctx").forEach((tr) => {
      if (tr.dataset.rowId !== state.ctxRowId) tr.classList.remove("is-ctx");
    });
    if (state.ctxRowId) $(`#profiles-tbody tr[data-row-id="${CSS.escape(state.ctxRowId)}"]`)?.classList.add("is-ctx");
  }

  // An edited quick note is saved whenever its popover is dismissed (an outside click, a right-click
  // or button on another row, a dialog opening, scroll, resize ...); only an explicit discard
  // (Escape, 取消) drops the edit. Roxy: clicking away keeps the note.
  let commitQuickNote = null; // set in bindEvents (savePopNote)
  function commitDirtyQuickNote() {
    const note = $("#pop-note");
    if (note?.classList.contains("open") && state.popNoteId && commitQuickNote && $("#pop-note-input").value !== state.popNoteOrig) {
      commitQuickNote();
    }
  }

  // Closes every menu (.rx-menu) and popover. The click shield goes with the menus (R4: menus only
  // open through openMenu() and only close here). When focus was inside the menu or popover it goes
  // back to the trigger (openMenu / openPopover remember it).
  // A dirty quick note is saved first unless the caller discards it ({ discardNote: true }, which
  // also drops a kept draft of that note).
  function closeAllMenus({ discardNote = false } = {}) {
    if (!discardNote) commitDirtyQuickNote();
    else if (state.popNoteId && $("#pop-note")?.classList.contains("open")) safeDel(state.popNoteDrafts, state.popNoteId);
    cancelSubIntent();
    const ae = document.activeElement;
    const menuHadFocus = Boolean(ae && ae.closest && ae.closest(".rx-menu.open, .popover.open"));
    state.popTrigger = null;
    $$(".rx-menu.open, .popover.open").forEach((el) => el.classList.remove("open"));
    resetSearchPickerState();
    $$(".ctx-row.sub-open").forEach((r) => r.classList.remove("sub-open"));
    $$(".rx-menu .is-focus").forEach((x) => x.classList.remove("is-focus"));
    $$(".chain-node.is-open").forEach((el) => el.classList.remove("is-open"));
    $("#menu-shield")?.classList.add("hidden");
    state.menuKbdItem = null;
    setCtxRow(null);
    hideTooltip();
    const back = state.menuReturnFocus;
    const backKey = state.menuReturnKey;
    state.menuReturnFocus = null;
    state.menuReturnKey = null;
    if (menuHadFocus) {
      // A row trigger a re-render replaced meanwhile (a save's refresh) is found again in its row.
      focusReturnTarget(back, backKey);
      // A trigger that cannot take focus (e.g. the tags cell) never leaves it in the closed layer.
      if (document.activeElement === ae) ae.blur();
    }
  }

  // Outside dismissal (document click, scroll): closeAllMenus, which saves an edited quick note.
  function dismissMenusOutside() {
    closeAllMenus();
  }

  // Places a menu / popover and opens it.
  // - point {x, y} (right-click): at the pointer +1px, flipped to the other side of the pointer when
  //   it would overflow; the scale animation starts from the corner nearest the pointer.
  // - element anchor: under the anchor with a 2px gap (above when there is no room), left-aligned
  //   (right-aligned with alignRight); menus are at least max(200, anchor width) wide.
  function placeFloating(el, anchorOrPt, alignRight = false) {
    const vw = window.innerWidth, vh = window.innerHeight;
    const a = anchorOrPt instanceof Element ? anchorOrPt.getBoundingClientRect() : null;
    if (el.classList.contains("rx-menu")) el.style.minWidth = a ? `${Math.round(Math.max(200, a.width))}px` : "";
    el.style.left = "0px";
    el.style.top = "0px";
    el.classList.add("open");
    const w = el.offsetWidth || el.getBoundingClientRect().width;
    const h = el.offsetHeight || el.getBoundingClientRect().height;
    let x = 0, y = 0, fromRight = false, fromBottom = false;
    if (a) {
      x = alignRight ? a.right - w : a.left;
      fromRight = alignRight;
      y = a.bottom + 2;
      if (y + h > vh - 8 && a.top - h - 2 >= 8) { y = a.top - h - 2; fromBottom = true; }
    } else {
      const px = Number(anchorOrPt?.x) || 0, py = Number(anchorOrPt?.y) || 0;
      x = px + 1;
      y = py + 1;
      if (x + w > vw - 8 && px - w - 1 >= 8) { x = px - w - 1; fromRight = true; }
      if (y + h > vh - 8 && py - h - 1 >= 8) { y = py - h - 1; fromBottom = true; }
    }
    x = Math.max(8, Math.min(vw - w - 8, x));
    y = Math.max(8, Math.min(vh - h - 8, y));
    el.style.left = `${Math.round(x)}px`;
    el.style.top = `${Math.round(y)}px`;
    el.style.setProperty("--menu-origin", `${fromBottom ? "bottom" : "top"} ${fromRight ? "right" : "left"}`);
  }

  // Opens an .rx-menu (context menu, proxy / account quick menus): placement, click shield, focus on
  // the menu itself for the keyboard. A keyboard-opened menu starts with its first item focused.
  function openMenu(menu, anchorOrPt, { alignRight = false, byKeyboard = false } = {}) {
    const ae = document.activeElement;
    state.menuReturnFocus = ae && ae !== document.body && !menu.contains(ae) ? ae : null;
    state.menuReturnKey = rowReturnKey(state.menuReturnFocus);
    $$(".ctx-row.sub-open", menu).forEach((r) => r.classList.remove("sub-open"));
    $$(".is-focus", menu).forEach((x) => x.classList.remove("is-focus"));
    $$(".ctx-submenu", menu).forEach((s) => { s.classList.remove("flip-left"); s.style.top = ""; });
    state.menuKbdItem = null;
    cancelSubIntent();
    placeFloating(menu, anchorOrPt, alignRight);
    $("#menu-shield")?.classList.remove("hidden");
    try { menu.focus({ preventScroll: true }); } catch {}
    if (byKeyboard) menuMoveFocus(menu, menuLevelItems(menu)[0] || null);
  }

  // Opens a .popover (pass-through outside clicks, no shield: T6). Like a menu it remembers what had
  // focus (else its trigger) so Escape / Tab out hand focus back there (closeAllMenus), and it moves
  // focus inside so the keyboard reaches its content: `focus` is an element, "panel" (the popover
  // itself, a Tab starting point), false (the caller focuses), or null (the first focusable).
  function openPopover(pop, anchor, { alignRight = false, focus = null } = {}) {
    const ae = document.activeElement;
    const trig = anchor instanceof Element ? anchor : null;
    state.menuReturnFocus = ae && ae !== document.body && !pop.contains(ae) ? ae : trig;
    state.menuReturnKey = rowReturnKey(state.menuReturnFocus);
    state.popTrigger = trig;
    placeFloating(pop, anchor, alignRight);
    if (focus === false) return;
    const target = focus === "panel" ? pop : (focus && isShown(focus) && !focus.disabled ? focus : null) || focusablesIn(pop)[0] || pop;
    if (target === pop && !pop.hasAttribute("tabindex")) pop.setAttribute("tabindex", "-1");
    try { target.focus({ preventScroll: true }); } catch {}
  }

  // ---- Menu keyboard model (virtual focus: DOM focus stays on the menu, .is-focus marks the item) ----
  function menuItemUsable(el) {
    return Boolean(el) && !el.disabled && el.getClientRects().length > 0;
  }

  // Items of one level: the root menu (tiles, items, colour dots; never submenu content) or a submenu.
  function menuLevelItems(level) {
    const isSub = level.classList.contains("ctx-submenu");
    return $$(".ctx-top-btn, .ctx-item, .ctx-color-dot", level).filter((el) => {
      const sub = el.closest(".ctx-submenu");
      return (isSub ? sub === level : !sub) && menuItemUsable(el);
    });
  }

  function menuMoveFocus(menu, item) {
    $$(".is-focus", menu).forEach((x) => x.classList.remove("is-focus"));
    state.menuKbdItem = item || null;
    if (!item) return;
    item.classList.add("is-focus");
    item.scrollIntoView?.({ block: "nearest" });
  }

  // DOM focus left on an item of another .ctx-row (e.g. a programmatic focus) would keep that row's
  // submenu shown through :focus-within (kept for keyboard users, T5) beside the one being opened:
  // hand focus back to the menu itself (the keyboard cursor is the virtual .is-focus anyway).
  function releaseRowFocus(menu, keepRow = null) {
    const ae = document.activeElement;
    if (!menu || !ae || ae === menu || !menu.contains(ae)) return;
    const r = ae.closest(".ctx-row");
    if (r && (!keepRow || !r.contains(keepRow))) { try { menu.focus({ preventScroll: true }); } catch {} }
  }

  // Opens the submenu of a .ctx-row (closing its siblings) and keeps it on screen: flips it to the
  // left when there is no room on the right (measured width, not a constant), and lifts it when it
  // would overflow the bottom.
  function openSubmenu(row) {
    if (!row) return;
    releaseRowFocus(row.closest(".rx-menu"), row);
    const parent = row.parentElement;
    $$(":scope > .ctx-row.sub-open", parent).forEach((r) => { if (r !== row) r.classList.remove("sub-open"); });
    const sub = $(":scope > .ctx-submenu", row);
    if (sub && !row.classList.contains("sub-open")) subOpenedAt.set(sub, performance.now());
    row.classList.add("sub-open");
    if (!sub) return;
    sub.classList.remove("flip-left");
    sub.style.top = "";
    const vw = window.innerWidth, vh = window.innerHeight;
    const r = row.getBoundingClientRect();
    const sw = sub.offsetWidth, sh = sub.offsetHeight;
    if (r.right + sw > vw - 8 && r.left - sw >= 8) sub.classList.add("flip-left");
    if (r.top - 4 + sh > vh - 8) {
      // Grow upward (Roxy: top = -(h - itemH), last item level with the parent item); lift further
      // only when that still overflows, and never above the viewport.
      const aligned = -(sh - r.height) + 4;
      const fit = vh - 8 - sh - r.top;
      sub.style.top = `${Math.round(Math.max(8 - r.top, Math.min(aligned, fit)))}px`;
    }
  }

  function closeSubmenus(scope) {
    releaseRowFocus(scope?.closest?.(".rx-menu") || null);
    $$(".ctx-row.sub-open", scope).forEach((r) => r.classList.remove("sub-open"));
  }

  // Submenu hover intent (menu-aim): with no submenu open, hovering a .ctx-row opens its submenu at
  // once. Once one is open, entering another parent-level item never switches (or closes) it while
  // the pointer is on the move: the switch happens once the pointer rests on that item
  // (SWITCH_REST_MS, within SWITCH_JITTER_PX), or after SWITCH_MAX_MS; a pointer that reaches the
  // open submenu cancels it. So any path into the submenu (straight, diagonal, or one that sags
  // down, even down-left, across the rows below before turning right) keeps it, and a deliberate
  // move to a sibling switches as soon as the pointer settles there (about SWITCH_REST_MS + one
  // SWITCH_CHECK_MS after it stops).
  // A mouse click on a submenu item counts only when the press began on that same item and the
  // submenu has been open for SUB_CLICK_GUARD_MS: content that just appeared under the pointer
  // is never activated by a click meant for what was there before.
  // (CSS keeps the :hover-only submenus of the other rows hidden meanwhile.)
  // Aim (aimAtSubmenu): the triangle from the point where the pointer left the open row (or its
  // submenu) to the submenu's near corners (SWITCH_AIM_SLACK_PX), plus any net sideways move toward
  // the submenu's side (at least SWITCH_AIM_MIN_PX and a fifth of the vertical move), is the path of
  // a pointer heading for the submenu. A pointer resting on a sibling there switches only after a
  // grace time: SWITCH_AIMED_REST_MS, or SWITCH_DEEP_REST_MS in the approach zone right in front of
  // the submenu (within SWITCH_AIM_DEEP_PX of its near edge, level with it give or take one row),
  // where a curved path that dips onto a sibling turns and hesitates. A move straight down / up to a
  // sibling, or back away from the submenu, is a deliberate choice and switches after
  // SWITCH_REST_MS; a click on the sibling switches at once. The aim only protects a row the pointer
  // settled on (switched to by a rest or click, or rested on for SWITCH_SETTLE_MS): a row merely
  // passed over on the way to another one (it opened at once, no submenu being open) never holds
  // that one back.
  // A hover switch the pointer did not wait for (it moved on within SWITCH_REACT_MS of the switch:
  // a move planned before the new submenu appeared, e.g. a hesitation longer than the grace) never
  // lets that move's click land on the new submenu: until the pointer has rested SUB_CONFIRM_REST_MS
  // inside it, a mouse click there is ignored. So a hover switch can never activate a sibling's item.
  const SWITCH_REST_MS = 90;
  const SWITCH_AIMED_REST_MS = 350;
  const SWITCH_DEEP_REST_MS = 750;
  const SWITCH_SETTLE_MS = 120;
  const SWITCH_AIM_MIN_PX = 6;
  const SWITCH_AIM_SLACK_PX = 12;
  const SWITCH_AIM_DEEP_PX = 72;
  const SWITCH_JITTER_PX = 3;
  const SWITCH_CHECK_MS = 40;
  const SWITCH_MAX_MS = 1500;
  const SWITCH_REACT_MS = 250;
  const SUB_CONFIRM_REST_MS = 250;
  const SUB_CLICK_GUARD_MS = 250;

  // Point p inside triangle a-b-c (edges included).
  function inTriangle(p, a, b, c) {
    const s = (p1, p2, p3) => (p1.x - p3.x) * (p2.y - p3.y) - (p2.x - p3.x) * (p1.y - p3.y);
    const d1 = s(p, a, b);
    const d2 = s(p, b, c);
    const d3 = s(p, c, a);
    const neg = d1 < 0 || d2 < 0 || d3 < 0;
    const pos = d1 > 0 || d2 > 0 || d3 > 0;
    return !(neg && pos);
  }

  // Is the pointer (p), which left the open row `openRow` at `from`, heading for its submenu?
  // "deep": in the approach zone right in front of it; "aimed": on a path toward it; "": neither.
  function aimAtSubmenu(openRow, from, p) {
    const sub = openRow && $(":scope > .ctx-submenu", openRow);
    if (!sub || !from || !p) return "";
    const sr = sub.getBoundingClientRect();
    const rr = openRow.getBoundingClientRect();
    if (!sr.width || !sr.height) return "";
    const right = sr.left + sr.width / 2 >= rr.left + rr.width / 2;
    const dx = (p.x - from.x) * (right ? 1 : -1);
    const nx = right ? sr.left : sr.right;
    const toward = dx >= Math.max(SWITCH_AIM_MIN_PX, Math.abs(p.y - from.y) * 0.2);
    if (!toward && !(dx > 0 && inTriangle(p, from, { x: nx, y: sr.top - SWITCH_AIM_SLACK_PX }, { x: nx, y: sr.bottom + SWITCH_AIM_SLACK_PX }))) return "";
    const gap = (nx - p.x) * (right ? 1 : -1); // what is left to the submenu's near edge
    const level = p.y >= sr.top - rr.height && p.y <= sr.bottom + rr.height;
    return dx >= SWITCH_AIM_MIN_PX && gap <= SWITCH_AIM_DEEP_PX && level ? "deep" : "aimed";
  }
  const subOpenedAt = new WeakMap();
  let subIntentTimer = 0;
  function cancelSubIntent() {
    if (subIntentTimer) clearTimeout(subIntentTimer);
    subIntentTimer = 0;
  }

  // Keydown while an .rx-menu is open (document, capture): ↑/↓ (horizontal groups such as the
  // shortcut tiles and the colour dots count as one stop), ←/→ inside a group, → opens a submenu and
  // ← closes it, Home/End, Enter/Space activate, Tab closes, a letter jumps to the next item whose
  // label starts with it. Escape is left to the global handler (menus close first).
  function handleMenuKeydown(e) {
    const menu = $(".rx-menu.open");
    if (!menu || e.isComposing) return;
    if (e.target?.closest?.("input, textarea, select") && !menu.contains(e.target)) return;
    cancelSubIntent(); // the keyboard takes over from a pending hover switch
    const k = e.key;
    if (k === "Escape") return;
    if (k === "Tab") { closeAllMenus(); return; }
    let cur = state.menuKbdItem && menu.contains(state.menuKbdItem) && menuItemUsable(state.menuKbdItem) ? state.menuKbdItem : null;
    const level = cur?.closest(".ctx-submenu") || menu;
    const items = menuLevelItems(level);
    const group = (el) => el?.closest(".ctx-top-3, .ctx-colors-row") || null;
    const groupEntry = (el) => {
      const g = group(el);
      if (!g) return el;
      return $(".ctx-color-dot.is-sel", g) && menuItemUsable($(".ctx-color-dot.is-sel", g)) ? $(".ctx-color-dot.is-sel", g) : items.find((x) => group(x) === g) || el;
    };
    const handled = () => { e.preventDefault(); e.stopPropagation(); };
    if (k === "ArrowDown" || k === "ArrowUp") {
      handled();
      if (!items.length) return;
      if (level === menu) closeSubmenus(menu);
      if (!cur) return menuMoveFocus(menu, groupEntry(k === "ArrowDown" ? items[0] : items[items.length - 1]));
      const dir = k === "ArrowDown" ? 1 : -1;
      const g = group(cur);
      let i = items.indexOf(cur);
      do { i = (i + dir + items.length) % items.length; } while (g && group(items[i]) === g && items[i] !== cur);
      menuMoveFocus(menu, groupEntry(items[i]));
    } else if (k === "Home" || k === "End") {
      handled();
      if (items.length) menuMoveFocus(menu, groupEntry(k === "Home" ? items[0] : items[items.length - 1]));
    } else if (k === "ArrowRight" || k === "ArrowLeft") {
      handled();
      if (!cur) return;
      const g = group(cur);
      if (g) {
        const gi = items.filter((x) => group(x) === g);
        const j = gi.indexOf(cur) + (k === "ArrowRight" ? 1 : -1);
        if (j >= 0 && j < gi.length) menuMoveFocus(menu, gi[j]);
        return;
      }
      const row = cur.parentElement?.classList.contains("ctx-row") ? cur.parentElement : null;
      if (k === "ArrowRight" && row && cur === $(":scope > .ctx-item", row)) {
        openSubmenu(row);
        const sub = $(":scope > .ctx-submenu", row);
        if (sub) menuMoveFocus(menu, menuLevelItems(sub)[0] || cur);
      } else if (k === "ArrowLeft" && level !== menu) {
        const parentRow = level.closest(".ctx-row");
        parentRow?.classList.remove("sub-open");
        menuMoveFocus(menu, parentRow ? $(":scope > .ctx-item", parentRow) : null);
      }
    } else if (k === "Enter" || k === " " || k === "Spacebar") {
      handled();
      if (!cur) return;
      const row = cur.parentElement?.classList.contains("ctx-row") ? cur.parentElement : null;
      if (row && cur === $(":scope > .ctx-item", row)) {
        openSubmenu(row);
        const sub = $(":scope > .ctx-submenu", row);
        if (sub) menuMoveFocus(menu, menuLevelItems(sub)[0] || cur);
        return;
      }
      cur.click();
    } else if (k.length === 1 && /\S/.test(k) && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const ch = k.toLowerCase();
      const start = cur ? items.indexOf(cur) : -1;
      for (let n = 1; n <= items.length; n++) {
        const it = items[(start + n) % items.length];
        const label = (it.textContent || it.getAttribute("aria-label") || "").trim().toLowerCase();
        if (label.startsWith(ch)) { handled(); menuMoveFocus(menu, it); return; }
      }
    }
  }

  // --------------------------------------------------------------------------
  // Tooltips: one rich card (#rx-tooltip, chain nodes) + one simple tip (#tip-sm, [data-tip]).
  // Both: centred above the anchor (below when there is no room), clamped 8px inside the viewport,
  // pointer-events none (never block a click), hidden at once on leave / scroll / wheel / press /
  // Escape / resize. Text of simple tips goes in via textContent.
  // --------------------------------------------------------------------------
  const RICH_TIP_DELAY = 120; // T4: the P2-4i budget is 180ms (Roxy uses 200)
  const SMALL_TIP_DELAY = 500;

  function placeTip(tip, anchor, gap) {
    // Measure at the viewport origin: a fixed box with width:auto is sized to the room right of its
    // current left, so a tip last placed near the right edge would be measured narrow and tall
    // (wrapped) here and then lay out wider once moved, off-centre and floating above its anchor.
    tip.classList.remove("below", "right");
    tip.style.left = "0px";
    tip.style.top = "0px";
    const a = anchor.getBoundingClientRect();
    const w = tip.offsetWidth;
    const h = tip.offsetHeight;
    if (anchor.dataset?.tipPos === "right" && a.right + gap + w + 8 <= window.innerWidth) {
      // Beside the anchor (collapsed sidebar rail), vertically centred, arrow on the left edge.
      const cy = a.top + a.height / 2;
      const ry = Math.max(8, Math.min(window.innerHeight - h - 8, cy - h / 2));
      tip.classList.add("right");
      tip.style.left = `${Math.round(a.right + gap)}px`;
      tip.style.top = `${Math.round(ry)}px`;
      tip.style.setProperty("--arrow-y", `${Math.round(Math.max(8, Math.min(h - 8, cy - Math.round(ry))))}px`);
      return;
    }
    const cx = a.left + a.width / 2;
    const x = Math.max(8, Math.min(window.innerWidth - w - 8, cx - w / 2));
    let y = a.top - h - gap;
    const below = y < 8;
    if (below) y = a.bottom + gap;
    tip.classList.toggle("below", below);
    tip.style.left = `${Math.round(x)}px`;
    tip.style.top = `${Math.round(y)}px`;
    tip.style.setProperty("--arrow-x", `${Math.round(Math.max(10, Math.min(w - 10, cx - Math.round(x))))}px`);
  }

  function showTooltip(anchor, html) {
    clearTimeout(state.ttTimer);
    if (!anchor || !anchor.isConnected) return;
    if ($(".rx-menu.open, .popover.open")) return;
    state.ttAnchor = anchor;
    state.ttTimer = setTimeout(() => {
      if (state.ttAnchor !== anchor || !anchor.isConnected || $(".rx-menu.open, .popover.open")) {
        hideTooltip();
        return;
      }
      hideSmallTip();
      const tt = $("#rx-tooltip");
      tt.classList.remove("show");
      tt.innerHTML = html;
      placeTip(tt, anchor, 4);
      void tt.offsetWidth; // start the slide from the side chosen above
      tt.classList.add("show");
    }, RICH_TIP_DELAY);
  }

  function showSmallTip(anchor) {
    const text = asStr(anchor?.dataset?.tip).trim();
    if (!text || !anchor.isConnected) return;
    const tip = $("#tip-sm");
    if (!tip) return;
    tip.classList.remove("show");
    tip.classList.toggle("wide", anchor.dataset.tipWide === "1"); // e.g. a whole window id on one line
    tip.textContent = text;
    placeTip(tip, anchor, 6);
    void tip.offsetWidth;
    tip.classList.add("show");
  }

  function hideSmallTip() {
    clearTimeout(state.tipTimer);
    state.tipAnchor = null;
    $("#tip-sm")?.classList.remove("show");
  }

  // Rich card only: leaving a chain node must not cancel a simple tip just armed on the element the
  // pointer moved onto (pointerover on the new target fires before the node's mouseout).
  function hideRichTooltip() {
    state.ttHoverSeq++;
    clearTimeout(state.ttTimer);
    state.ttAnchor = null;
    $("#rx-tooltip")?.classList.remove("show");
  }

  function hideTooltip() {
    hideRichTooltip();
    hideSmallTip();
  }

  // "最后刷新: 3分钟前" on the list refresh buttons (attribute only; refreshed every 60s)
  function relTimeFromMs(ts) {
    if (!ts) return "尚未刷新";
    const diff = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diff < 60) return "刚刚";
    if (diff < 3600) return `${Math.floor(diff / 60)}分钟前`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}小时前`;
    return `${Math.floor(diff / 86400)}天前`;
  }

  function updateRefreshTips() {
    const rel = relTimeFromMs(state.lastRefreshAt);
    $("#btn-tb-refresh")?.setAttribute("data-tip", `最后刷新: ${rel}`);
    $("#btn-top-refresh")?.setAttribute("data-tip", `最后刷新: ${rel}`);
  }

  // --------------------------------------------------------------------------
  // Theme, Density & Sidebar State
  // --------------------------------------------------------------------------
  function applyTheme(t, save = true) {
    const v = ["light", "dim", "dark"].includes(t) ? t : "light";
    document.documentElement.setAttribute("data-theme", v);
    if (save) {
      A.getExtras().theme = v;
      A.saveExtras();
    }
    $$("[data-set-theme]").forEach((b) => b.classList.toggle("active", b.dataset.setTheme === v));
  }

  function applyDensity(d, save = true) {
    const v = ["compact", "normal", "relaxed"].includes(d) ? d : "normal";
    document.documentElement.setAttribute("data-density", v);
    if (save) {
      A.getExtras().density = v;
      A.saveExtras();
    }
    $$("[data-density]").forEach((b) => b.classList.toggle("primary", b.dataset.density === v));
  }

  // Collapsed rail: every nav icon (and the create button) gets its label as a right-hand tip; the
  // expanded sidebar shows the labels, so the tips are removed again. The collapsed rail hides the
  // label spans (display:none drops them from the accessibility tree), so each icon button also gets
  // the label as its aria-label while collapsed; expanded, the visible label names it again.
  function applySidebarCollapsed(flag, save = true) {
    const on = Boolean(flag);
    $("#sidebar").classList.toggle("collapsed", on);
    $$("#sidebar .nav-item").forEach((el) => {
      const label = asStr(el.querySelector(".nav-label")?.textContent).trim();
      if (on && label) {
        el.dataset.tip = label;
        el.dataset.tipPos = "right";
        el.dataset.tipDelay = "200";
        el.setAttribute("aria-label", label);
      } else {
        delete el.dataset.tip;
        delete el.dataset.tipPos;
        delete el.dataset.tipDelay;
        el.removeAttribute("aria-label");
      }
    });
    const cta = $("#btn-new-profile"); // keeps its own tip (with the shortcut); only its side changes
    if (cta) {
      const ctaLabel = asStr(cta.querySelector(".cta-label")?.textContent).trim();
      if (on) { cta.dataset.tipPos = "right"; if (ctaLabel) cta.setAttribute("aria-label", ctaLabel); }
      else { delete cta.dataset.tipPos; cta.removeAttribute("aria-label"); }
    }
    hideSmallTip();
    if (save) {
      A.getExtras().sidebarCollapsed = Boolean(flag);
      A.saveExtras();
    }
  }

  // --------------------------------------------------------------------------
  // Data Refresh & Status Rendering (Preserving Open Dropdowns & Active Inputs)
  // --------------------------------------------------------------------------
  // Quick-tag toggles still being saved stay visible on top of any snapshot (a poll that was served
  // before the save landed), so the popover and the row never flicker back or toggle twice.
  function applyTagOverlay(p) {
    const ov = p && state.tagOverlay[p.id];
    if (!ov) return;
    const set = new Set(safeTagsList(p));
    ov.forEach((on, t) => { if (on) set.add(t); else set.delete(t); });
    p.tags = Array.from(set);
  }

  // Engine reachability, from consecutive failed refreshes: 2 in a row (one blip is not an outage,
  // 10s of polls is), or one that timed out (a hung engine), says so in the shell (status bar,
  // header pill, a banner over the list) until the next good answer.
  const OFFLINE_AFTER_FAILURES = 2;
  function setEngineOffline(on) {
    if (state.engineOffline === on) return;
    state.engineOffline = on;
    $("#engine-offline-banner")?.classList.toggle("hidden", !on);
    $("#pv-windows")?.classList.toggle("is-offline", on);
    renderShellStatus();
  }

  // `quietFail`: a failure shows no toast of its own (the caller says what failed).
  async function refreshAll(silent = true, isBackgroundPoll = false, quietFail = false) {
    if (isBackgroundPoll && (state.resizingCol || $(".name-inline-input"))) return;
    // The 5s poll never stacks: a slow or hung engine gets one poll at a time, so user requests
    // (start / stop / save) are not queued behind dead GETs. A hung one ends at the adapter's GET
    // timeout, so the poll carries on.
    if (isBackgroundPoll && state.pollInFlight) return;
    const seq = ++state.refreshSeq;
    if (isBackgroundPoll) state.pollInFlight = true;
    try {
      // A background poll re-reads the recycle bin only now and then (the engine sums each deleted
      // window's directory size), unless the recycle tab is on screen.
      const trashOpt = isBackgroundPoll && state.activeTab !== "recycle" ? "cached" : "fresh";
      const [profData, health, kernData] = await Promise.all([A.listProfiles({ trash: trashOpt }), A.getHealth(), A.listKernels()]);
      // An older request that answers after a newer one was applied (a poll served before a start
      // finished) would put the old state back: drop it.
      if (seq < state.appliedRefreshSeq) return;
      state.appliedRefreshSeq = seq;
      state.pollFailures = 0;
      state.profiles = profData.profiles || [];
      state.profiles.forEach(applyTagOverlay);
      // A window that runs now (started by the API, another client or a retry) has no launch error.
      for (const p of state.profiles) {
        if (p?.status?.state === "Running" && hasOwn(state.launchErr, p.id)) {
          safeDel(state.launchErr, p.id);
          if (state.launchErrId === p.id && $("#pop-launch-err")?.classList.contains("open")) closeAllMenus();
        }
      }
      // Start warnings of runs this page did not start (API, another tab): once per run. The first
      // load only takes note of the runs already going.
      noteRunWarnings(!state.loaded || Boolean(state.loadError));
      state.recycleBin = profData.recycleBin || [];
      state.trashMode = asStr(profData.trashMode, "unknown");
      state.folders = profData.folders || [];
      state.health = health || {};
      state.kernels = kernData.kernels || [];
      if (!state.loaded || state.loadError) state.lastTbodyHtml = ""; // skeleton / error rows -> real rows
      state.loaded = true;
      state.loadError = "";
      state.lastRefreshAt = Date.now();
      state.engineOffline = false; // renderShellStatus below paints the live values again
      $("#engine-offline-banner")?.classList.add("hidden");
      $("#pv-windows")?.classList.remove("is-offline");

      renderFilterOptions();
      renderSavedViewTabs();
      renderShellStatus();
      renderWindowsTable();
      renderSecondaryDynamic();
      // Health came with this refresh: an open edit-proxy drawer follows the engine's flags (a
      // reconnect to an older / newer build hides / shows 刷新代理 IP).
      if ($("#drawer-edit-proxy")?.classList.contains("open")) syncEpRotateBtn();
      // The same for open settings: the 刷新代理 IP and 在线更新 cards follow engine flags.
      if ($("#modal-health")?.classList.contains("open")) {
        renderHealthKvList();
        syncRefreshRouteCard();
        syncUpdaterCard(false);
      }
      if (cap("updater") && !state.updater.autoChecked) maybeAutoCheckUpdates();
      reconcileSyncFromHealth(state.health);
      reconcileScriptRunnerFromHealth();
      if (state.activeNav === "sync" && cap("windowArrange") && !state.syncLive.monitorsLoaded && !state.syncLive.monitorsLoading) {
        loadSyncMonitors(true);
      }
      updateRefreshTips();
      if (!silent) toast("列表与引擎状态已刷新");
    } catch (e) {
      if (seq < state.appliedRefreshSeq) return; // a newer refresh already answered
      state.pollFailures++;
      // A GET that timed out (adapter GET_TIMEOUT_MS, 2 poll periods with no answer) is already an
      // outage, not a blip: a hung engine says so at once.
      if (e?.timeout) state.pollFailures = Math.max(state.pollFailures, OFFLINE_AFTER_FAILURES);
      if (state.loaded && state.pollFailures >= OFFLINE_AFTER_FAILURES) setEngineOffline(true);
      if (!state.loaded) {
        // First load failed: leave the skeleton for an error empty state (重试); the 5s poll retries.
        state.loaded = true;
        state.loadError = asStr(e?.message, "未知错误") || "未知错误";
        state.lastTbodyHtml = "";
        renderWindowsTable();
        // The shell stops saying 检测中: nothing is known until the poll reaches the engine.
        const cdbEl = $("#st-cdb");
        if (cdbEl) { cdbEl.textContent = "—"; cdbEl.style.color = "var(--text-3)"; }
        $("#hdr-kernel-summary").textContent = "引擎未连接 · 自动重试中";
        $("#btn-banner-kernels")?.setAttribute("aria-label", "内核管理：引擎未连接 · 自动重试中");
        $("#btn-banner-kernels")?.classList.add("is-offline");
        return;
      }
      if (!isBackgroundPoll && !quietFail) toast("刷新失败: " + e.message, "err");
    } finally {
      if (isBackgroundPoll) state.pollInFlight = false;
    }
  }
  window.refreshProfiles = () => refreshAll(true, false);

  // Refresh buttons: spinning icon + aria-busy, no toast (the list itself shows the result). A click
  // while a refresh is in flight never runs a second fetch in parallel: it only joins the running
  // refresh (its button spins too) and queues one more pass, so the list still reflects everything
  // that changed before the click. The call that owns the refresh clears the busy state of every
  // joined button once its whole loop (queued pass included) is done. Never sets `disabled`.
  function setRefreshBusy(btn, on) {
    if (on) btn.setAttribute("aria-busy", "true"); else btn.removeAttribute("aria-busy");
    $("svg", btn)?.classList.toggle("spinning", on);
  }

  async function manualRefresh(btn) {
    hideTooltip();
    if (btn) {
      state.refreshBtns.add(btn);
      setRefreshBusy(btn, true);
    }
    if (state.refreshing) {
      state.refreshQueued = true;
      return;
    }
    state.refreshing = true;
    const t0 = Date.now();
    try {
      do {
        state.refreshQueued = false;
        await refreshAll(true, false);
      } while (state.refreshQueued);
    } finally {
      state.refreshing = false;
      const btns = [...state.refreshBtns];
      state.refreshBtns.clear();
      // keep one visible turn of the icon even when the fetch is instant; a button that joined a
      // newer refresh in the meantime stays busy (that refresh's owner clears it)
      setTimeout(() => {
        btns.forEach((b) => { if (!state.refreshBtns.has(b)) setRefreshBusy(b, false); });
      }, Math.max(0, 600 - (Date.now() - t0)));
    }
  }

  function renderShellStatus() {
    const h = state.health || {};
    // The engine serves this page: without a health answer its address is the page's own host.
    $("#st-addr").textContent = h.host && h.port ? `${h.host}:${h.port}` : (location.host || "—");
    if (h.name && asLow(h.name).includes("rust")) $("#hdr-engine-tag").textContent = "Rust";
    // A brand dot while an original Workspace is detected and not yet imported in this session.
    const legacyHint = Boolean(h.hasLegacyWorkspace) && !state.legacyImported;
    $("#legacy-dot")?.classList.toggle("hidden", !legacyHint);
    const legacyTip = legacyHint ? "已检测到原版 Kameleo Workspace：点击导入 profile.bin" : "从原版 Kameleo Workspace 导入 profile.bin";
    $("#btn-top-legacy")?.setAttribute("aria-label", legacyTip);
    $("#btn-top-legacy")?.setAttribute("data-tip", legacyTip);

    const cdbEl = $("#st-cdb");
    const known = Boolean(state.health) && !state.engineOffline; // offline: last answers are not facts
    if (cdbEl) {
      // Text-only status: the AA text tokens (the bright --green / --red are for dots and icons).
      cdbEl.textContent = !known ? "—" : h.hasCdb ? "已就绪" : "缺失";
      cdbEl.style.color = !known ? "var(--text-3)" : h.hasCdb ? "var(--green-text)" : "var(--red-text)";
    }

    const runCnt = Number.isFinite(h.runningCount)
      ? h.runningCount
      : state.profiles.filter((p) => p.status?.state === "Running").length;
    $("#st-running").textContent = `${runCnt} / ∞`;
    $$("#seg-meter .seg-cell").forEach((c, i) => c.classList.toggle("on", i < Math.min(5, runCnt)));

    const ch = state.kernels.filter((k) => asLow(k.engine, "chroma") !== "junglefox");
    const jf = state.kernels.filter((k) => asLow(k.engine) === "junglefox");
    // Offline, the pill is a neutral status (no brand gradient, no → call to action).
    $("#btn-banner-kernels")?.classList.toggle("is-offline", Boolean(state.engineOffline));
    if (state.engineOffline) {
      $("#hdr-kernel-summary").textContent = "引擎未连接 · 自动重试中";
    } else if (ch.length && jf.length) {
      $("#hdr-kernel-summary").textContent = `Chroma ${ch[0].majorVersion || ""} · Junglefox ${jf[0].majorVersion || ""} · 无限窗口`;
    } else if (ch.length) {
      $("#hdr-kernel-summary").textContent = `离线 Chroma ${ch[0].majorVersion || ""} · 无限窗口`;
    } else if (jf.length) {
      $("#hdr-kernel-summary").textContent = `离线 Junglefox ${jf[0].majorVersion || ""} · 无限窗口`;
    } else {
      $("#hdr-kernel-summary").textContent = "未检测到本地内核 · 点击安装";
    }
    // Below 1100px the pill is icon-only (its text is display:none), so it carries its own name.
    $("#btn-banner-kernels")?.setAttribute("aria-label", `内核管理：${$("#hdr-kernel-summary").textContent}`);
    $("#nav-kernel-cnt").textContent = String(state.kernels.length);
    $("#nav-folder-cnt").textContent = String(state.folders.length);
    const liveIds = new Set(state.profiles.map((p) => p.id));
    const exSync = A.getExtras();
    if (exSync.sync && Array.isArray(exSync.sync.selectedIds)) {
      if (state.loaded) {
        const pruned = exSync.sync.selectedIds.filter((id) => liveIds.has(id));
        const masterStale = Boolean(exSync.sync.masterId) && !liveIds.has(asLow(exSync.sync.masterId));
        if (pruned.length !== exSync.sync.selectedIds.length || masterStale) {
          exSync.sync.selectedIds = pruned;
          if (masterStale) exSync.sync.masterId = "";
          A.saveExtras();
        }
        $("#nav-sync-tag").classList.toggle("hidden", pruned.length === 0 && !state.syncLive.status?.active && !state.health?.syncActive);
      } else {
        $("#nav-sync-tag").classList.toggle("hidden", exSync.sync.selectedIds.length === 0);
      }
    } else {
      $("#nav-sync-tag").classList.toggle("hidden", !state.syncLive.status?.active && !state.health?.syncActive);
    }

    // Preserve #f-kernel <option> DOM nodes when unchanged
    const kSel = $("#f-kernel");
    const kItems = state.kernels.map((k) => [asStr(k.id), `[${asLow(k.engine) === "junglefox" ? "Junglefox" : "Chroma"}] ${asStr(k.id)} (${asStr(k.fullVersion)})`]);
    const kSig = JSON.stringify(kItems);
    if (kSel && kSel.dataset.sig !== kSig) {
      const prevK = kSel.value;
      kSel.innerHTML = `<option value="">自动选用最新内核 (Chroma / Junglefox)</option>` +
        kItems.map(([id, lbl]) => `<option value="${esc(id)}">${esc(lbl)}</option>`).join("");
      kSel.value = prevK;
      kSel.dataset.sig = kSig;
      syncKernelSelectionForBrowser();
    }

    const dl = $("#folder-datalist");
    const fSig = JSON.stringify(state.folders);
    if (dl && dl.dataset.sig !== fSig) {
      dl.innerHTML = state.folders.map((f) => `<option value="${esc(f)}"></option>`).join("");
      dl.dataset.sig = fSig;
    }

    const fltF = $("#flt-folder").value || ALL_FOLDER;
    const wsLabel = fltF === ALL_FOLDER ? "全部项目" : fltF;
    $("#ws-cur-label").textContent = wsLabel;
    $("#ws-cur-label").title = wsLabel;
    $("#ws-avatar-txt").textContent = (fltF === ALL_FOLDER ? "KM" : fltF.slice(0, 2)).toUpperCase();
  }

  function renderFilterOptions() {
    // Stable DOM rebuild via dataset.sig so open <select> dropdowns never collapse on 5s refresh
    const fSel = $("#flt-folder");
    const allFolders = [ALL_FOLDER, ...state.folders];
    const fSig = JSON.stringify(allFolders);
    if (fSel.dataset.sig !== fSig) {
      const prevF = fSel.value || ALL_FOLDER;
      fSel.innerHTML = allFolders.map((f) => `<option value="${esc(f)}">${f === ALL_FOLDER ? "全部项目" : esc(f)}</option>`).join("");
      fSel.value = allFolders.includes(prevF) ? prevF : ALL_FOLDER;
      fSel.dataset.sig = fSig;
    }

    const tSel = $("#flt-tag");
    const allTags = Array.from(new Set(state.profiles.flatMap(safeTagsList)));
    const tSig = JSON.stringify(allTags);
    if (tSel.dataset.sig !== tSig) {
      const prevT = tSel.value || "";
      tSel.innerHTML = `<option value="">全部标签</option>` + allTags.map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join("");
      tSel.value = allTags.includes(prevT) ? prevT : "";
      tSel.dataset.sig = tSig;
    }
  }

  function renderSavedViewTabs() {
    const views = A.getExtras().savedViews || [];
    $("#custom-views-host").innerHTML = views.map((v) => `
      <button class="tab-btn ${state.activeTab === "view:" + v.id ? "active" : ""}" data-wt="view:${esc(v.id)}">
        <span>${esc(v.name)}</span>
        <span class="tab-close-x" data-del-view="${esc(v.id)}" data-tip="删除视图" aria-hidden="true">×</span>
      </button>
    `).join("");
    $$(".tab-btn[data-wt]").forEach((b) => b.classList.toggle("active", b.dataset.wt === state.activeTab));
  }

  // --------------------------------------------------------------------------
  // Windows Table Render (Exact Roxy v4.1.4 Columns + 3-Node Chain)
  // --------------------------------------------------------------------------
  function resetToAllWindowsTab() {
    state.activeTab = "all";
    state.activeViewFilters = null;
    state.page = 1;
    renderSavedViewTabs();
  }

  function getActiveFilters() {
    if (state.activeTab.startsWith("view:") && state.activeViewFilters) return state.activeViewFilters;
    return {
      os: $("#flt-os").value,
      browser: $("#flt-browser").value,
      folder: $("#flt-folder").value || ALL_FOLDER,
      proxy: $("#flt-proxy").value,
      tag: $("#flt-tag").value,
    };
  }

  // The project a new / moved window lands in when none is given: the existing default project
  // (默认项目, else an English "Default" the engine made), never a second one next to it; 默认项目
  // when neither exists yet.
  const DEFAULT_FOLDER_NAMES = Object.freeze(["默认项目", "Default"]);
  function knownFolderNames() {
    return new Set([...state.folders.map((f) => asStr(f).trim()), ...state.profiles.map((p) => asStr(p.folder).trim())]);
  }
  function defaultFolderName() {
    const have = knownFolderNames();
    return DEFAULT_FOLDER_NAMES.find((n) => have.has(n)) || DEFAULT_FOLDER_NAMES[0];
  }
  // A stored quick-create project: the untouched old default "Default" while no such project
  // exists means the default project too.
  function resolveFolderPref(raw) {
    const f = asStr(raw).trim();
    if (!f || (f === "Default" && !knownFolderNames().has("Default"))) return defaultFolderName();
    return f;
  }
  // The project the windows share (the move dialog's starting value), else the default project.
  function commonFolderOf(ids) {
    const fs = new Set(ids.map((x) => asStr(state.profiles.find((p) => p.id === x)?.folder).trim()));
    const one = fs.size === 1 ? [...fs][0] : "";
    return one || defaultFolderName();
  }

  // 编号 (KM-n) of a live window, from one stable code map per profiles array (state.profiles is
  // replaced, never mutated, on each refresh), so a search does not rebuild it for every row.
  let liveCodeCache = { src: null, map: null };
  function liveProfileCode(id) {
    if (liveCodeCache.src !== state.profiles) liveCodeCache = { src: state.profiles, map: buildStableProfileCodeMap(state.profiles) };
    return liveCodeCache.map.get(id) || 0;
  }

  function matchesBaseSearch(p) {
    const q = $("#search-input").value.trim().toLowerCase();
    if (!q) return true;
    const tags = safeTagsList(p);
    if (q.startsWith("#")) return tags.some((t) => t.toLowerCase().includes(q.slice(1)));
    const geo = getProfileGeo(p);
    const parts = [
      asStr(p.name), asStr(p.id), asStr(p.folder, "Default"),
      asStr(p.notes), asStr(p.proxy?.host), asStr(geo?.ip), ...tags,
    ];
    // The 编号 column (KM-n; live windows only, the bin shows the id instead): a whole code ("KM-8")
    // finds that window alone, not KM-80..KM-89; a partial one ("km-") matches as text.
    const code = p?.id ? liveProfileCode(p.id) : 0;
    if (code) {
      const whole = /^km-?(\d+)$/.exec(q);
      if (whole && Number(whole[1]) === code) return true;
      if (!whole) parts.push(`km-${code}`);
    }
    return parts.join(" ").toLowerCase().includes(q);
  }

  function getFilteredRows() {
    const ex = A.getExtras();
    const favSet = new Set(ex.favorites || []);
    const isRecycle = state.activeTab === "recycle";
    const src = isRecycle ? state.recycleBin : state.profiles;
    const f = getActiveFilters();

    const list = src.filter((p) => {
      if (!matchesBaseSearch(p)) return false;
      if (isRecycle) return true;
      const running = p.status?.state === "Running";
      const osFam = asLow(p.fingerprint?.os?.family, "windows") || "windows";
      const bp = asLow(p.fingerprint?.browser?.product, "chrome") || "chrome";
      const isMob = asLow(p.fingerprint?.device?.type) === "mobile" || osFam === "android" || osFam === "ios";
      const pxS = asLow(p.proxy?.scheme, "none");
      const hasPx = hasValidProxy(p);
      const folderStr = asStr(p.folder, "Default") || "Default";

      if (state.activeTab === "fav" && !favSet.has(p.id)) return false;
      if (state.activeTab === "open" && !running) return false;
      if (state.activeTab === "mobile" && !isMob) return false;
      if (f.os && osFam !== f.os) return false;
      if (f.browser && bp !== f.browser) return false;
      if (f.folder !== ALL_FOLDER && folderStr !== f.folder) return false;
      if (f.proxy === "has" && !hasPx) return false;
      if (f.proxy === "none" && hasPx) return false;
      if (f.proxy === "socks5" && (!hasPx || pxS !== "socks5")) return false;
      if (f.proxy === "http" && (!hasPx || (pxS !== "http" && pxS !== "https"))) return false;
      if (f.proxy === "ssh" && (!hasPx || pxS !== "ssh")) return false;
      if (f.tag && !safeTagsList(p).includes(f.tag)) return false;
      return true;
    });

    const codeRank = buildStableProfileCodeMap(src);
    // No active sort ("none" in the tri-state) = the first-load order: 编号 newest first; in the
    // recycle bin the most recently deleted window first (its 最后更新 column shows 删除时间).
    const key = state.sortKey || (isRecycle ? "updated" : "code");
    const dir = state.sortKey ? (state.sortDir === "asc" ? 1 : -1) : -1;
    const byCode = (a, b) => (codeRank.get(a.id) || 0) - (codeRank.get(b.id) || 0);
    const tsOf = (v) => {
      const t = new Date(v || 0).getTime();
      return Number.isFinite(t) ? t : 0;
    };
    // The date column is 最后打开 on engines that stamp lastOpenedAt: a window never opened (no
    // key) counts as the oldest, so it sorts last descending and first ascending (as the engine's
    // /api/profiles/search does).
    const byOpened = !isRecycle && cap("profileLastOpenedAt");
    list.sort((a, b) => {
      let r = 0;
      if (key === "code") r = byCode(a, b);
      else if (key === "name") r = asStr(a.name).localeCompare(asStr(b.name), "zh-CN");
      else if (key === "folder") r = asStr(a.folder, "Default").localeCompare(asStr(b.folder, "Default"), "zh-CN");
      else if (key === "updated" && isRecycle) r = tsOf(a.deletedAt) - tsOf(b.deletedAt);
      else if (key === "updated" && byOpened) r = tsOf(asStr(a.lastOpenedAt)) - tsOf(asStr(b.lastOpenedAt));
      else if (key === "updated") r = new Date(a.updatedAt || a.createdAt || 0).getTime() - new Date(b.updatedAt || b.createdAt || 0).getTime();
      else r = new Date(a.createdAt || a.updatedAt || 0).getTime() - new Date(b.createdAt || b.updatedAt || 0).getTime();
      // ties keep a stable, predictable order (newest 编号 first) so a refresh never reshuffles rows
      return dir * r || (key === "code" ? 0 : -byCode(a, b));
    });
    return list;
  }

  function buildStableProfileCodeMap(list) {
    const ordered = [...(list || [])].sort((a, b) => {
      const ta = new Date(a.createdAt || a.updatedAt || 0).getTime();
      const tb = new Date(b.createdAt || b.updatedAt || 0).getTime();
      if (ta !== tb) return ta - tb;
      return asStr(a.id).localeCompare(asStr(b.id));
    });
    const map = new Map();
    ordered.forEach((p, i) => map.set(p.id, i + 1));
    return map;
  }

  function isSafeHttpUrl(raw) {
    const s = asStr(raw).trim();
    if (!s || /[\x00-\x1f\s]/.test(s)) return false;
    try {
      const u = new URL(s);
      return u.protocol === "http:" || u.protocol === "https:";
    } catch {
      return false;
    }
  }

  function getEnabledGlobalBrowserExtras() {
    const ex = A.getExtras();
    const bookmarks = (ex.bookmarks || [])
      .filter((b) => isSafeHttpUrl(b.url))
      .map((b) => ({ name: asStr(b.title).trim() || asStr(b.url).trim(), url: asStr(b.url).trim() }));
    const extensions = (ex.extensions || [])
      .filter((e) => e.enabled && asStr(e.desc).trim())
      .map((e) => asStr(e.desc).trim());
    return { bookmarks, extensions };
  }

  // The date column (key "updated", kept for stored layouts and sorts): 最后打开 (lastOpenedAt) on
  // engines with profileLastOpenedAt, else its stored label 最后更新 (updatedAt).
  function dateColLabel(c) {
    return cap("profileLastOpenedAt") ? "最后打开" : asStr(c?.label, "最后更新");
  }

  function getVisibleColumns() {
    const ex = A.getExtras();
    if (!Array.isArray(ex.columns) || !ex.columns.length) ex.columns = JSON.parse(JSON.stringify(A.DEFAULT_COLUMNS));
    return ex.columns.filter((c) => c.visible);
  }

  function renderTableHeader(cols) {
    const ex = A.getExtras();
    const sig = JSON.stringify({
      cols: cols.map((c) => [c.key, safeColWidth(c.width), c.sortable]),
      sortKey: state.sortKey,
      sortDir: state.sortDir,
      showNotes: Boolean(ex.showNotes),
      recycle: state.activeTab === "recycle",
      opened: cap("profileLastOpenedAt"),
    });
    // In the recycle bin the 最后更新 column shows when the window was deleted (and its size); on an
    // engine that stamps lastOpenedAt it is 最后打开 elsewhere.
    const colLabel = (c) => (c.key === "updated" ? (state.activeTab === "recycle" ? "删除时间" : dateColLabel(c)) : c.label);
    if (state.lastTheadSig === sig && $("#profiles-thead").children.length) {
      return;
    }
    state.lastTheadSig = sig;
    // Tri-state sort (Roxy removable-sort, rx_ic_chevron_2): two solid triangles; the active one is
    // brand, the other (and both when unsorted) --icon-note. aria-sort on every sortable th.
    const sortDirOf = (key) => (state.sortKey && state.sortKey === key && (state.sortDir === "asc" || state.sortDir === "desc") ? state.sortDir : "");
    const arrow = (key) => {
      const dir = sortDirOf(key);
      return `<svg class="sort-ind${dir ? ` ${dir}` : ""}" viewBox="0 0 12 12" width="12" height="12" aria-hidden="true"><path class="up" d="M6 1.75 9.25 5.25H2.75z"/><path class="dn" d="M6 10.25 2.75 6.75h6.5z"/></svg>`;
    };
    const ariaSort = (key) => {
      const dir = sortDirOf(key);
      return dir === "asc" ? "ascending" : dir === "desc" ? "descending" : "none";
    };

    $("#profiles-thead").innerHTML = `
      <tr>
        <th class="c-cb" style="width:52px"><input type="checkbox" class="cb" id="cb-all" /></th>
        ${cols.map((c, idx) => {
          const w = safeColWidth(c.width);
          const isStickyRight = c.key === "other" && idx === cols.length - 1;
          const noteEye = c.key === "notes"
            ? ` <button class="micro-btn th-eye${ex.showNotes ? " on" : ""}" id="btn-th-eye-notes" aria-label="显示 / 隐藏备注原文" aria-pressed="${ex.showNotes ? "true" : "false"}" data-tip="${ex.showNotes ? "收起备注" : "展开备注"}" data-tip-delay="0"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>`
            : "";
          const thCls = [`c-${esc(c.key)}`, c.sortable ? "sortable" : "", isStickyRight ? "col-sticky-right" : ""].filter(Boolean).join(" ");
          return `
            <th style="width:${w}px" data-col="${esc(c.key)}"
                class="${thCls}" data-sort-col="${c.sortable ? esc(c.key) : ""}"${c.sortable ? ` aria-sort="${ariaSort(c.key)}" tabindex="0"` : ""}>
              ${esc(colLabel(c))}${noteEye}${c.sortable ? arrow(c.key) : ""}
              <span class="th-resizer" data-resize-col="${esc(c.key)}"></span>
            </th>`;
        }).join("")}
      </tr>
    `;

    const cbAll = $("#cb-all");
    if (cbAll) {
      cbAll.onchange = () => {
        cbAll.indeterminate = false;
        $$(".row-cb").forEach((cb) => {
          cb.checked = cbAll.checked;
          if (cbAll.checked) state.selected.add(cb.dataset.id);
          else state.selected.delete(cb.dataset.id);
        });
        syncRowSelectedClasses();
        renderBatchBar();
      };
    }

    const eye = $("#btn-th-eye-notes");
    if (eye) {
      eye.onclick = (e) => {
        e.stopPropagation();
        ex.showNotes = !ex.showNotes;
        A.saveExtras();
        renderWindowsTable();
      };
    }

    // asc -> desc -> none (default order: 编号 newest first, as on first load)
    const cycleSort = (k) => {
      if (state.sortKey !== k) { state.sortKey = k; state.sortDir = "asc"; }
      else if (state.sortDir === "asc") state.sortDir = "desc";
      else { state.sortKey = ""; state.sortDir = ""; }
      state.page = 1;
      setAnchor(null);
      renderWindowsTable();
    };
    $$("th[data-sort-col]", $("#profiles-thead")).forEach((th) => {
      if (!th.dataset.sortCol) return;
      th.addEventListener("click", (e) => {
        if (e.target.closest(".th-resizer, button")) return;
        // A resize drag that ends inside the header fires a click on the th: it is not a sort.
        if (state.resizingCol || Date.now() < state.sortClickBlockedUntil) {
          state.sortClickBlockedUntil = 0;
          return;
        }
        cycleSort(th.dataset.sortCol);
      });
      // Sortable headers are tabbable (tabindex 0): Enter / Space sort like a click. The header is
      // re-rendered by the sort, so focus moves to the new th of the same column.
      th.addEventListener("keydown", (e) => {
        if (e.target !== th || e.altKey || e.ctrlKey || e.metaKey) return;
        if (e.key !== "Enter" && e.key !== " " && e.key !== "Spacebar") return;
        e.preventDefault();
        const k = th.dataset.sortCol;
        cycleSort(k);
        $(`#profiles-thead th[data-sort-col="${CSS.escape(k)}"]`)?.focus({ preventScroll: true });
      });
    });

    $$(".th-resizer", $("#profiles-thead")).forEach((handle) => {
      // The click that may follow a drag is swallowed by the sort handler (see sortClickBlockedUntil).
      handle.addEventListener("click", (e) => { e.stopPropagation(); });
      handle.addEventListener("mousedown", (e) => {
        e.preventDefault(); e.stopPropagation();
        // The mouseup of this press must not sort (the click lands on the th when the drag ends
        // inside it): any click until shortly after mouseup is swallowed by the sort handler.
        state.sortClickBlockedUntil = Date.now() + 400;
        const colKey = handle.dataset.resizeCol;
        const th = handle.closest("th");
        const scroller = $("#pv-windows .table-scroll");
        const col = A.getExtras().columns.find((x) => x.key === colKey);
        if (!th || !col || !scroller) return;
        // Model the table exactly as laid out now (configured widths + the current fit) so the
        // dragged edge follows the cursor 1:1, including on a wide card where table-layout:fixed
        // stretches every column proportionally. Widths stay in configured px (what is stored).
        const shown = getVisibleColumns().filter((c) => !(tableFit.hideUpdated && c.key === "updated") && !(tableFit.hideNotes && c.key === "notes"));
        const modelW = (c) => safeColWidth(c.width) - (safeGet(tableFit.cuts, c.key, 0) || 0);
        const idx = shown.findIndex((c) => c.key === colKey);
        if (idx < 0) return;
        const startW = modelW(shown[idx]);
        const sum0 = FIT_CB_COL_W + shown.reduce((s, c) => s + modelW(c), 0);
        const pre0 = FIT_CB_COL_W + shown.slice(0, idx + 1).reduce((s, c) => s + modelW(c), 0);
        const avail = scroller.clientWidth || sum0;
        const edge0 = pre0 * Math.max(1, avail / sum0);
        const isLast = idx === shown.length - 1;
        const colStock = stockColWidth(colKey);
        const stockNeed = FIT_CB_COL_W + shown.reduce((s, c) => s + stockColWidth(c.key), 0);
        const startX = e.clientX;
        state.resizingCol = true; // freezes applyTableFit until mouseup
        handle.classList.add("resizing");
        const onMove = (ev) => {
          const dx = ev.clientX - startX;
          const target = edge0 + dx; // where the dragged edge should sit, in table px
          let d;
          if (isLast) d = dx * Math.min(1, sum0 / avail); // sticky last column: its edge is pinned, track its width
          else if (sum0 + target - pre0 >= avail) d = target - pre0; // table at/over the card width: 1:1
          else d = (target * sum0 - avail * pre0) / (avail - target); // stretched: solve avail*pre/sum = target
          let nw = Math.max(70, Math.min(460, Math.round(startW + d)));
          // A squeezable column at exactly its stock width is auto-squeezed on a narrow card; keep
          // a dragged width 1px off it so the release never snaps back to the squeezed width.
          if (hasOwn(FIT_MIN_W, colKey) && nw === colStock && stockNeed > avail) nw += 1;
          th.style.width = `${nw}px`;
          col.width = nw;
        };
        const onUp = () => {
          state.resizingCol = false;
          state.sortClickBlockedUntil = Date.now() + 250; // the click (if any) is dispatched right after this mouseup
          handle.classList.remove("resizing");
          document.removeEventListener("mousemove", onMove);
          document.removeEventListener("mouseup", onUp);
          A.saveExtras();
          applyTableFit();
        };
        document.addEventListener("mousemove", onMove);
        document.addEventListener("mouseup", onUp);
      });
    });
    applyTableFit();
  }

  // Column fit (the stock widths of adapter.js DEFAULT_COLUMNS, total 1189 with the checkbox
  // column, in a narrower card):
  //  1. The stock layout's overflow first comes out of the roomy 标签 / 项目 / 备注 columns together
  //     (up to 45px: 142 -> 128, 150 -> 128, 85 -> 76: a tag chip + "+n", a project chip and the
  //     备注 heading still fit), and only then out of 窗口名称 (up to 43px: 183 -> 140), so at 1366
  //     (sidebar open) 最后更新 stays and the name gives only 16px. Depends on the stock widths
  //     only. A user-sized column is never squeezed.
  //  2. 最后更新 hides only when BOTH the stock layout and the configured layout (each with the
  //     squeeze from 1 where it applies) overflow the card. The stock condition means a widening
  //     drag can never hide it on a card where the defaults fit; the configured condition means
  //     narrowing other columns (or hiding one in 列设置) brings it back. 列设置 marks it while hidden.
  // A user-widened column therefore scrolls the table horizontally (Roxy columnResizeMode:'expand'),
  // and the width shown is the width stored (proportionally stretched on a wider card). Computed
  // from configured widths (safeColWidth), never from measured scrollWidth, so it cannot oscillate.
  // Style-only: never persists a width and never touches tbody HTML (row DOM stays stable for the
  // refresh diff). Frozen during a resizer drag; the drag re-applies it on mouseup.
  const FIT_CB_COL_W = 52;
  // How far each squeezable column may give (style width only, never persisted, only while at its
  // stock width): 标签 / 项目 / 备注 first, together (in proportion to what each can give), then
  // 窗口名称. 操作 never shrinks (the running button + its CDP button need its full 140).
  const FIT_MIN_W = Object.freeze(Object.assign(Object.create(null), { name: 140, tags: 128, folder: 128, notes: 76 }));
  const FIT_SECOND = Object.freeze(["tags", "folder", "notes"]);
  const tableFit = { cut: 0, cuts: Object.create(null), hideUpdated: false, hideNotes: false };
  function stockColWidth(key) {
    const def = (A.DEFAULT_COLUMNS || []).find((c) => c.key === key);
    return safeColWidth(def ? def.width : undefined);
  }
  function applyTableFit() {
    if (state.resizingCol) return;
    const table = $("#profiles-table");
    const thead = $("#profiles-thead");
    const scroller = $("#pv-windows .table-scroll");
    if (!table || !thead || !scroller) return;
    const avail = scroller.clientWidth;
    if (!avail) return; // page view hidden: re-applied by the ResizeObserver when shown
    const cols = getVisibleColumns();
    const atStock = (c) => safeColWidth(c.width) === stockColWidth(c.key);
    const slackOf = (c) => (hasOwn(FIT_MIN_W, c.key) ? Math.max(0, stockColWidth(c.key) - FIT_MIN_W[c.key]) : 0);
    const nameCol = cols.find((c) => c.key === "name");
    let seconds = cols.filter((c) => FIT_SECOND.includes(c.key));
    const nameSlack = nameCol ? slackOf(nameCol) : 0;
    let secondSlack = seconds.reduce((s, c) => s + slackOf(c), 0);
    let stockNeed = FIT_CB_COL_W + cols.reduce((sum, c) => sum + stockColWidth(c.key), 0);
    const cfgNeed = FIT_CB_COL_W + cols.reduce((sum, c) => sum + safeColWidth(c.width), 0);
    // the squeeze only applies to columns at their stock width
    const cfgSlack = cols.filter(atStock).reduce((s, c) => s + slackOf(c), 0);
    const tooNarrow = cols.some((c) => c.key === "updated") && stockNeed - nameSlack - secondSlack > avail && cfgNeed - cfgSlack > avail;
    // In the recycle bin that column is 删除时间 + size (清空 N 天前 works on it): it stays, and the
    // read-only 备注 gives way instead.
    const hideNotes = tooNarrow && state.activeTab === "recycle" && cols.some((c) => c.key === "notes");
    const hide = tooNarrow && !hideNotes;
    if (hide) stockNeed -= stockColWidth("updated");
    if (hideNotes) {
      stockNeed -= stockColWidth("notes");
      seconds = seconds.filter((c) => c.key !== "notes");
      secondSlack = seconds.reduce((s, c) => s + slackOf(c), 0);
    }
    // Overflow of the stock layout: 标签 / 项目 / 备注 give first, shared in proportion (rounded up,
    // so the table never ends up 1px wider than the card), the name only what is still missing.
    let over = Math.max(0, stockNeed - avail);
    const cuts = Object.create(null);
    if (over > 0 && secondSlack > 0) {
      const take = Math.min(over, secondSlack);
      seconds.forEach((c) => {
        const give = Math.min(slackOf(c), Math.ceil((take * slackOf(c)) / secondSlack));
        if (give && atStock(c)) cuts[c.key] = give;
      });
      over -= take;
    }
    const nameGive = Math.min(nameSlack, Math.max(0, over));
    if (nameCol && atStock(nameCol) && nameGive) cuts.name = nameGive;
    table.classList.toggle("fit-hide-updated", hide);
    table.classList.toggle("fit-hide-notes", hideNotes);
    cols.forEach((c) => {
      if (!hasOwn(FIT_MIN_W, c.key)) return;
      const th = $(`th[data-col="${c.key}"]`, thead);
      if (th) th.style.width = `${safeColWidth(c.width) - (cuts[c.key] || 0)}px`;
    });
    tableFit.cut = cuts.name || 0;
    tableFit.cuts = cuts;
    tableFit.hideUpdated = hide;
    tableFit.hideNotes = hideNotes;
    const fitHint = $("#col-cfg-list .col-cfg-fit-hint");
    if (fitHint) fitHint.classList.toggle("hidden", !hide);
  }

  let tableFitRaf = 0;
  function scheduleTableFit() {
    if (tableFitRaf) return;
    tableFitRaf = requestAnimationFrame(() => {
      tableFitRaf = 0;
      applyTableFit();
    });
  }

  // --------------------------------------------------------------------------
  // Loading skeleton (first load) and empty states
  // --------------------------------------------------------------------------
  function skelBar(w, h = 16, r = 6) {
    return `<span class="skel" style="width:${w}px;height:${h}px;border-radius:${r}px"></span>`;
  }

  // Roxy shapes per column; no data-row-id / .name-text / .code-id and no .col-sticky-right (T8).
  function skeletonRowsHtml(cols, otherIsSticky) {
    const node = skelBar(24, 24, 4);
    const cells = Object.assign(Object.create(null), {
      code: `<span class="sk-chain">${skelBar(44)}<span class="sk-track">${node}<span class="sk-dash"></span>${node}<span class="sk-dash"></span>${node}</span></span>`,
      name: skelBar(120),
      action: skelBar(88, 24, 4),
      notes: skelBar(24, 24, 4),
      tags: skelBar(70, 24, 12),
      folder: skelBar(80, 24, 4),
      updated: skelBar(104),
      proxy: skelBar(120),
      kernel: skelBar(90),
      other: `<span class="sk-pair">${skelBar(24, 24, 4)}${skelBar(24, 24, 4)}</span>`,
    });
    const row = `<tr class="sk-row" aria-hidden="true"><td>${skelBar(16, 16, 4)}</td>${cols.map((c, i) => {
      const cls = [c.key === "updated" ? "c-updated" : c.key === "notes" ? "c-notes" : "", otherIsSticky && i === cols.length - 1 ? "sk-sticky" : ""].filter(Boolean).join(" ");
      return `<td${cls ? ` class="${cls}"` : ""}>${hasOwn(cells, c.key) ? cells[c.key] : skelBar(60)}</td>`;
    }).join("")}</tr>`;
    return row.repeat(6);
  }

  // 90px line illustrations (stroke = --border-2 via currentColor; .ill-fill masks with the page bg)
  const EMPTY_ILL = Object.freeze({
    filter: `<svg viewBox="0 0 90 90" width="90" height="90" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="13" y="14" width="48" height="60" rx="6"/><path d="M23 28h28M23 38h22M23 48h14"/><circle class="ill-fill" cx="58" cy="57" r="14"/><path d="M68.5 67.5L78 77"/><path d="M53 57h10"/></svg>`,
    windows: `<svg viewBox="0 0 90 90" width="90" height="90" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="11" y="17" width="68" height="52" rx="6"/><path d="M11 29h68"/><path d="M19 23h.01M25 23h.01M31 23h.01" stroke-width="3"/><path d="M45 40v18M36 49h18"/><path d="M31 77h28"/></svg>`,
    recycle: `<svg viewBox="0 0 90 90" width="90" height="90" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 26h50"/><path d="M36 26v-6a3 3 0 0 1 3-3h12a3 3 0 0 1 3 3v6"/><path d="M26 26l3 45a4 4 0 0 0 4 4h24a4 4 0 0 0 4-4l3-45"/><path d="M39 38v25M51 38v25"/></svg>`,
    error: `<svg viewBox="0 0 90 90" width="90" height="90" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M27 66h37a14 14 0 0 0 1.5-27.9A20 20 0 0 0 27.6 33 16.5 16.5 0 0 0 27 66z"/><path d="M45 40v13"/><path d="M45 59.5h.01" stroke-width="3"/></svg>`,
    accounts: `<svg viewBox="0 0 90 90" width="90" height="90" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="11" y="20" width="68" height="50" rx="6"/><circle cx="31" cy="40" r="7"/><path d="M20 58a11 11 0 0 1 22 0"/><path d="M50 36h20M50 45h14M50 54h17"/></svg>`,
  });

  function renderEmptyState(kind) {
    const v = {
      error: { ill: "error", title: "加载失败", desc: state.loadError || "无法读取窗口列表", actions: `<button type="button" class="btn" data-act="reload-list">重试</button>` },
      // The banner above already explains what a snapshot keeps; the empty state does not repeat it.
      recycle: { ill: "recycle", title: "回收站为空", desc: "删除的窗口会出现在这里。", actions: "" },
      filtered: { ill: "filter", title: "暂无查询结果", desc: "当前条件下没有匹配的结果，请尝试更换其他筛选条件。", actions: `<button type="button" class="btn" data-act="clear-filters">清除筛选</button>` },
      none: {
        ill: "windows",
        title: "暂无窗口",
        desc: "创建一个浏览器窗口，即可为它配置独立的指纹环境与代理 IP。",
        actions: `<button type="button" class="btn primary" data-act="empty-create">创建窗口</button><button type="button" class="btn" data-act="empty-quick">快速创建</button>`,
      },
    }[kind] || null;
    if (!v) return;
    const host = $("#profiles-empty");
    if (host.dataset.kind !== kind || kind === "error") {
      host.dataset.kind = kind;
      $("#profiles-empty-ill").innerHTML = EMPTY_ILL[v.ill] || "";
      $("#profiles-empty-actions").innerHTML = v.actions;
    }
    $("#profiles-empty-title").textContent = v.title;
    $("#profiles-empty-desc").textContent = v.desc;
  }

  // Clears search + filters (清除筛选 in the empty state). Saved views / fav / open / mobile go back
  // to 全部; the recycle tab stays where it is.
  function clearListFilters() {
    ["#flt-os", "#flt-browser", "#flt-proxy", "#flt-tag"].forEach((s) => { $(s).value = ""; });
    $("#flt-folder").value = ALL_FOLDER;
    $("#search-input").value = "";
    $("#btn-search-clear").classList.add("hidden");
    if (state.activeTab === "recycle") state.page = 1;
    else resetToAllWindowsTab();
    renderShellStatus();
    renderWindowsTable();
  }

  const INFO_FILL_SVG = `<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="7" fill="currentColor"/><path d="M8 4.6v4.2" stroke="#fff" stroke-width="1.6" stroke-linecap="round"/><circle cx="8" cy="11.2" r=".95" fill="#fff"/></svg>`;
  // Roxy's proxy-test glyph: two wifi arcs split by a speed needle (16-unit grid, optically centred).
  const SPEED_TEST_SVG = `<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><path d="M.64 6.43A11 11 0 0 1 9.15 3.66M13.5 5.07A11 11 0 0 1 15.36 6.43M3.58 9.7A6.6 6.6 0 0 1 6.86 8.1M11.81 9.21A6.6 6.6 0 0 1 13.06 10.36M7 13.2l4.4-9.06"/></svg>`;
  const SPIN_RING_SVG = `<svg class="spinning" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>`;
  // 16px stroke icons for secondary pages, the inspector and menus (static strings).
  const RESTORE_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg>`;
  const KEY_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6M15.5 7.5l3 3L22 7l-3-3"/></svg>`;
  const COPY_SVG = `<svg class="kv-copy" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;
  const PLAY_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 4.5v15a.6.6 0 0 0 .9.5l12-7.5a.6.6 0 0 0 0-1l-12-7.5a.6.6 0 0 0-.9.5z"/></svg>`;
  const STOP_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="5" width="14" height="14" rx="2"/></svg>`;
  const FOLDER_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 6.5A1.5 1.5 0 0 1 4.5 5H9l2 2.5h8.5A1.5 1.5 0 0 1 21 9v9.5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18.5z"/></svg>`;
  const BOOKMARK_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m19 21-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2z"/></svg>`;
  const X_SM_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>`;
  const STAR_SVG = `<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`;
  const ARROW_UP_SVG = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 19V5M5 12l7-7 7 7"/></svg>`;
  const ARROW_DOWN_SVG = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 5v14M19 12l-7 7-7-7"/></svg>`;
  const CHECK_SM_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`;
  // Proxy test result line: green (ok) / red (failed) text, no ✓/✕ glyphs; always escaped.
  const testResultHtml = (ok, text) => `<span class="${ok ? "test-ok" : "test-bad"}">${esc(asStr(text))}</span>`;
  const MORE_V_SVG = `<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="12" cy="5" r="1.75"/><circle cx="12" cy="12" r="1.75"/><circle cx="12" cy="19" r="1.75"/></svg>`;

  function renderWindowsTable() {
    const ex = A.getExtras();
    const favSet = new Set(ex.favorites || []);
    const winColors = ex.windowColors || {};
    const accts = ex.accounts || [];
    const isRecycle = state.activeTab === "recycle";

    const searched = state.profiles.filter(matchesBaseSearch);
    const favCnt = searched.filter((p) => favSet.has(p.id)).length;
    const openCnt = searched.filter((p) => p.status?.state === "Running").length;
    const mobCnt = searched.filter((p) => {
      const osFam = asLow(p.fingerprint?.os?.family);
      return asLow(p.fingerprint?.device?.type) === "mobile" || osFam === "android" || osFam === "ios";
    }).length;
    $("#t-all").textContent = searched.length ? String(searched.length) : "";
    $("#t-fav").textContent = favCnt ? String(favCnt) : "";
    $("#t-open").textContent = openCnt ? String(openCnt) : "";
    $("#t-mobile").textContent = mobCnt ? String(mobCnt) : "";
    $("#t-recycle").textContent = state.recycleBin.length ? String(state.recycleBin.length) : "";
    $("#recycle-banner").classList.toggle("hidden", !isRecycle);
    // Recycle tab: its own toolbar (恢复全部 / 清空回收站 instead of 创建 / 快速创建 / filters), with
    // both actions disabled while the bin is empty.
    $("#win-toolbar").classList.toggle("is-recycle", isRecycle);
    $("#tb-recycle").classList.toggle("hidden", !isRecycle);
    const binEmpty = !state.recycleBin.length;
    $("#btn-recycle-restore-all").disabled = binEmpty || state.recycleBusy;
    $("#btn-recycle-empty").disabled = binEmpty || state.recycleBusy;
    $("#btn-recycle-empty-older").disabled = binEmpty || state.recycleBusy;
    if (isRecycle) {
      const hasSnap = state.recycleBin.some((r) => r.trashKind === "legacy");
      // Honest copy: an engine without its own bin (old version) only keeps config snapshots.
      const bannerTxt = state.trashMode === "legacy"
        ? "当前引擎版本不支持完整回收站：删除时只保存窗口的配置快照（指纹、代理、标签），Cookie、缓存和扩展数据会被永久删除；恢复时按配置新建窗口。"
        : "删除的窗口连同 Cookie、缓存和扩展数据完整保留在回收站，恢复后原样可用（窗口 ID 不变）；彻底删除后无法找回。"
          + (hasSnap ? "标有“仅配置快照”的是旧版界面留下的记录，只含配置，恢复时按配置新建窗口。" : "");
      const bt = $("#recycle-banner-text");
      if (bt && bt.textContent !== bannerTxt) bt.textContent = bannerTxt;
    }

    const f = getActiveFilters();
    const fltCnt = [f.os, f.browser, f.folder !== ALL_FOLDER ? f.folder : "", f.proxy, f.tag].filter(Boolean).length;
    $("#filter-active-cnt").textContent = fltCnt ? `(${fltCnt})` : "";
    $("#filter-active-cnt").classList.toggle("hidden", !fltCnt);
    $("#btn-toggle-filter").classList.toggle("active-flt", fltCnt > 0);

    const defSig = A.DEFAULT_COLUMNS.map((c) => `${c.key}:${c.visible}`).join(",");
    const curSig = (ex.columns || []).map((c) => `${c.key}:${c.visible}`).join(",");
    $("#col-changed-dot").classList.toggle("hidden", defSig === curSig && ex.density === "normal");

    const cols = getVisibleColumns();
    const otherIsSticky = cols.length > 0 && cols[cols.length - 1].key === "other";
    renderTableHeader(cols);

    const tb = $("#profiles-tbody");
    const empty = $("#profiles-empty");

    if (!state.loaded) {
      // First load still pending: 6 skeleton rows (rendered synchronously from start()).
      const skHtml = skeletonRowsHtml(cols, otherIsSticky);
      if (skHtml !== state.lastTbodyHtml) {
        tb.innerHTML = skHtml;
        state.lastTbodyHtml = skHtml;
      }
      empty.classList.add("hidden");
      state.pageIds = [];
      state.filteredCount = 0;
      $("#pg-total").textContent = "总计 — 个";
      renderPager(1);
      syncCbAll([]);
      renderBatchBar();
      applyTableFit();
      return;
    }

    const list = getFilteredRows();
    state.filteredCount = list.length;
    const visSet = new Set(list.map((p) => p.id));
    for (const sid of Array.from(state.selected)) if (!visSet.has(sid)) state.selected.delete(sid);

    const totalPages = Math.max(1, Math.ceil(list.length / state.pageSize));
    if (state.page > totalPages) state.page = totalPages;
    const startIdx = (state.page - 1) * state.pageSize;
    const pageItems = list.slice(startIdx, startIdx + state.pageSize);
    state.pageIds = pageItems.map((p) => asStr(p.id));

    // The Shift-range anchor belongs to one view: page, page size, sort, search, filters and tab.
    const viewSig = JSON.stringify([state.activeTab, state.page, state.pageSize, state.sortKey, state.sortDir, $("#search-input").value.trim(), f]);
    if (viewSig !== state.lastViewSig) {
      state.lastViewSig = viewSig;
      setAnchor(null);
    }
    if (state.anchorId && !state.pageIds.includes(state.anchorId)) setAnchor(null);

    // A failed first load knows no count: "—", not a factual-looking 0.
    $("#pg-total").textContent = state.loadError ? "总计 — 个" : `总计 ${list.length} 个`;
    $("#pg-jump").value = String(state.page);
    $("#pg-jump").max = String(totalPages);
    renderPager(totalPages);

    if (!pageItems.length) {
      let hadRowFocus = false;
      if (state.lastTbodyHtml !== "" || tb.children.length) {
        hadRowFocus = Boolean(rowFocusKey(document.activeElement, tb));
        tb.innerHTML = "";
        state.lastTbodyHtml = "";
      }
      if (state.ttAnchor && !state.ttAnchor.isConnected) hideTooltip();
      if (state.tipAnchor && !state.tipAnchor.isConnected) hideSmallTip();
      const src = isRecycle ? state.recycleBin : state.profiles;
      renderEmptyState(state.loadError ? "error" : !src.length ? (isRecycle ? "recycle" : "none") : "filtered");
      empty.classList.remove("hidden");
      // The last row went away under the keyboard focus (deleted, restored, purged): the empty
      // state's action takes it, else the current list tab; never <body>.
      if (hadRowFocus && (!document.activeElement || document.activeElement === document.body)) focusEmptyList();
      syncCbAll([]);
      renderBatchBar();
      applyTableFit();
      return;
    }
    empty.classList.add("hidden");

    const stableCodeMap = buildStableProfileCodeMap(isRecycle ? state.recycleBin : state.profiles);
    const byOpened = !isRecycle && cap("profileLastOpenedAt"); // the date column shows lastOpenedAt
    const nextTbodyHtml = pageItems.map((p, idx) => {
      const running = p.status?.state === "Running";
      const busy = state.busyIds.has(p.id);
      const pxTesting = state.testingProxyIds.has(p.id);
      // 刷新代理 IP in flight for this window (up to ~65 s): its flag node spins meanwhile.
      const pxRotating = !isRecycle && state.rotatingProxy.has(rotKey("win", p.id));
      const osFam = asLow(p.fingerprint?.os?.family, "windows") || "windows";
      const bp = asLow(p.fingerprint?.browser?.product, "chrome") || "chrome";
      const major = asStr(p.fingerprint?.browser?.major);
      const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
      const pxScheme = asLow(px.scheme, "none");
      const pxHost = asStr(px.host).trim();
      const pxPort = asStr(px.port);
      const hasPx = hasValidProxy(p);
      const badPx = hasIncompleteProxy(p);
      const flagSt = proxyFlagState(p);
      const lat = safeGet(state.proxyLatency, p.id, null);
      // Proxy-test result goes in the speed icon's tint + tip only (no text in the narrow sticky cell).
      const speedTip = proxyTestTip(flagSt, lat, pxTesting);
      const isFav = favSet.has(p.id);
      const colorMark = uiColor(safeGet(winColors, p.id, ""), "");
      const acct = accts.find((a) => a.profileId === p.id);
      const pid = esc(asStr(p.id));
      // Live windows: KM-n. A deleted window shows the start of its id instead (it keeps that id
      // when restored), so a bin row never looks like a live window's KM number.
      // (# + 5 hex characters fits the 44px code slot like KM-n, keeping the gap to the chain nodes.)
      const codeTxt = isRecycle ? `#${asStr(p.id).slice(0, 5)}` : `KM-${stableCodeMap.get(p.id) || (list.length - (startIdx + idx))}`;
      const isSnapshot = isRecycle && p.trashKind === "legacy";
      const nameStr = asStr(p.name, "Profile");
      const notesStr = asStr(p.notes);
      const folderStr = asStr(p.folder, "Default") || "Default";
      const tags = safeTagsList(p);
      const launchErr = !isRecycle && !busy && !running ? safeGet(state.launchErr, p.id, null) : null;

      const cellMap = Object.assign(Object.create(null), {
        code: () => `
          <td class="cell-noclip">
            <div class="chain-cell">
              <span class="code-id${isRecycle ? " is-trash" : ""}" data-act="copy-id" data-id="${pid}" data-tip="${isRecycle ? `窗口 ID（点击复制，恢复后不变）\n${pid}` : "点击复制窗口 ID"}"${isRecycle ? " data-tip-wide=\"1\"" : ""}>${esc(codeTxt)}</span>
              <div class="chain-track">
                <button type="button" class="chain-node" ${isRecycle ? "disabled title=\"回收站中的窗口不可编辑，请先恢复\"" : `data-act="edit" data-id="${pid}" data-hover-node="os:${pid}" aria-label="编辑窗口"`}>
                  ${safeGet(OS_SVG, osFam, OS_SVG.windows)}
                </button>
                <span class="chain-dash"></span>
                <button type="button" class="chain-node is-flag" data-flag-kind="${flagSt.kind}" ${isRecycle ? "disabled title=\"回收站中的窗口不可更换代理，请先恢复\"" : `data-act="proxy-menu" data-id="${pid}" data-hover-node="proxy:${pid}" aria-label="${pxRotating ? "代理 IP（正在刷新）" : "代理 IP"}"${pxRotating ? ` aria-busy="true"` : ""}`}>
                  ${pxTesting || pxRotating
                    ? `<svg class="spinning tint-brand" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>`
                    : flagNodeHtml(flagSt, 16)}
                </button>
                <span class="chain-dash"></span>
                <button type="button" class="chain-node ${acct ? "has-acct" : "plus"}" ${isRecycle ? "disabled title=\"回收站中的窗口不可绑定账号，请先恢复\"" : `data-act="acct-menu" data-id="${pid}" data-hover-node="acct:${pid}" aria-label="平台账号"`}>
                  ${acct ? esc(asStr(acct.short || asStr(acct.platform).slice(0, 2)).toUpperCase()) : `<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M8 3.5v9M3.5 8h9"/></svg>`}
                </button>
              </div>
            </div>
          </td>`,
        name: () => `
          <td>
            <div class="name-cell">
              ${colorMark ? `<span class="color-mark${colorClasses(colorMark)}" style="background-color:${esc(colorMark)}"></span>` : ""}
              ${isFav && !isRecycle ? `<span class="fav-mark" role="img" aria-label="已收藏">${STAR_SVG}</span>` : ""}
              ${isSnapshot ? `<span class="name-stack">` : ""}
              <span class="name-text" ${isRecycle ? "" : `data-dbl-rename="${pid}"`} title="${esc(nameStr)}${isRecycle ? "" : "（双击原地改名）"}">${esc(nameStr)}</span>
              ${isSnapshot ? `<span class="snap-pill" data-tip="旧版界面删除时只留下的配置（指纹、代理、标签），不含 Cookie、缓存和扩展数据；恢复时会按配置新建窗口" data-tip-delay="0">仅配置快照</span></span>` : ""}
            </div>
          </td>`,
        action: () => {
          if (isRecycle) {
            // The same 24px outlined box as 打开窗口; busy (spinner, never disabled: a focused button
            // keeps its focus) while the engine restores or purges this window.
            const rb = state.recycleBusyIds.get(p.id);
            return `<td class="cell-noclip"><div class="launch-wrap"><button type="button" class="launch-btn restore-btn${rb ? " busy" : ""}" data-act="restore" data-id="${pid}"${rb ? ` aria-busy="true" aria-disabled="true"` : ""}>${rb ? `<span class="ring" aria-hidden="true"></span><span>${rb === "purge" ? "删除中…" : "恢复中…"}</span>` : `${RESTORE_SVG}<span>恢复窗口</span>`}</button></div></td>`;
          }
          // One 24px box for every state (idle / busy / running): only the content changes.
          let cls = "launch-btn";
          let inner = `${browserSvg(bp)}<span>打开窗口</span>`;
          if (busy) {
            const kind = safeGet(state.busyKind, p.id, running ? "stop" : "start");
            cls += " busy";
            inner = `<span class="ring" aria-hidden="true"></span><span>${kind === "stop" ? "关闭中…" : hasPx ? "检测 IP…" : "启动中…"}</span>`;
          } else if (running) {
            cls += " running";
            inner = `<span class="run-dot" aria-hidden="true"></span><span>关闭窗口</span>`;
          }
          return `<td class="cell-noclip">
              <div class="launch-wrap">
                <button type="button" class="${cls}" data-act="${running ? "stop" : "start"}" data-id="${pid}"${busy ? ` disabled aria-busy="true"` : ""}>${inner}</button>
                ${launchErr ? `<button type="button" class="launch-err ${launchErr.level === "warn" ? "warn" : "err"}" data-act="launch-err" data-id="${pid}" aria-label="启动失败详情" data-tip="${esc(launchErr.msg)}" data-tip-delay="0">${INFO_FILL_SVG}</button>` : ""}
                ${running ? `<button type="button" class="micro-btn is-brand" data-act="auto" data-id="${pid}" aria-label="CDP / Juggler 自动化接入" data-tip="CDP / Juggler 自动化接入"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg></button>` : ""}
              </div>
            </td>`;
        },
        notes: () => `
          <td class="cell-noclip c-notes">
            <button type="button" class="note-btn ${notesStr ? "has-note" : ""}" ${isRecycle ? `disabled title="${esc(notesStr || "回收站中只读")}"` : `data-act="quick-note" data-id="${pid}" aria-label="${notesStr ? "编辑备注" : "添加备注"}" data-tip="${esc(notesStr || "添加备注")}" data-tip-delay="${notesStr ? "0" : "500"}"`}>
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="12" x2="12" y2="18"/><line x1="9" y1="15" x2="15" y2="15"/></svg>
              ${ex.showNotes ? `<span class="truncate note-txt">${esc(notesStr || "-")}</span>` : ""}
            </button>
          </td>`,
        tags: () => `
          <td class="cell-noclip">
            <div class="tags-wrap" ${isRecycle ? "" : `data-act="quick-tag" data-id="${pid}"`} data-tip="${tags.length ? esc("标签：" + tags.join("、") + (isRecycle ? "" : "（点击编辑）")) : (isRecycle ? "无标签" : "点击添加标签")}">
              ${tags.length
                ? tags.slice(0, 1).map((t) => { const tc = tagColor(t); return `<span class="rx-tag"><span class="rx-tag-dot${colorClasses(tc)}" style="background-color:${esc(tc)}"></span><span class="rx-tag-label">${esc(t)}</span></span>`; }).join("") +
                  (tags.length > 1 ? `<span class="rx-tag rx-tag-more">+${tags.length - 1}</span>` : "")
                : `<span class="tag-circle-btn"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" aria-hidden="true"><path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/></svg></span>`}
            </div>
          </td>`,
        folder: () => `
          <td class="cell-noclip">
            <span class="proj-pill" ${isRecycle ? "" : `data-act="filter-proj" data-val="${esc(folderStr)}" data-tip="点击按此项目筛选"`}>
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" aria-hidden="true"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 12 12 17 22 12"/></svg>
              <span class="truncate">${esc(folderStr)}</span>
            </span>
          </td>`,
        updated: () => (isRecycle
          ? `<td class="cell-date c-updated is-trash" title="删除于 ${esc(fmtTime(p.deletedAt))}"><span class="d-main">${esc(fmtTime(p.deletedAt).slice(0, 16))}</span><span class="d-sub">${isSnapshot ? "仅配置" : esc(fmtBytes(p.sizeBytes))}</span></td>`
          : byOpened
            // 最后打开: "-" for a window never opened (or opened before the engine kept the time:
            // the tip says so, an empty column right after the upgrade is expected); the 最后更新
            // time stays in the cell's tip (the app's own tip, not a native title).
            ? `<td class="cell-date c-updated" data-tip="${esc(`${asStr(p.lastOpenedAt) ? "" : `${LAST_OPENED_NONE}\n`}最后更新：${fmtTime(p.updatedAt || p.createdAt)}`)}">${esc(fmtTime(p.lastOpenedAt))}</td>`
            : `<td class="cell-date c-updated">${esc(fmtTime(p.updatedAt || p.createdAt))}</td>`),
        proxy: () => `<td class="mono" style="font-size:12px;color:${badPx ? "var(--red)" : "var(--text-2)"}">${hasPx ? `${esc(pxScheme.toUpperCase())} ${esc(pxHost)}:${esc(pxPort)}` : badPx ? `${esc(pxScheme.toUpperCase())} 配置不完整` : "直连"}</td>`,
        kernel: () => `<td class="cell-kernel">${esc(browserName(bp))} ${esc(major)} · ${esc(osName(osFam))}</td>`,
        other: () => `
          <td class="cell-noclip${otherIsSticky ? " col-sticky-right" : ""}">
            <div class="other-actions">
              ${!isRecycle ? (flagSt.kind === "direct"
                ? `<button type="button" class="micro-btn is-off" data-act="test-proxy" data-id="${pid}" aria-label="测试代理 IP（未绑定代理 IP）" data-tip="${esc(speedTip)}">${SPEED_TEST_SVG}</button>`
                : `<button type="button" class="micro-btn${lat ? (lat.ok ? " is-ok" : " is-err") : ""}" data-act="test-proxy" data-id="${pid}" aria-label="${esc(speedTip)}" data-tip="${esc(speedTip)}">${pxTesting ? SPIN_RING_SVG : SPEED_TEST_SVG}</button>`) : ""}
              <button type="button" class="micro-btn" data-act="ctx" data-id="${pid}" aria-label="更多操作" data-tip="更多操作">${MORE_V_SVG}</button>
            </div>
          </td>`,
      });

      const cls = state.flashIds.has(p.id) ? "is-flash" : "";
      return `
        <tr data-row-id="${pid}" class="${cls}">
          <td><input type="checkbox" class="cb row-cb" data-id="${pid}" aria-label="选择 ${esc(nameStr)}" /></td>
          ${cols.map((c) => hasOwn(cellMap, c.key) ? cellMap[c.key]() : "<td>-</td>").join("")}
        </tr>`;
    }).join("");

    // Focus survives a re-render (poll, launch state, proxy test, another row's save): a focused row,
    // or a control inside one (打开窗口 → 关闭窗口, 测试代理 IP, the note button after Ctrl+Enter ...),
    // gets the same control of the same row back, else that row; never <body>, where the next Tab
    // would restart at the top of the table.
    let focusKey = null;
    let liveEd = null;
    let edState = null;
    if (nextTbodyHtml !== state.lastTbodyHtml || tb.children.length !== pageItems.length) {
      const ae = document.activeElement;
      focusKey = rowFocusKey(ae, tb);
      // A live inline-rename editor (another row's save refreshes the list while this name is being
      // typed) is carried over into the new row with its text and caret; its blur on removal does
      // not commit it.
      liveEd = $(".name-inline-input", tb);
      if (liveEd) {
        edState = { focused: ae === liveEd, s: liveEd.selectionStart, e: liveEd.selectionEnd, d: liveEd.selectionDirection, x: liveEd.scrollLeft };
        liveEd._moving = true;
      }
      tb.innerHTML = nextTbodyHtml;
      state.lastTbodyHtml = nextTbodyHtml;
      if (liveEd) {
        const ed = liveEd;
        const nameEl = $(`tr[data-row-id="${CSS.escape(asStr(ed.dataset.renameId))}"] .name-text`, tb);
        if (nameEl) {
          ed._nameSpan = nameEl;
          nameEl.replaceWith(ed);
          if (edState.focused) {
            try { ed.focus({ preventScroll: true }); ed.setSelectionRange(edState.s, edState.e, edState.d); } catch {}
            ed.scrollLeft = edState.x;
          }
        }
        setTimeout(() => { ed._moving = false; }, 0);
        // Its row left this page (filter, delete): the edit is dropped, nothing half-typed is saved.
        if (!nameEl) ed._renameCommit?.(false);
      }
    }
    if (state.ttAnchor && !state.ttAnchor.isConnected) hideTooltip();
    if (state.tipAnchor && !state.tipAnchor.isConnected) hideSmallTip();
    syncRowSelectedClasses();
    if (focusKey && !(edState && edState.focused) && (!document.activeElement || document.activeElement === document.body)) {
      restoreRowFocus(tb, focusKey);
    }

    syncCbAll(pageItems);
    renderBatchBar();
    applyTableFit();
  }

  // Where the focus was inside the list: { rowId, key } (key: the control, "" = the row itself).
  // 打开窗口 / 关闭窗口 share one key (the same button changes its action).
  // (index: the row's place on the page, so a neighbour can take the focus when the row is gone.)
  const rowIndexOf = (tr) => Array.prototype.indexOf.call(tr.parentElement?.children || [], tr);
  function rowFocusKey(el, tb) {
    const pending = state.pendingRowFocus;
    state.pendingRowFocus = null;
    if (!el || el === document.body || !tb.contains(el) || el.classList.contains("name-inline-input")) return null;
    const tr = el.closest("tr[data-row-id]");
    if (!tr || tr.parentElement !== tb) return null;
    const rowId = tr.dataset.rowId;
    let key = "";
    if (el !== tr) {
      const act = el.dataset?.act;
      if (act) key = act === "start" || act === "stop" ? "launch" : act;
      else if (el.classList.contains("row-cb")) key = "row-cb";
    } else if (pending && pending.rowId === rowId) {
      // The row still holds the focus a busy control could not keep: aim for that control again.
      key = pending.key;
    }
    return { rowId, key, index: rowIndexOf(tr) };
  }

  // The same { rowId, key, index } for a focus-return target (a row or one of its controls)
  // remembered when a menu / popover / drawer opens, so closing it can find the control again after
  // a re-render replaced it (restoreRowFocus). No side effects (rowFocusKey consumes pendingRowFocus).
  function rowReturnKey(el) {
    const tr = el?.closest?.("#profiles-tbody tr[data-row-id]");
    if (!tr) return null;
    let key = "";
    if (el !== tr) {
      const act = el.dataset?.act;
      if (act) key = act === "start" || act === "stop" ? "launch" : act;
      else if (el.classList.contains("row-cb")) key = "row-cb";
    }
    return { rowId: tr.dataset.rowId, key, index: rowIndexOf(tr) };
  }

  // The list emptied under the keyboard focus: the empty state's first action, else the active list
  // tab (回收站 / 全部窗口 …).
  function focusEmptyList() {
    const target = $("#profiles-empty-actions button") || $(".tab-btn.active");
    if (target && isShown(target)) { try { target.focus({ preventScroll: true }); } catch {} }
  }

  // Focus back to a remembered row target: the element itself while it is in the page, else the
  // control with the same key in the row's current node (or the row).
  function focusReturnTarget(back, key) {
    if (back && back.isConnected) {
      if (isShown(back)) { try { back.focus({ preventScroll: true }); } catch {} }
      return;
    }
    const tb = $("#profiles-tbody");
    if (key && tb && isShown(tb)) restoreRowFocus(tb, key);
  }

  function restoreRowFocus(tb, k) {
    const tr = $(`tr[data-row-id="${CSS.escape(k.rowId)}"]`, tb);
    if (!tr) {
      // That row is gone (deleted, restored, purged, moved off the page): the row now at its place
      // (or the new last row) takes the focus; with no row left, the empty state / the list tab.
      const rows = $$("tr[data-row-id]", tb);
      if (!rows.length) { focusEmptyList(); return; }
      if (!Number.isInteger(k.index) || k.index < 0) return;
      const nb = rows[Math.min(k.index, rows.length - 1)];
      state.focusRowId = nb.dataset.rowId;
      syncRowSelectedClasses();
      try { nb.focus({ preventScroll: true }); } catch {}
      return;
    }
    let el = null;
    if (k.key === "launch") el = $('[data-act="start"], [data-act="stop"]', tr);
    else if (k.key === "row-cb") el = $(".row-cb", tr);
    else if (k.key) el = $(`[data-act="${CSS.escape(k.key)}"]`, tr);
    if (el && !el.disabled && isShown(el)) {
      try { el.focus({ preventScroll: true }); } catch {}
      if (document.activeElement === el) return;
    }
    // The control is busy (disabled) or gone: the row keeps the focus meanwhile, and the next
    // render puts it back on the control once it is usable (the launch button after its start).
    state.focusRowId = k.rowId;
    syncRowSelectedClasses();
    try { tr.focus({ preventScroll: true }); } catch {}
    if (k.key && el) state.pendingRowFocus = { rowId: k.rowId, key: k.key };
  }

  function syncCbAll(pageItems) {
    const cbAll = $("#cb-all");
    if (!cbAll) return;
    cbAll.checked = pageItems.length > 0 && pageItems.every((p) => state.selected.has(p.id));
    cbAll.indeterminate = !cbAll.checked && pageItems.some((p) => state.selected.has(p.id));
  }

  // Selection / context-highlight / roving tabindex, applied to the existing row nodes after every
  // render (never part of the row HTML, so an unchanged refresh keeps the same <tr> nodes, T7).
  function syncRowSelectedClasses() {
    const rows = $$("#profiles-tbody tr[data-row-id]");
    if (!state.focusRowId || !rows.some((tr) => tr.dataset.rowId === state.focusRowId)) {
      state.focusRowId = rows.length ? rows[0].dataset.rowId : null;
    }
    rows.forEach((tr) => {
      const id = tr.dataset.rowId;
      const isSel = state.selected.has(id);
      tr.classList.toggle("is-selected", isSel);
      tr.classList.toggle("is-ctx", Boolean(state.ctxRowId) && id === state.ctxRowId);
      const ti = id === state.focusRowId ? "0" : "-1";
      if (tr.getAttribute("tabindex") !== ti) tr.setAttribute("tabindex", ti);
      const rcb = $(".row-cb", tr);
      if (rcb && rcb.checked !== isSel) rcb.checked = isSel;
    });
  }

  // After any selection change from the table (row click, checkbox, keyboard, right-click).
  function afterSelectionChange() {
    syncRowSelectedClasses();
    syncCbAll(state.pageIds.map((id) => ({ id })));
    renderBatchBar();
  }

  // Shift ranges (Explorer / Finder / PrimeVue): setting the anchor snapshots the selection as the
  // range base; every Shift step then sets selection = base ∪ range(anchor, target), so the range
  // grows and shrinks while earlier single picks survive. A selection changed elsewhere since the
  // last step (select-all, clear, a prune on filter) becomes the new base.
  function setAnchor(id) {
    state.anchorId = id ? String(id) : null;
    state.rangeBase = state.anchorId ? new Set(state.selected) : null;
    state.rangeSel = state.rangeBase ? new Set(state.selected) : null;
  }

  function sameIdSet(a, b) {
    if (!a || !b || a.size !== b.size) return false;
    for (const x of a) if (!b.has(x)) return false;
    return true;
  }

  // Selects (on) or clears the rows between the anchor and toId (current page, display order) on top
  // of the range base, replacing the previous Shift range.
  function extendRange(toId, on = true) {
    const a = state.pageIds.indexOf(state.anchorId);
    const b = state.pageIds.indexOf(toId);
    if (a < 0 || b < 0) return false;
    if (!state.rangeBase || !sameIdSet(state.rangeSel, state.selected)) state.rangeBase = new Set(state.selected);
    state.selected.clear();
    state.rangeBase.forEach((x) => state.selected.add(x));
    for (let i = Math.min(a, b); i <= Math.max(a, b); i++) {
      if (on) state.selected.add(state.pageIds[i]);
      else state.selected.delete(state.pageIds[i]);
    }
    state.rangeSel = new Set(state.selected);
    return true;
  }

  // Shift+uncheck: clears the rows from the anchor to toId (current page, display order) and keeps
  // the rest of the selection and the anchor; the result becomes the base of the next Shift step.
  function clearRange(toId) {
    const a = state.pageIds.indexOf(state.anchorId);
    const b = state.pageIds.indexOf(toId);
    if (a < 0 || b < 0) return false;
    for (let i = Math.min(a, b); i <= Math.max(a, b); i++) state.selected.delete(state.pageIds[i]);
    state.rangeBase = new Set(state.selected);
    state.rangeSel = new Set(state.selected);
    return true;
  }

  // Targets inside a row that never toggle its selection on click (T14): they have their own action.
  const ROW_SELECT_IGNORE = "button,a,input,textarea,select,label,.chain-node,.name-text,.code-id,[data-act],.launch-err";
  // Keys of the row keyboard model (the focus ring shows only after one of these, or Tab).
  const ROW_NAV_KEYS = new Set(["ArrowDown", "ArrowUp", "Home", "End", " ", "Spacebar", "Enter"]);

  // Row click (Roxy): toggles that row; Shift+click selects the range from the anchor.
  function rowClickSelect(id, shift) {
    if (shift && state.anchorId && extendRange(id, true)) {
      // the anchor stays where the range started (Shift+click on the anchor shrinks the range to it)
    } else {
      if (state.selected.has(id)) state.selected.delete(id);
      else state.selected.add(id);
      setAnchor(id);
    }
    afterSelectionChange();
  }

  function renderBatchBar() {
    const cnt = state.selected.size;
    const isRec = state.activeTab === "recycle";
    const hasNormal = cnt > 0 && !isRec;
    $("#batch-cnt").textContent = String(cnt);
    $("#batch-total").textContent = String(Math.max(cnt, state.filteredCount));
    // The selection survives a page change (batch actions act on all of it), so the rows that are
    // not on screen are counted out loud.
    const onPage = new Set(state.pageIds);
    const offPage = [...state.selected].filter((id) => !onPage.has(asStr(id))).length;
    const offEl = $("#batch-offpage");
    if (offEl) {
      offEl.textContent = offPage ? `（含其他页 ${offPage} 个）` : "";
      offEl.classList.toggle("hidden", !offPage);
    }
    $("#batch-bar").classList.toggle("open", cnt > 0);
    // Room under the last rows while the bar floats over the table.
    $("#pv-windows").classList.toggle("has-batch", cnt > 0);
    $("#batch-normal-1").classList.toggle("hidden", isRec);
    $("#batch-normal-2").classList.toggle("hidden", isRec);
    $("#batch-danger-grp").classList.toggle("hidden", isRec);
    $("#batch-recycle-grp").classList.toggle("hidden", !isRec);
    $("#btn-batch-start").classList.toggle("hidden", !hasNormal);
    $("#btn-batch-stop").classList.toggle("hidden", !hasNormal);
    const hasRunArrangeable = hasNormal && cap("windowArrange") && Array.from(state.selected).some((id) => {
      const pr = state.profiles.find((x) => x.id === id);
      return pr?.status?.state === "Running" && !pr?.status?.headless;
    });
    $("#btn-batch-arrange")?.classList.toggle("hidden", !hasRunArrangeable);
  }

  function renderPager(totalPages) {
    $("#pg-prev").disabled = state.page <= 1;
    $("#pg-next").disabled = state.page >= totalPages;
    const nums = [];
    let s = Math.max(1, state.page - 2);
    let e = Math.min(totalPages, s + 4);
    s = Math.max(1, e - 4);
    for (let i = s; i <= e; i++) nums.push(`<button class="pg-btn ${i === state.page ? "active" : ""}" data-pg="${i}">${i}</button>`);
    $("#pg-numbers").innerHTML = nums.join("");
  }

  // --------------------------------------------------------------------------
  // Roxy Proxy Flag Quick Menu & Account Node Quick Menu
  // --------------------------------------------------------------------------
  function openProxyQuickMenu(anchor, id, byKeyboard = false) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    closeAllMenus();
    state.pxMenuId = id;
    setCtxRow(id);
    anchor.classList.add("is-open");

    const hasPx = hasValidProxy(p);
    const hasRefresh = hasPx && hasRefreshUrl(id);
    const refreshBtn = $("#pxm-refresh-btn");
    refreshBtn.disabled = !hasRefresh;
    refreshBtn.removeAttribute("title");
    // Disabled items say why (simple tip; Roxy disabledTooltip, 500ms).
    // The refresh URL itself (it often carries an API token) never goes into an attribute.
    if (hasRefresh) { refreshBtn.removeAttribute("data-tip"); refreshBtn.setAttribute("aria-label", "复制刷新链接（在浏览器中打开以更换出口 IP）"); }
    else { refreshBtn.setAttribute("data-tip", "未配置刷新链接：可在「编辑代理 IP」中填写刷新 URL"); refreshBtn.removeAttribute("aria-label"); }
    syncRotateMenuItem($("#pxm-rotate-btn"), id, rotateOffReason(p));
    // A direct window has nothing to test or delete (Roxy filters noproxy rows out of testing).
    const isDirect = !hasPx && !hasIncompleteProxy(p);
    $("#pxm-test-btn").disabled = isDirect;
    $("#pxm-test-btn").toggleAttribute("data-tip", isDirect);
    if (isDirect) $("#pxm-test-btn").setAttribute("data-tip", "该窗口未绑定代理 IP");
    // A running window's proxy cannot change (the engine refuses the write): pick / unbind say why.
    const locked = isRunLocked(id);
    const delBtn = $("#pxm-delete-btn"), pickBtn = $('#pop-proxy-menu [data-pxm="pick"]');
    delBtn.disabled = isDirect || locked;
    if (pickBtn) pickBtn.disabled = locked;
    [delBtn, pickBtn].forEach((b) => {
      if (!b) return;
      if (locked) b.setAttribute("data-tip", "窗口运行中，请先关闭窗口");
      else b.removeAttribute("data-tip");
    });

    openMenu($("#pop-proxy-menu"), anchor, { byKeyboard });
  }

  function openAccountQuickMenu(anchor, id, byKeyboard = false) {
    closeAllMenus();
    state.acctMenuId = id;
    setCtxRow(id);
    anchor.classList.add("is-open");
    const acct = (A.getExtras().accounts || []).find((a) => a.profileId === id);
    const has = Boolean(acct);
    $("#acm-bound-sep").classList.toggle("hidden", !has);
    $("#acm-copy-user").classList.toggle("hidden", !has);
    $("#acm-copy-2fa").classList.toggle("hidden", !has || !(acct?.secret2fa || A.secretPending("acct", acct?.id, "secret2fa")));
    $("#acm-unbind").classList.toggle("hidden", !has);
    openMenu($("#pop-acct-menu"), anchor, { byKeyboard });
  }

  // --------------------------------------------------------------------------
  // Roxy Authentic Row Right-Click Menu (Top 3 + Submenus + 8 Color Dots)
  // --------------------------------------------------------------------------
  // Context-menu actions that also work on a multi-selection (right-click / ⋮ on a row that is part
  // of it). Everything else acts on one window and is disabled while the menu targets several.
  const CTX_MULTI_ACTS = new Set([
    "quick-note", "quick-tag", "fav", "toggle-run", "upgrade-kernel", "add-sync", "test-proxy",
    "pick-proxy", "unbind-proxy", "unbind-acct", "clear-cookies", "move-folder", "delete",
    "restore", "purge",
  ]);

  // Right-click (point anchor) or ⋮ (element anchor, right-aligned under the button).
  // Selection (Roxy + Explorer): on a row outside the selection the selection is cleared and only
  // that row is targeted (it keeps the hover band while the menu is open); on a row that is part of
  // a multi-selection the selection is kept and the batch-capable items act on all selected rows.
  function openContextMenu(e, id, anchorEl = null) {
    e.preventDefault(); e.stopPropagation();
    closeAllMenus();
    const isRec = state.activeTab === "recycle";
    const src = isRec ? state.recycleBin : state.profiles;
    const p = src.find((x) => x.id === id);
    if (!p) return;
    state.ctxId = id;
    const multi = state.selected.size > 1 && state.selected.has(id);
    if (!multi && state.selected.size && !(state.selected.size === 1 && state.selected.has(id))) {
      state.selected.clear();
      setAnchor(null);
      afterSelectionChange();
    }
    state.ctxIds = multi ? state.pageIds.filter((x) => state.selected.has(x)) : [id];
    if (multi) Array.from(state.selected).forEach((x) => { if (!state.ctxIds.includes(x)) state.ctxIds.push(x); });
    setCtxRow(id);
    const targets = state.ctxIds.map((x) => src.find((q) => q.id === x)).filter(Boolean);
    const ex = A.getExtras();
    const favs = new Set(ex.favorites || []);
    const isFav = targets.every((t) => favs.has(t.id));
    const curColor = multi ? "" : uiColor(safeGet(ex.windowColors, id, ""), "");
    const anyStopped = targets.some((t) => t.status?.state !== "Running");
    const hasRefresh = hasValidProxy(p) && hasRefreshUrl(id);
    const menu = $("#ctx-menu");

    menu.classList.toggle("is-recycle", isRec);
    menu.classList.toggle("is-multi", multi);
    $("#ctx-normal-zone").classList.toggle("hidden", isRec);
    $("#ctx-recycle-zone").classList.toggle("hidden", !isRec);
    const hd = $("#ctx-multi-hd");
    if (hd) { hd.classList.toggle("hidden", !multi); hd.textContent = multi ? `已选 ${targets.length} 个窗口 · 批量操作` : ""; }
    $("#ctx-fav-btn").classList.toggle("is-active", isFav);
    $("#ctx-fav-lbl").textContent = isFav ? "已收藏" : "收藏";
    $("#ctx-run-lbl").textContent = anyStopped ? "打开窗口" : "关闭窗口";
    const showFocusWin = !isRec && !multi && cap("windowArrange") && p.status?.state === "Running" && !p.status?.headless;
    $("#ctx-focus-win")?.classList.toggle("hidden", !showFocusWin);
    // Single-window items are disabled while the menu targets several windows.
    $$("#ctx-menu [data-ctx]").forEach((b) => { b.disabled = multi && !CTX_MULTI_ACTS.has(b.dataset.ctx); });
    if (!multi) $("#ctx-px-refresh").disabled = !hasRefresh;
    syncRotateMenuItem($("#ctx-px-rotate"), id, isRec ? "回收站中的窗口" : rotateOffReason(p), multi);
    const noProxy = (t) => !hasValidProxy(t) && !hasIncompleteProxy(t);
    const allDirect = !isRec && targets.every(noProxy);
    $$('#ctx-menu [data-ctx="test-proxy"], #ctx-menu [data-ctx="unbind-proxy"]').forEach((b) => { if (allDirect) b.disabled = true; });
    // A submenu whose items are all disabled disables its parent entry too.
    $$("#ctx-menu .ctx-row").forEach((row) => {
      const kids = $$(".ctx-submenu [data-ctx]", row);
      $(":scope > .ctx-item", row).disabled = kids.length > 0 && kids.every((k) => k.disabled);
    });

    $("#ctx-color-dots").innerHTML = WIN_COLORS.map((c) => {
      const selected = !multi && curColor === c.val;
      if (!c.val) {
        return `<button type="button" class="ctx-color-dot none-dot${selected ? " is-sel" : ""}" data-set-wcolor="" role="menuitemradio" aria-checked="${selected}" aria-label="清除颜色标记" data-tip="清除颜色" data-tip-delay="300"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.3" aria-hidden="true"><circle cx="8" cy="8" r="6.4"/><path d="M3.6 12.4l8.8-8.8"/></svg></button>`;
      }
      const col = safeCssColor(c.val, DEFAULT_TAG_COLOR);
      return `<button type="button" class="ctx-color-dot${colorClasses(col)}${selected ? " is-sel" : ""}" style="background-color:${esc(col)};color:${esc(col)}" data-set-wcolor="${esc(col)}" role="menuitemradio" aria-checked="${selected}" aria-label="标记为${esc(c.label)}" data-tip="${esc(c.label)}" data-tip-delay="300"></button>`;
    }).join("");

    // Keyboard-opened (Enter / Space on ⋮, or the Menu key / Shift+F10 on a row): the first item
    // gets the keyboard cursor at once.
    const byKeyboard = (e.type === "click" && e.detail === 0) || (e.type === "contextmenu" && lastInputWasKey && !pointerHeld);
    openMenu(menu, anchorEl || { x: e.clientX, y: e.clientY }, { alignRight: Boolean(anchorEl), byKeyboard });
  }

  // --------------------------------------------------------------------------
  // Dedicated "为[KM-x]编辑代理 IP" Slide-Over Drawer
  // --------------------------------------------------------------------------
  function calcFirefoxProxyRoutesLocalSocks(bp, scheme, useTunnel, userVal, passVal = "") {
    if (asLow(bp) !== "firefox") return false;
    const sc = asLow(scheme, "none");
    const hasAuth = Boolean(asStr(userVal).length > 0 || asStr(passVal).length > 0);
    return (
      sc === "socks5" ||
      sc === "ssh" ||
      (sc === "https" && useTunnel) ||
      (sc === "http" && hasAuth && useTunnel)
    );
  }

  function openEditProxyDrawer(id) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    closeAllMenus();
    state.epTestSeq++;
    const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
    const pxHost = asStr(px.host).trim();
    const meta = safeGet(A.getExtras().proxyMeta, id, {});
    const running = p.status?.state === "Running";
    state.epLastGeo = null;
    state.epLastGeoKey = "";
    state.epSyncGeoFlag = false;
    state.epIpVer = meta.ipVersion || (pxHost.includes(":") ? "ipv6" : "ipv4");

    $("#ep-profile-id").value = id;
    const shortName = asStr(p.name, id.slice(0, 6));
    // What the drawer is for always shows; only the window name (secondary) truncates. The full
    // name is in the title attribute.
    const epTitle = $("#ep-title");
    const epAct = running ? "编辑代理 IP（运行中·只读）" : "编辑代理 IP";
    epTitle.classList.add("d-title-split");
    epTitle.innerHTML = `<span class="d-title-act"></span><span class="d-title-sub"></span>`;
    $(".d-title-act", epTitle).textContent = epAct;
    $(".d-title-sub", epTitle).textContent = `「${shortName}」`;
    epTitle.title = `为「${shortName}」${epAct}`;
    // No toast for a running window: the title (运行中·只读) and the disabled 请先关闭窗口 button say
    // it, and the drawer still has valid actions for it (点击检测代理 IP, 刷新代理 IP).
    $("#btn-ep-save").disabled = running;
    $("#btn-ep-save").textContent = running ? "请先关闭窗口" : "保存";

    $("#ep-smart-input").value = "";
    const epHint = $("#ep-smart-hint");
    if (epHint) { epHint.textContent = ""; epHint.classList.add("hidden"); }
    const sc = asLow(px.scheme, "none") || "none";
    $("#ep-scheme").value = ["none", "http", "https", "socks5", "ssh"].includes(sc) ? sc : "none";
    $("#ep-host").value = pxHost;
    $("#ep-port").value = Number.isFinite(Number(px.port)) && Number(px.port) > 0 ? Number(px.port) : "";
    $("#ep-user").value = asStr(px.username);
    $("#ep-pass").value = asStr(px.password);
    $("#ep-pass").type = "password";
    $("#btn-ep-toggle-pass")?.setAttribute("aria-pressed", "false");
    fillRefreshField($("#ep-refresh-url"), $("#btn-ep-toggle-refresh"), asStr(meta.refreshUrl), A.secretPending("pmeta", id, "refreshUrl"), "动态代理 IP 专用，静态代理 IP 无需填写");
    $("#ep-tunnel").checked = px.useLocalTunnel !== false;
    $("#ep-udp").checked = px.webrtcSocks5Udp !== false;
    $("#ep-quic").checked = px.quicSocks5Udp !== false;
    $("#btn-ep-sync-geo").classList.add("hidden");

    const geo = getProfileGeo(p);
    const geoSt = proxyFlagState(p);
    const lastFail = geoSt.failed ? proxyFailReason(id) : "";
    const lastOkLat = !lastFail && geoSt.kind === "unknown" ? proxyOkLatency(id) : "";
    $("#ep-test-out").innerHTML = geo
      ? `${geoSt.kind === "geo" ? flagNodeHtml(geoSt, 15) : ""} <strong>${esc(geoLabel(geo))}</strong> · IP: <code>${esc(asStr(geo.ip))}</code> (${esc(fmtRelTime(geo.checkedAt))})${lastFail ? `<br><span class="lat-err">最近一次检测失败：${esc(lastFail)}</span>` : ""}`
      : lastFail
        ? `<span class="lat-err">上次检测失败：${esc(lastFail)}</span>`
        : lastOkLat
          ? `<span class="lat-ok">上次检测：已连通 · 延迟 ${esc(lastOkLat)}</span> · 未获取到出口地区（GeoIP 不可达）`
          : EP_TEST_HINT;
    // After the line above: a refresh of this window still running (started from a menu) says so there.
    delete $("#ep-test-out").dataset.rotBusy;
    syncEpRotateBtn();

    syncEditProxyUi(p);
    openMask("#drawer-edit-proxy");
  }

  function syncEditProxyUi(p) {
    $$("#ep-ipver-group .radio-card").forEach((b) => b.classList.toggle("active", b.dataset.ipver === state.epIpVer));
    const bp = asLow(p?.fingerprint?.browser?.product, "chrome");
    const warn = calcFirefoxProxyRoutesLocalSocks(
      bp,
      $("#ep-scheme").value,
      $("#ep-tunnel").checked,
      $("#ep-user").value,
      $("#ep-pass").value
    );
    $("#ep-ff-warn").classList.toggle("hidden", !warn);
  }

  function openPickPoolProxyModal(profileIds) {
    // A running window's proxy cannot change (engine 409): all running -> say so, no dialog.
    const lockedCnt = profileIds.filter(isRunLocked).length;
    if (lockedCnt === profileIds.length) return runLockedToast(profileIds, "更换代理 IP");
    const pool = A.getExtras().proxyPool || [];
    openActionModal(`选择已有代理 IP (${profileIds.length} 个窗口)`, `
      ${lockedCnt ? `<p class="ma-hint">其中 ${lockedCnt} 个窗口运行中，不会更换代理。</p>` : ""}
      <div style="display:flex;flex-direction:column;gap:8px;max-height:360px;overflow-y:auto">
        ${pool.length ? pool.map((px) => {
          const hasChecked = Boolean(px.checked) || px.ok === false || (Number(px.latency) > 0);
          const statusHtml = hasChecked
            ? (px.ok !== false
              ? `<span class="lat-ok">${px.latency ? esc(px.latency) + "ms" : "连通"}</span>`
              : `<span class="lat-err">失败</span>`)
            : `<span style="color:var(--text-3);font-size:12px">待测</span>`;
          return `
          <button type="button" class="s-card" data-pick-pool-id="${esc(px.id)}" style="text-align:left;cursor:pointer;padding:10px 12px;gap:4px">
            <div style="display:flex;justify-content:space-between;align-items:center">
              <strong class="mono" style="font-size:12px">[${esc(asStr(px.scheme, "socks5").toUpperCase())}] ${esc(asStr(px.host))}:${esc(asStr(px.port))}${px.username ? ` (${esc(asStr(px.username))})` : ""}</strong>
              ${statusHtml}
            </div>
            <div style="font-size:12px;color:var(--text-3)">${[asStr(px.region).trim() || "未检测", asStr(px.ip).trim(), asStr(px.notes).trim()].filter(Boolean).map((s) => esc(s)).join(" · ")}</div>
          </button>`;
        }).join("") : `<div style="color:var(--text-3);padding:20px;text-align:center">代理池为空，请先在「代理 IP」页面批量添加代理。</div>`}
      </div>
    `, () => closeMask("#modal-action"));

    $("#ma-body").onclick = async (e) => {
      const btn = e.target.closest("[data-pick-pool-id]");
      if (!btn) return;
      const px = pool.find((x) => x.id === btn.dataset.pickPoolId);
      if (!px) return;
      if (!(await poolSecretReady(px.id, "应用代理", true))) return;
      const check = validateProxyFields(px.scheme, px.host, px.port);
      if (!check.ok) return toast(check.error, "err");
      const ex = A.getExtras();
      let okCnt = 0;
      let failCnt = 0;
      let firstErr = "";
      let resetCnt = 0;
      let lockedNow = 0;
      for (const id of profileIds) {
        if (isRunLocked(id)) { lockedNow++; continue; }
        try {
          // Before the new geo is cached: the reset compares against the OLD exit's location.
          if (await patchProfileProxy(id, {
            scheme: check.scheme, host: check.host, port: check.port,
            username: px.username || "", password: px.password || "",
            useLocalTunnel: true, webrtcSocks5Udp: true, quicSocks5Udp: true,
          })) resetCnt++;
          ex.proxyMeta = ex.proxyMeta || Object.create(null);
          const ipVer = px.ipVersion || (check.host.includes(":") ? "ipv6" : "ipv4");
          safeSet(ex.proxyMeta, id, { ipVersion: ipVer, refreshUrl: px.refreshUrl || "" });
          // The pool entry's last real detection, never a default country (D5): a missing or malformed
          // region leaves the window 未检测 instead of showing a guessed flag.
          const pxCc = asStr(px.region).split("/")[0].trim().toUpperCase();
          if (px.ip && /^[A-Z]{2}$/.test(pxCc)) {
            A.cacheProxyGeo(id, {
              countryCode: pxCc,
              city: asStr(px.region).split("/")[1] || "",
              ip: px.ip,
              checkedAt: new Date().toISOString(),
            });
          } else {
            A.cacheProxyGeo(id, null);
          }
          safeDel(state.proxyLatency, id);
          flashProfile(id);
          okCnt++;
        } catch (err) {
          if (err?.status === 409) { lockedNow++; continue; }
          failCnt++;
          if (!firstErr) firstErr = err.message;
        }
      }
      A.saveExtras();
      closeMask("#modal-action");
      batchEditToast(okCnt, failCnt, lockedNow, firstErr, `已为 ${okCnt} 个窗口绑定代理：${check.host}:${check.port}`, "绑定代理失败");
      if (resetCnt) toast(STALE_GEO_NOTE);
      await refreshAll(true);
    };
  }

  function openPickAccountModal(profileId) {
    const accts = A.getExtras().accounts || [];
    openActionModal("选择已有平台账号", `
      <div style="display:flex;flex-direction:column;gap:8px;max-height:340px;overflow-y:auto">
        ${accts.length ? accts.map((ac) => `
          <button type="button" class="s-card" data-pick-acct-id="${esc(ac.id)}" style="text-align:left;cursor:pointer;padding:10px 12px;gap:4px">
            <strong class="card-title">${KEY_SVG}<span class="truncate">${esc(asStr(ac.platform))}</span></strong>
            <div style="font-size:12px;color:var(--text-3)">${esc(asStr(ac.username))} ${ac.secret2fa ? "· 含 2FA 密钥" : ""}</div>
          </button>
        `).join("") : `<div style="color:var(--text-3);padding:20px;text-align:center">暂无平台账号，可在「平台账号」页添加。</div>`}
      </div>
    `, () => closeMask("#modal-action"));

    $("#ma-body").onclick = (e) => {
      const btn = e.target.closest("[data-pick-acct-id]");
      if (!btn) return;
      const ex = A.getExtras();
      (ex.accounts || []).forEach((ac) => {
        if (ac.profileId === profileId) ac.profileId = "";
        if (ac.id === btn.dataset.pickAcctId) ac.profileId = profileId;
      });
      A.saveExtras();
      closeMask("#modal-action");
      toast("已绑定平台账号");
      renderWindowsTable();
    };
  }

  function openAddAccountModal(preselectProfileId = "") {
    const pid = asStr(preselectProfileId);
    openActionModal("添加平台账号", `
      <div class="f-grid-2">
        <div class="field"><label>平台名称</label><input id="ma-ap" class="input" placeholder="TikTok / Amazon" /></div>
        <div class="field"><label>绑定窗口</label><select id="ma-aw" class="input"><option value="">不绑定</option>${state.profiles.map((p) => `<option value="${esc(p.id)}" ${p.id === pid ? "selected" : ""}>${esc(asStr(p.name))}</option>`).join("")}</select></div>
        <div class="field"><label>账号</label><input id="ma-au" class="input" /></div>
        <div class="field"><label>密码</label><input id="ma-ak" type="password" class="input" /></div>
        <div class="field" style="grid-column:1/-1"><label>2FA 密钥（Base32 或 otpauth://totp/...，可选）</label><input id="ma-a2" class="input mono" placeholder="JBSWY3DPEHPK3PXP 或 otpauth://totp/..." /></div>
      </div>`, () => {
      const platform = $("#ma-ap").value.trim();
      const username = $("#ma-au").value.trim();
      const secret2fa = $("#ma-a2").value.trim();
      const targetProf = $("#ma-aw").value;
      if (!platform || !username) return toast("请填写平台和账号", "warn");
      if (secret2fa) {
        const v = A.validateTotpSecret(secret2fa);
        if (!v.ok) return toast("2FA 密钥无效：" + v.error, "err");
      }
      const ex = A.getExtras();
      ex.accounts = Array.isArray(ex.accounts) ? ex.accounts : [];
      if (targetProf) {
        ex.accounts.forEach((ac) => {
          if (ac.profileId === targetProf) ac.profileId = "";
        });
      }
      ex.accounts.unshift({
        id: "ac-" + Math.random().toString(36).slice(2, 7),
        platform,
        short: platform.slice(0, 2).toUpperCase(),
        username,
        password: $("#ma-ak").value,
        secret2fa,
        profileId: targetProf,
      });
      A.saveExtras();
      closeMask("#modal-action");
      renderAccountsView();
      renderWindowsTable();
      toast(targetProf ? "已添加并绑定平台账号" : "已添加平台账号");
    });
    if (pid) {
      const sel = $("#ma-aw");
      if (sel) sel.value = pid;
    }
  }

  // --------------------------------------------------------------------------
  // Core Actions (Start / Stop / Proxy Test / Quick Create / Delete)
  // --------------------------------------------------------------------------
  function flashProfile(id) {
    state.flashIds.add(id);
    setTimeout(() => state.flashIds.delete(id), 1600);
  }

  function toggleFav(id) {
    const ex = A.getExtras();
    ex.favorites = ex.favorites || [];
    if (ex.favorites.includes(id)) { ex.favorites = ex.favorites.filter((x) => x !== id); toast("已取消收藏"); }
    else { ex.favorites.push(id); toast("已加入收藏"); }
    A.saveExtras();
    renderWindowsTable();
  }

  // Launch lifecycle: the row button itself shows every state (检测 IP… / 启动中… / 关闭窗口 /
  // 关闭中…), so a start shows no progress or success toast. A failure leaves a persistent ⓘ marker
  // beside the button (state.launchErr, cleared on the next start) plus one error toast.
  // "「name」(KM-x)" for toasts about one window: two failures never read as the same message.
  function profToastLabel(id) {
    const p = state.profiles.find((x) => x.id === id);
    const n = buildStableProfileCodeMap(state.profiles).get(id);
    return `「${asStr(p?.name, "窗口")}」${n ? `(KM-${n})` : ""}`;
  }

  // Start warnings (engine 2.1.2+: kernel replaced, GeoIP fallback, invalid stored timezone,
  // Intelligent Canvas off, WebRTC blocked, audio block ...), in Chinese where the engine's text is
  // known (anything else as it is): ONE warn toast per run (id + startedAt), a line per warning, so
  // a start never stacks several toasts over the row it just opened.
  const tzName = (s) => {
    const t = asStr(s).trim().replace(/^"(.*)"$/, "$1");
    return /^(?:the )?host timezone$/i.test(t) ? "本机时区" : t;
  };
  function startWarnText(raw) {
    const w = asStr(raw).trim();
    let m = /^pinned kernel (\S+) is not installed; launched (\S+)(?: \(version ([^)]+)\))? instead/i.exec(w);
    if (m) return `指定内核 ${m[1]} 未安装，已改用 ${m[2]}${m[3] ? `（${m[3]}）` : " "}启动，并已同步 UA 版本`;
    m = /^audio block: Chroma cannot disable Web Audio/i.exec(w);
    if (m) return "Chroma 内核无法完全禁用 Web Audio，已改为音频指纹加噪并静音输出";
    m = /^(?:manual )?timezone (".*?"|\S+) is not a valid IANA zone and was ignored; using (.+?)(?: \((.*)\))?$/i.exec(w);
    if (m) return `时区 ${tzName(m[1])} 无效已忽略，改用 ${tzName(m[2])}${m[3] ? `（${startWarnText(m[3])}）` : ""}`;
    m = /^proxy GeoIP lookup failed; automatic timezone\/language keep the stored values \(timezone (.*?), language (.*?)\)/i.exec(w);
    if (m) return `代理 GeoIP 查询失败，自动时区 / 语言沿用已存值（${tzName(m[1])} / ${m[2]}），可能与代理出口不一致`;
    m = /^automatic timezone: proxy GeoIP lookup failed, kept the stored timezone (\S+)/i.exec(w);
    if (m) return `代理 GeoIP 查询失败，自动时区沿用已存值 ${m[1]}`;
    if (/^automatic timezone: proxy GeoIP lookup failed and no stored timezone/i.test(w)) return "代理 GeoIP 查询失败且没有已存时区，浏览器使用本机时区";
    m = /^automatic language: proxy GeoIP lookup failed, kept the stored language (\S+)/i.exec(w);
    if (m) return `代理 GeoIP 查询失败，自动语言沿用已存值 ${m[1]}`;
    m = /^automatic language: host UI language unavailable, using stored language (\S+)/i.exec(w);
    if (m) return `无法读取本机界面语言，自动语言使用已存值 ${m[1]}`;
    if (/^automatic WebRTC: proxy exit IP could not be resolved/i.test(w)) return "无法解析代理出口 IP，WebRTC 已阻断（防止真实 IP 泄露）";
    if (/^intelligent canvas disabled \(canvas noise kept\)/i.test(w)) return "智能 Canvas 已关闭（保留 Canvas 噪声）";
    return w;
  }

  const startWarnList = (warnings) => (Array.isArray(warnings) ? warnings : [])
    .map((w) => asStr(w).trim()).filter(Boolean).slice(0, 20).map(startWarnText);

  // The warnings of a window's current run (the status JSON carries them; the start answer of this
  // page's own start is kept as a fallback): shown again in 查看指纹与详情 after the toast is gone.
  function runWarningsOf(p) {
    if (!p || p.status?.state !== "Running") return [];
    const fromStatus = startWarnList(p.status?.warnings);
    if (fromStatus.length) return fromStatus;
    const kept = safeGet(state.runWarnList, p.id, null);
    return kept && kept.key === runKeyOf(p) ? kept.list : [];
  }

  // One warn toast per run: a one-line title and a bullet per warning, never clipped (an .is-list
  // toast has no line clamp; every warning, e.g. GeoIP fallback / WebRTC blocked, stays readable).
  // Several windows never stack one list toast each over the rows just started: a batch start
  // collects its windows' warnings and shows them once, and while a start-warning toast is up the
  // next window's warnings fold into it. Two or more windows read as ONE summary toast, a line per
  // window (KM code, name, count, first warning); every run's full list stays in 查看指纹与详情.
  const START_WARN_FOOT = "运行期间可在右键「窗口操作 → 查看指纹与详情」再次查看";
  const startWarnToast = { el: null, entries: [] }; // the start-warning toast now up, and its windows
  const startWarnBatches = new Set(); // { ids, got: [{ id, list }] } of each batch start running

  const clipLine = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
  function startWarnWho(id, nameMax) {
    const p = state.profiles.find((x) => x.id === id || asLow(x.id) === asLow(id));
    const n = buildStableProfileCodeMap(state.profiles).get(p?.id || id);
    return `${n ? `KM-${n} ` : ""}「${clipLine(asStr(p?.name, "窗口"), nameMax)}」`;
  }

  function postStartWarnings(add) {
    const cur = startWarnToast.el;
    const live = cur && cur.isConnected && !cur.classList.contains("leaving") ? cur : null;
    const ids = new Set(add.map((e) => e.id));
    const entries = [...(live ? startWarnToast.entries.filter((e) => !ids.has(e.id)) : []), ...add];
    if (!entries.length) return;
    if (entries.length === 1) {
      const { id, list } = entries[0];
      // Count and KM code first: a long name is what the one-line title cuts.
      const title = `启动提示${list.length > 1 ? `（${list.length} 条）` : ""} · ${startWarnWho(id, 40)}`;
      const shown = list.length > 6 ? [...list.slice(0, 5), `另有 ${list.length - 5} 条（见「查看指纹与详情」）`] : list;
      toast(`${title}\n${shown.map((w) => `· ${w}`).join("\n")}`, "warn", { list: true, foot: START_WARN_FOOT, replace: live });
    } else {
      const shown = entries.length > 6 ? entries.slice(0, 5) : entries;
      const lines = shown.map((e) => `· ${startWarnWho(e.id, 10)}${e.list.length > 1 ? ` ${e.list.length} 条` : ""}：${clipLine(e.list[0], 14)}`);
      if (entries.length > 6) lines.push(`· 另有 ${entries.length - 5} 个窗口有启动提示`);
      toast(`${entries.length} 个窗口有启动提示\n${lines.join("\n")}`, "warn",
        { list: true, foot: "每个窗口的完整提示：右键「窗口操作 → 查看指纹与详情」", replace: live, life: Math.min(12000, 6000 + 1500 * lines.length) });
    }
    startWarnToast.el = toastLast;
    startWarnToast.entries = entries;
  }

  function showStartWarnings(id, warnings) {
    const list = startWarnList(warnings);
    if (!list.length) return;
    const batch = [...startWarnBatches].find((b) => b.ids.has(id));
    if (batch) batch.got.push({ id, list });
    else postStartWarnings([{ id, list }]);
  }

  // Runs fn (a batch start of ids) with those windows' start warnings collected, then shows them
  // once; any other window's warnings meanwhile are shown as usual.
  async function collectStartWarnings(ids, fn) {
    const batch = { ids: new Set(ids), got: [] };
    startWarnBatches.add(batch);
    try {
      return await fn();
    } finally {
      startWarnBatches.delete(batch);
      if (batch.got.length) postStartWarnings(batch.got);
    }
  }

  const runKeyOf = (p) => {
    const st = p?.status;
    if (!st || st.state !== "Running") return "";
    return `run:${asStr(st.startedAt) || asStr(st.pid) || "?"}`;
  };

  function noteRunWarnings(silent) {
    for (const p of state.profiles) {
      const key = runKeyOf(p);
      if (!key || state.busyIds.has(p.id)) continue; // this page's own start shows them (startProf)
      if (safeGet(state.runWarnShown, p.id, "") === key) continue;
      safeSet(state.runWarnShown, p.id, key);
      if (!silent) showStartWarnings(p.id, p.status?.warnings);
    }
  }

  async function startProf(id) {
    if (state.busyIds.has(id)) return false;
    state.busyIds.add(id);
    safeSet(state.busyKind, id, "start");
    safeDel(state.launchErr, id);
    if (state.launchErrId === id && $("#pop-launch-err")?.classList.contains("open")) closeAllMenus();
    renderWindowsTable();
    let ok = false;
    let res = null;
    try {
      res = await A.startProfile(id);
      ok = true;
    } catch (e) {
      const msg = asStr(e?.message).trim() || "未知错误";
      safeSet(state.launchErr, id, { msg, level: "err" });
      toast(`${profToastLabel(id)} 启动失败：${msg}`, "err");
    } finally {
      // The busy mark stays until the list knows the new state: a click in between (a double-click,
      // a batch run) never starts the same window again.
      await refreshAll(true);
      if (ok) {
        // This run's warnings: from the start answer, else from the status the list now has.
        const p = state.profiles.find((x) => x.id === id || asLow(x.id) === asLow(id));
        const key = runKeyOf(p);
        if (key) safeSet(state.runWarnShown, p.id, key);
        const ws = Array.isArray(res?.warnings) && res.warnings.length ? res.warnings : p?.status?.warnings;
        if (key && Array.isArray(res?.warnings) && res.warnings.length) safeSet(state.runWarnList, p.id, { key, list: startWarnList(res.warnings) });
        if (p) {
          const startedPort = Number(res?.cdpPort);
          const canCachePort =
            key &&
            res?.automationProtocol !== "juggler" &&
            res?.debugTransport !== "pipe" &&
            Number.isInteger(startedPort) &&
            startedPort > 0 &&
            startedPort <= 65535;
          if (canCachePort) safeSet(state.cdp.ports, p.id, { key, port: startedPort });
          else safeDel(state.cdp.ports, p.id);
        }
        showStartWarnings(id, ws);
      }
      state.busyIds.delete(id);
      safeDel(state.busyKind, id);
      renderWindowsTable();
    }
    return ok;
  }

  async function stopProf(id) {
    if (state.busyIds.has(id)) return false;
    state.busyIds.add(id);
    safeSet(state.busyKind, id, "stop");
    renderWindowsTable();
    let ok = false;
    try {
      await A.stopProfile(id);
      ok = true;
    } catch (e) {
      toast(`${profToastLabel(id)} 关闭失败：${asStr(e?.message).trim() || "未知错误"}`, "err");
    } finally {
      await refreshAll(true);
      safeDel(state.cdp.ports, id);
      state.busyIds.delete(id);
      safeDel(state.busyKind, id);
      renderWindowsTable();
    }
    return ok;
  }

  // While a window runs or is being opened / closed, the engine accepts only organisational edits
  // (name, note, tags, project: a PUT with just those fields, see A.patchProfileQuick). Everything
  // else (proxy, kernel, fingerprint …) gets a 409 "Cannot modify profile while running, starting,
  // or busy": such edits of a running window stop here with a Chinese warning instead.
  function isRunLocked(id) {
    if (state.busyIds.has(id)) return true;
    return state.profiles.find((x) => x.id === id)?.status?.state === "Running";
  }
  function runLockedToast(ids, what = "修改") {
    toast(ids.length > 1 ? `所选窗口都在运行中，请先关闭窗口再${what}` : `窗口运行中，请先关闭窗口再${what}`, "warn");
  }
  // The toast of a batch edit: "成功 n 个，失败 m 个（reason）" whenever something failed; running
  // windows (not sent) count as failed with one reason.
  function batchEditToast(ok, fail, locked, firstErr, doneMsg, failMsg) {
    const bad = fail + locked;
    const why = [locked ? `${locked} 个运行中，请先关闭窗口` : "", fail ? firstErr : ""].filter(Boolean).join("；");
    if (ok && !bad) toast(doneMsg);
    else if (ok) toast(`成功 ${ok} 个，失败 ${bad} 个（${why}）`, "warn");
    else if (bad) toast(`${failMsg}：成功 0 个，失败 ${bad} 个（${why}）`, locked && !fail ? "warn" : "err");
  }
  // One window patch of a batch edit. A non-metadata edit of a running window is "locked" (not
  // sent, or the engine's 409); a metadata edit (opts.meta) is always sent and a 409 there is a
  // plain failure (another change of that window was in progress).
  async function batchPatchOne(id, patch, opts = {}) {
    if (!opts.meta && isRunLocked(id)) return { locked: true };
    try {
      await A.patchProfileQuick(id, patch);
      return { ok: true };
    } catch (err) {
      if (err?.status === 409 && !opts.meta) return { locked: true };
      return { ok: false, error: asStr(err?.message, "未知错误") };
    }
  }
  async function runBatchPatch(ids, patchFor, opts = {}) {
    let ok = 0, fail = 0, locked = 0, firstErr = "";
    for (const id of ids) {
      const r = await batchPatchOne(id, patchFor(id), opts);
      if (r.locked) locked++;
      else if (r.ok) ok++;
      else { fail++; if (!firstErr) firstErr = r.error; }
    }
    return { ok, fail, locked, firstErr };
  }

  // Closing a window from a place where the user may not see it (the command palette): ask first,
  // since whatever is unsaved in that browser is lost.
  async function stopProfConfirmed(id) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p || p.status?.state !== "Running") return false;
    const r = await confirmDialog({
      title: "关闭窗口",
      message: `确认关闭窗口${profToastLabel(id)}？\n该浏览器中未保存的内容（填写中的表单、编辑中的页面）会丢失。`,
      okText: "关闭窗口",
      danger: true,
    });
    if (!r.ok) return false;
    return stopProf(id);
  }

  // 定位 (command palette Enter): shows the window's row in 窗口管理. The list switches there, drops
  // the search / filters / tab that hide the row, turns to its page, selects it alone, scrolls it
  // into view and focuses it; a short flash says which row it is.
  function locateWindow(id) {
    if (!state.profiles.some((x) => x.id === id)) return toast("该窗口已不存在", "warn");
    closeAllMenus();
    if (state.activeNav !== "windows") switchNav("windows");
    if (state.activeTab === "recycle") resetToAllWindowsTab();
    if (!getFilteredRows().some((x) => x.id === id)) clearListFilters();
    const list = getFilteredRows();
    const idx = list.findIndex((x) => x.id === id);
    if (idx < 0) return;
    state.page = Math.floor(idx / state.pageSize) + 1;
    state.selected.clear();
    state.selected.add(id);
    state.focusRowId = id;
    flashProfile(id);
    renderWindowsTable();
    setAnchor(id); // after the render: a new page / view drops the old anchor
    const tr = $(`#profiles-tbody tr[data-row-id="${CSS.escape(id)}"]`);
    if (!tr) return;
    tr.scrollIntoView({ block: "nearest" });
    try { tr.focus({ preventScroll: true }); } catch {}
  }

  function openLaunchErrPopover(anchor, id) {
    const err = safeGet(state.launchErr, id, null);
    const pop = $("#pop-launch-err");
    if (!err || !pop) return;
    if (pop.classList.contains("open") && state.launchErrId === id) return closeAllMenus();
    closeAllMenus();
    state.launchErrId = id;
    setCtxRow(id);
    const p = state.profiles.find((x) => x.id === id);
    const warn = err.level === "warn";
    pop.classList.toggle("is-warn", warn);
    $("#pop-launch-err-title").textContent = warn ? "启动警告" : "启动失败";
    $("#pop-launch-err-msg").textContent = err.msg;
    $('#pop-launch-err [data-lea="test-proxy"]')?.classList.toggle("hidden", !hasValidProxy(p));
    // Focus the panel, not 重试: a second Enter must not relaunch by accident; Tab reaches the actions.
    openPopover(pop, anchor, { focus: "panel" });
  }

  async function testOneProxy(id, silent = false) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return { ok: false, skipped: true };
    const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
    const pxScheme = asLow(px.scheme, "none") || "none";
    const pxHost = asStr(px.host).trim();
    const safeName = asStr(p.name, "Profile");
    if (pxScheme === "none") {
      // Nothing to test: a direct window is never reported (or counted) as a passing proxy.
      if (!silent) toast("该窗口未绑定代理 IP", "warn");
      return { ok: false, skipped: true, direct: true };
    }
    const v = validateProxyFields(pxScheme, pxHost, px.port);
    if (!v.ok) {
      safeSet(state.proxyLatency, id, { ok: false, label: "配置错误", err: asStr(v.error) });
      renderWindowsTable();
      if (!silent) toast(`${safeName}: ${v.error}`, "err");
      return { ok: false };
    }
    // Re-entry guard: a second click while this window's test runs does not start a duplicate.
    if (state.testingProxyIds.has(id)) return { ok: false, skipped: true, busy: true };
    const testedSig = proxySig({
      scheme: v.scheme, host: v.host, port: v.port,
      username: asStr(px.username), password: asStr(px.password),
    });
    state.testingProxyIds.add(id);
    renderWindowsTable();
    renderProxiesView(); // the proxies page shows 检测中… and a busy 测活 at once, like the table
    try {
      const t0 = performance.now();
      const res = await A.testProxy({
        scheme: v.scheme, host: v.host, port: v.port,
        username: asStr(px.username), password: asStr(px.password), checkGeoip: true,
      });
      const cur = state.profiles.find((x) => x.id === id);
      if (!cur || proxySig(cur.proxy) !== testedSig) return { ok: false, stale: true };
      const ms = res.geo?.latencyMs || Math.max(1, Math.round(performance.now() - t0));
      // A failure keeps its reason (tips, inspector), also on the silent 测试全部 path.
      const errTxt = res.ok ? "" : proxyTestErrText(res);
      safeSet(state.proxyLatency, id, res.ok ? { ok: true, label: `${ms}ms` } : { ok: false, label: "失败", err: errTxt });
      if (res.ok && res.geo) A.cacheProxyGeo(id, res.geo);
      if (!silent) {
        // Only the fields the GeoIP probe returned: no "/ ()" for an empty location or IP.
        const hasLoc = Boolean(asStr(res.geo?.countryCode).trim() || asStr(res.geo?.ip).trim());
        const ipTxt = asStr(res.geo?.ip).trim();
        toast(
          res.ok
            ? (hasLoc ? `${safeName}: ${geoLabel(res.geo)}${ipTxt ? ` (${ipTxt})` : ""} · ${ms}ms` : `${safeName}: 已连通 · 延迟 ${ms}ms · 未获取到出口地区（GeoIP 不可达）`)
            : `${safeName}: ${proxyFailText(errTxt)}`,
          res.ok ? "ok" : "err"
        );
      }
      return { ok: Boolean(res.ok) };
    } catch (e) {
      const cur = state.profiles.find((x) => x.id === id);
      if (cur && proxySig(cur.proxy) === testedSig) {
        safeSet(state.proxyLatency, id, { ok: false, label: "异常", err: proxyErrReason(e?.message) || "请求异常" });
      }
      if (!silent) toast(`${safeName}: 测试失败：${proxyErrReason(e?.message) || "请求异常"}`, "err");
      return { ok: false };
    } finally {
      state.testingProxyIds.delete(id);
      renderWindowsTable();
      renderSecondaryDynamic();
    }
  }

  async function runBoundedPool(items, limit, worker) {
    let idx = 0;
    const results = new Array(items.length);
    const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (idx < items.length) {
        const cur = idx++;
        results[cur] = await worker(items[cur], cur);
      }
    });
    await Promise.all(workers);
    return results;
  }

  // 复制刷新链接: an engine without proxyRefresh does not call a provider's rotation URL itself, so
  // the UI cannot rotate the exit IP there; it copies the link (a vault secret, copied on this click
  // only, never shown) and says what to do next. No automatic re-test: the IP only changes once the
  // link was opened. (Engines with proxyRefresh offer 刷新代理 IP below; this stays the secondary item.)
  const REFRESH_COPIED_MSG = "已复制刷新链接：在浏览器中打开以更换 IP，然后点「测试代理 IP」";
  async function refreshDynamicProxyForProfile(id) {
    if (!(await refreshSecretReady("pmeta", id, "复制刷新链接"))) return;
    const meta = safeGet(A.getExtras().proxyMeta, id, {});
    if (!meta.refreshUrl) return toast("该代理为静态代理，未配置刷新链接", "warn");
    if (await copyText(meta.refreshUrl, "刷新链接", { quiet: true })) toast(REFRESH_COPIED_MSG);
  }

  // --------------------------------------------------------------------------
  // 刷新代理 IP (engines whose /api/health says proxyRefresh, 2.1.3+): the engine calls the rotation
  // URL itself (A.refreshProxy), waits for the provider to switch and tests the new exit; the UI sends
  // the URL from the vault (or the edit-proxy drawer's field) and shows the result. One refresh per
  // window / pool entry at a time in this page (the engine also refuses a second call of the same
  // URL: 409 refresh_in_progress). The URL never goes into the DOM, an attribute, a tooltip, a toast,
  // the console or localStorage; text the engine or the provider sent back is shown only as toast /
  // result text (textContent or esc) and with every piece of that URL blanked (refreshEcho).
  // --------------------------------------------------------------------------
  const rotKey = (kind, id) => `${kind}:${asStr(id)}`; // "win:<window id>" | "pool:<pool entry id>"
  const ROTATE_FAIL_ZH = Object.freeze(Object.assign(Object.create(null), {
    timeout: "刷新链接超时（20 秒）",
    dns: "无法解析刷新链接的域名",
    blocked_address: "刷新链接指向本机或内网地址，已拦截",
    connect: "无法连接刷新链接",
    redirect_blocked: "刷新链接的跳转被拦截",
    provider_failed: "代理商返回失败",
    proxy_connect: "经系统代理连接刷新链接失败（代理拒绝、需要认证或无法访问目标）",
  }));
  // How the engine reached the rotation URL (engines with proxyRefreshSystemProxy, 2.1.4+: refresh
  // route / proxy / routeNote, on success and failure), as one plain line (rotateRouteText).
  const ROUTE_NOTE_ZH = Object.freeze(Object.assign(Object.create(null), {
    // also: a system proxy is on but has no entry for the link's scheme (only http=, an https link).
    // At most 24 characters: one line in a list toast (the most common refresh result).
    no_system_proxy: "直连（系统代理未开启，或没有适用于此链接的条目）",
    system_proxy_unsupported: "直连（系统代理不是 HTTP 代理或为 PAC，暂不支持）",
    bypassed: "直连（本机 / 局域网地址或系统代理例外，不走代理）",
    system_proxy_refused: "直连（系统代理地址指向本程序或窗口端口，已忽略）",
    system_proxy_unreachable: "直连（系统代理连不上，可能已关闭）",
  }));
  // A failure through the system proxy: the provider saw the proxy's exit, not this machine's IP.
  const ROTATE_WHITELIST_HINT = "若代理商要求 IP 白名单，请到「系统设置 › 外观与偏好」把刷新方式改为「直连」";
  const ROTATE_API_ERR_ZH = Object.freeze(Object.assign(Object.create(null), {
    invalid_body: "请求格式不对",
    invalid_url: "刷新链接格式不对（需为 http:// 或 https:// 链接，不能含空格）",
    blocked_address: "刷新链接指向本机或内网地址，已拦截",
    invalid_proxy: "代理配置不对，无法检测",
    invalid_profile_id: "窗口 ID 无效",
    profile_not_found: "窗口不存在（可能已被删除）",
    internal: "引擎内部错误",
  }));
  const ROTATE_SKIP_ZH = Object.freeze(Object.assign(Object.create(null), {
    no_proxy: "未配置代理",
    disabled: "已关闭 IP 检测",
    invalid_stored_proxy: "已保存的代理格式不对",
  }));
  const ROTATE_IN_PROGRESS_MSG = "这条刷新链接正在被其他窗口或页面刷新，请稍候";
  const ROTATE_RESTART_LINE = "窗口正在运行，浏览器仍用启动时的出口，重启窗口后生效";
  const ROTATE_STARTING_LINE = "窗口正在启动，浏览器用的是刷新前的出口，重启窗口后生效";
  const ROTATE_BUSY_TIP = "正在刷新代理 IP…（最长约 1 分钟）";
  const EP_TEST_HINT = "点击检测可实时获取出口 IP、地区、时区与延迟。";
  const ROT_ICON_SVG = `<svg class="rot-ico" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>`;

  // A provider's error page is HTML: what a reader should see is its text, not its markup. Script /
  // style blocks and comments go (a block cut off by the engine's 300-character limit goes to the
  // end), block tags become a space, other tags (a cut-off one too) vanish, and the few common
  // entities are decoded, in one pass (so "&amp;lt;" reads "&lt;"). Only a text that is markup (a
  // closing tag, a comment / doctype, or a page / block tag) is touched: a plain answer such as
  // "a<b and c>d" stays as it is. Plain text out: the callers put it in through textContent / esc.
  const HTML_ENT = Object.freeze(Object.assign(Object.create(null), { amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'", nbsp: " " }));
  const HTML_MARKUP_RE = /<\/[a-z][a-z0-9-]*\s*>|<!--|<!doctype|<(?:html|head|body|br|p|div|script|style|title|h[1-6])\b/i;
  function htmlToText(s) {
    const t = asStr(s);
    if (!HTML_MARKUP_RE.test(t)) return t;
    return t
      .replace(/<(script|style)\b[^>]*>[\s\S]*?(?:<\/\1\s*>|$)/gi, " ")
      .replace(/<!--[\s\S]*?(?:-->|$)/g, " ")
      .replace(/<\/?(?:address|article|aside|blockquote|body|br|dd|div|dl|dt|footer|h[1-6]|head|header|hr|html|li|main|nav|ol|p|pre|section|table|tbody|td|tfoot|th|thead|title|tr|ul)\b[^>]*>/gi, " ")
      .replace(/<[^>]*(?:>|$)/g, "")
      .replace(/&(#x[0-9a-f]{1,6}|#[0-9]{1,7}|[a-z]{2,6});/gi, (m, e) => {
        if (e[0] !== "#") return safeGet(HTML_ENT, e.toLowerCase(), m);
        const n = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
        if (!Number.isFinite(n) || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return m;
        return n < 0x20 || (n >= 0x7f && n <= 0x9f) ? " " : String.fromCodePoint(n);
      });
  }

  // Text the engine or the provider sent back about a refresh (refresh.error / refresh.body / an
  // error's text), for a toast or the drawer's result line: an HTML page as its text (htmlToText),
  // whitespace folded, cut to ~120 characters, and every piece of the rotation URL in it blanked
  // (after the decoding, on the final text). The engine already redacts the key; this is a second
  // guard so the link never reaches the page in any form.
  function refreshEcho(text, url) {
    let t = htmlToText(text).replace(/\s+/g, " ").trim();
    const u = asStr(url).trim();
    if (t && u) {
      const parts = new Set([u]);
      try {
        const x = new URL(u);
        const add = (s) => { if (s && s.length >= 4) { parts.add(s); try { parts.add(encodeURIComponent(s)); } catch {} } };
        x.searchParams.forEach((v) => add(v));
        x.pathname.split("/").forEach((s) => { if (s.length >= 8) add(s); });
        add(x.username);
        add(x.password);
        add(x.search.slice(1));
      } catch {}
      for (const s of Array.from(parts).sort((a, b) => b.length - a.length)) t = t.split(s).join("***");
    }
    // Cut by code points, not UTF-16 units: an emoji (or a decoded &#x1F600;) at the cut stays whole
    // or goes, never half a surrogate pair (a U+FFFD box before the ellipsis).
    const cps = Array.from(t);
    return cps.length > 120 ? `${cps.slice(0, 119).join("")}…` : t;
  }

  // A proxy address the engine named (refresh.proxy, the system proxy's server) when it is a plain
  // host:port or [v6]:port of at most 100 characters, else "": a login, a space or any other odd
  // text is never shown.
  const PLAIN_HOST_PORT_RE = /^(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):(\d{1,5})$/;
  function plainHostPort(s) {
    const m = typeof s === "string" && s.length <= 100 ? PLAIN_HOST_PORT_RE.exec(s) : null;
    return m && Number(m[1]) >= 1 && Number(m[1]) <= 65535 ? s : "";
  }

  // The route line of a refresh result (refresh = the engine's refresh object): 经系统代理 <host:port>,
  // or 直连（why） when 跟随系统代理 went direct. "" for an older engine and for an answer with route
  // direct and no note: the user's own 直连 (nothing to explain), or a link refused by the engine's
  // local pre-check before anything was sent (blocked_address). A hop refused AFTER the request went
  // through the system proxy (redirect_blocked / blocked_address with route system_proxy) does name
  // the proxy, and the failure then gets the 直连 hint (runProxyRotate).
  function rotateRouteText(rf) {
    if (!cap("proxyRefreshSystemProxy") || !rf || typeof rf.route !== "string") return "";
    if (rf.route === "system_proxy") {
      const px = plainHostPort(rf.proxy);
      return px ? `经系统代理 ${px}` : "经系统代理";
    }
    if (rf.route !== "direct" || typeof rf.routeNote !== "string" || !rf.routeNote) return "";
    return safeGet(ROUTE_NOTE_ZH, rf.routeNote, "直连");
  }

  // A name (or a result sentence) on one line: a line break in it never adds a toast line.
  const flat = (s) => asStr(s).replace(/\s+/g, " ").trim();

  // A name cut to about `max` units (a CJK / full-width character counts 2, any other 1) keeping its
  // head AND its end: windows made in a batch share a prefix and differ only at the end
  // (「TikTok-US-店铺-01」…「-06」), so a plain cut makes them alike.
  function clipMid(s, max) {
    const cs = Array.from(asStr(s));
    const w = (c) => (c.codePointAt(0) >= 0x2e80 ? 2 : 1);
    if (cs.reduce((n, c) => n + w(c), 0) <= max) return cs.join("");
    const room = Math.max(2, max - 2); // the ellipsis
    let tail = [];
    let used = 0;
    for (let i = cs.length - 1; i >= 0 && used + w(cs[i]) <= Math.ceil(room / 2); i--) { tail.unshift(cs[i]); used += w(cs[i]); }
    const head = [];
    for (let i = 0; i < cs.length - tail.length && used + w(cs[i]) <= room; i++) { head.push(cs[i]); used += w(cs[i]); }
    if (!head.length && !tail.length) tail = [cs[cs.length - 1]];
    return `${head.join("")}…${tail.join("")}`;
  }

  // Refresh results of windows that run (or are starting): the browser keeps the exit it started
  // with, so the result says to restart, in ONE warn toast naming the window; while it is up, the
  // next such window's result folds into it (a refresh of several windows never piles toasts up).
  // Two or more windows read as a summary: a line per window with its KM code (unique), its name
  // and its result, at most 4 lines of one row each (the newest 3 and 另有 N 个窗口：KM-…), so the
  // toast never grows over the first row. A row too long for the toast cuts the name only, in the
  // middle (a batch's names differ at the end): the result (tag: the new exit IP …) always shows in
  // full, its detail (more) only when the whole row fits (toastRow, fitToastCuts).
  // e: { key, pid (window id, "" for none), name, brief, tag, more, starting, route }; refreshOnly:
  // only bring a notice already up that names e.key up to date (the drawer shows the result itself).
  // route (rotateRouteText, may be "") is a line of the one-window notice only: a summary row keeps
  // its one row for the result.
  const rotRestartToast = { el: null, entries: [] };
  // A name as [head, end] for a summary row: the end stays when the row cuts the name. A longer
  // name's end is its last part after a separator (「-02」 of 「TikTok-US-店铺-02」), or its last 6
  // characters when there is none close to the end.
  function nameEnds(s) {
    const cs = graphemes(s);
    if (cs.length <= 10) return [cs.join(""), ""];
    let at = cs.length - 6;
    for (let i = cs.length - 2; i >= cs.length - 7; i--) if (/^[-_.#·\s]$/.test(cs[i])) { at = i; break; }
    return [cs.slice(0, at).join(""), cs.slice(at).join("")];
  }
  function postRotateRestart(e, refreshOnly = false) {
    const cur = rotRestartToast.el;
    const live = cur && cur.isConnected && !cur.classList.contains("leaving") ? cur : null;
    const before = live ? rotRestartToast.entries : [];
    if (refreshOnly && !before.some((x) => x.key === e.key)) return;
    const entries = [...before.filter((x) => x.key !== e.key), e];
    if (entries.length === 1) {
      const name = flat(e.name);
      const route = flat(e.route);
      toast(`${name ? `${clipMid(name, 28)} ` : ""}已刷新代理 IP\n· ${flat(e.brief)}${route ? `\n· ${route}` : ""}\n· ${e.starting ? ROTATE_STARTING_LINE : ROTATE_RESTART_LINE}`, "warn", { list: true, replace: live });
    } else {
      const codes = buildStableProfileCodeMap(state.profiles);
      const label = (x) => {
        const p = x.pid ? state.profiles.find((q) => q.id === x.pid) : null;
        const n = p ? codes.get(p.id) : 0;
        return { code: n ? `KM-${n}` : "", name: flat(p?.name || x.name) || "窗口" };
      };
      const rowOf = (x) => {
        const { code, name } = label(x);
        const [cut, end] = nameEnds(name);
        return { code, cut, end, res: flat(x.tag), more: flat(x.more) };
      };
      const MAX_LINES = 4;
      const shown = entries.length > MAX_LINES ? entries.slice(-(MAX_LINES - 1)) : entries;
      const rows = shown.map(rowOf);
      const lines = rows.map((r) => `· ${r.code ? `${r.code} ` : ""}「${r.cut}${r.end}」：${r.res}${r.more}`);
      if (entries.length > MAX_LINES) {
        // KM codes until the row ends in an ellipsis
        const rest = entries.slice(0, entries.length - shown.length);
        const names = rest.slice(0, 20).map((x) => { const { code, name } = label(x); return code || `「${clipMid(name, 10)}」`; });
        lines.push(`· 另有 ${rest.length} 个窗口：${names.join("、")}${rest.length > names.length ? " 等" : ""}`);
      }
      toast(`${entries.length} 个窗口已刷新代理 IP，重启窗口后生效\n${lines.join("\n")}`, "warn",
        { list: true, oneLine: true, rows, foot: "浏览器仍用启动时的出口，重启这些窗口后生效", replace: live, life: Math.min(14000, 6000 + 1500 * lines.length) });
    }
    rotRestartToast.el = toastLast;
    rotRestartToast.entries = entries;
  }

  // One refresh call and its result toast ("<name> 已刷新代理 IP，…": ctx.name prefixes it).
  // ctx.onRefreshed(test, res) runs when the provider switched (test: the new exit's test result, or
  // null when it was skipped) before the toast, so the row / entry already shows the new exit.
  // ctx.quiet(): true while the caller shows the result itself (the edit-proxy drawer's result
  // line, which also says 重启窗口后生效), asked when the result comes in (the drawer may have
  // opened or closed meanwhile): no toast then, not even the restart notice (one already
  // up that names this window is only brought up to date). ctx.pid: the window refreshed (its KM
  // code in the restart notice). ctx.fixHint (string or function): where to fix a rejected rotation
  // URL. Resolves with a summary for an inline result line:
  // { ok, type: ok|warn|err, text, route, routeHint?, geo?, same?, restart? } (text: plain, never
  // the URL; route: how the URL was reached (rotateRouteText), "" when there is nothing to say;
  // routeHint: after a failure through the system proxy, the way to 直连).
  async function runProxyRotate(ctx) {
    const who = ctx.name ? `${ctx.name} ` : "";
    const say = (msg, type, opts) => { if (!ctx.quiet?.()) toast(msg, type, opts); };
    const fixHint = () => asStr(typeof ctx.fixHint === "function" ? ctx.fixHint() : ctx.fixHint);
    let res;
    try {
      res = await A.refreshProxy(ctx.body);
    } catch (e) {
      const code = asStr(e?.data && typeof e.data === "object" ? e.data.code : "");
      if (e?.status === 409 && code === "refresh_in_progress") {
        const text = ctx.name ? `${ctx.name} 的刷新链接正在被其他窗口或页面刷新，请稍候` : ROTATE_IN_PROGRESS_MSG;
        say(text, "info");
        return { ok: false, type: "warn", text: ROTATE_IN_PROGRESS_MSG, route: "" };
      }
      // A known error code has its own Chinese reason (the engine's English text is not repeated);
      // only an unknown one shows what the engine said.
      let why = "";
      let detail = "";
      if (e?.timeout) why = asStr(e.message, "引擎无响应");
      else if (!e?.status) why = "无法连接引擎";
      else if (e.status === 401 || e.status === 403) why = "无权调用（令牌无效），请刷新页面后重试";
      else {
        why = safeGet(ROTATE_API_ERR_ZH, code, "");
        if (why && (code === "invalid_url" || code === "blocked_address") && fixHint()) why += `，${fixHint()}`;
        if (!why) {
          why = e.status === 404 ? "当前引擎不支持刷新代理 IP" : `引擎返回 HTTP ${e.status}`;
          detail = refreshEcho(e?.data && typeof e.data === "object" ? e.data.error : "", ctx.url);
        }
      }
      const text = `刷新代理 IP 失败：${why}${detail && detail !== why ? `（${detail}）` : ""}`;
      say(`${who}${text}`, "err");
      return { ok: false, type: "err", text, route: "" };
    }
    const rf = res && typeof res === "object" && res.refresh && typeof res.refresh === "object" ? res.refresh : null;
    if (!rf) {
      say(`${who}刷新代理 IP 失败：引擎返回格式无效`, "err");
      return { ok: false, type: "err", text: "刷新代理 IP 失败：引擎返回格式无效", route: "" };
    }
    const route = rotateRouteText(rf);
    // The title of a list toast (the result, then its lines): with an engine that names the route,
    // the name on one line and cut in its middle like the restart notice's, and a sentence that
    // wraps (at most 3 lines, styles.css) instead of losing its end. An older engine's toasts stay
    // exactly as they were.
    const sys = cap("proxyRefreshSystemProxy");
    const shownName = flat(ctx.name);
    const whoList = !sys ? who : shownName ? `${clipMid(shownName, 28)} ` : "";
    if (rf.ok !== true) {
      const code = asStr(rf.code);
      const st = Number(rf.httpStatus);
      // Who answered: through the system proxy a 407 (proxy_connect) is the proxy's own page, and
      // for an http link a 502 / 503 / 504 may be too (the proxy could not reach the provider).
      const from = code === "proxy_connect" ? "系统代理"
        : route && rf.route === "system_proxy" && [502, 503, 504].includes(st) ? "代理商或系统代理" : "代理商";
      let why = code === "http_status"
        ? `${from}返回 HTTP ${Number.isInteger(st) && st > 0 ? st : "错误"}`
        : safeGet(ROTATE_FAIL_ZH, code, "") || refreshEcho(rf.error, ctx.url) || "刷新失败";
      if (code === "blocked_address" && fixHint()) why += `，${fixHint()}`;
      const body = refreshEcho(rf.body, ctx.url);
      const routeHint = route && rf.route === "system_proxy" ? ROTATE_WHITELIST_HINT : "";
      // The reason first, then what the provider (or the proxy) said, then the way the request
      // went (a toast without either is the one-line form of an older engine).
      const more = [body ? `${from}返回：${body}` : "", route, routeHint].filter(Boolean);
      if (more.length) say(`${whoList}刷新代理 IP 失败\n· ${why}${more.map((x) => `\n· ${x}`).join("")}`, "err", { list: true, wrapTitle: sys });
      else say(`${who}刷新代理 IP 失败：${why}`, "err");
      return { ok: false, type: "err", text: `刷新代理 IP 失败：${why}${body ? `（${from}返回：${body}）` : ""}`, route, routeHint };
    }
    const test = res.test && typeof res.test === "object" ? res.test : null;
    try { ctx.onRefreshed?.(test, res); } catch {}
    // text: the whole sentence (toast / result line); brief: the same without 已刷新代理 IP (the
    // restart notice of one window); tag + more: the short form for a line of the restart summary
    // (tag always, more only when the line has room).
    let out;
    if (!test) {
      const skip = asStr(res.testSkipped);
      const why = safeGet(ROTATE_SKIP_ZH, skip, "");
      const brief = `${why ? `${why}，` : ""}未检测新出口`;
      out = { ok: true, type: skip === "disabled" ? "ok" : "warn", text: `已刷新代理 IP；${brief}`, brief, tag: why || "未检测新出口", more: why ? "，未检测新出口" : "", skipped: true };
    } else if (test.ok) {
      const geo = test.geo && typeof test.geo === "object" ? test.geo : null;
      const ip = asStr(geo?.ip).trim();
      // The same exit as before: the provider has not switched yet (or is cooling down).
      const same = Boolean(ip && ctx.prevIp && ip === ctx.prevIp);
      if (!ip) {
        const brief = "代理已连通，未获取到出口 IP（GeoIP 不可达）";
        out = { ok: true, type: "ok", text: `已刷新代理 IP，${brief}`, brief, tag: "已连通，未获取到出口 IP", more: "", geo };
      } else if (same) {
        const brief = `出口 IP 未变化（${ip}，${geoLabel(geo)}），代理商可能尚未切换，可稍后再刷新`;
        // tag: as wide as 新出口 <ip> (a 39-character IPv6 exit fits a summary row with either)
        out = { ok: true, type: "warn", text: `已调用刷新链接，但${brief}`, brief, tag: `未变化 ${ip}`, more: `（${geoLabel(geo)}）`, geo, same };
      } else {
        const brief = `新出口 ${ip}（${geoLabel(geo)}）`;
        out = { ok: true, type: "ok", text: `已刷新代理 IP，${brief}`, brief, tag: `新出口 ${ip}`, more: `（${geoLabel(geo)}）`, geo, same };
      }
    } else {
      const why = proxyTestErrText(test);
      const brief = `代理检测失败：${why}`;
      out = { ok: true, type: "warn", text: `已刷新代理 IP，但${brief}`, brief, tag: "代理检测失败", more: `：${why}`, testFailed: true };
    }
    out.route = route;
    if (res.running === true || res.starting === true) {
      out.restart = true;
      // The drawer showing this window says it in its result line: no toast over the drawer's title.
      postRotateRestart({ key: ctx.key || ctx.name, pid: asStr(ctx.pid), name: ctx.name, brief: out.brief, tag: out.tag, more: out.more,
        starting: res.running !== true, route }, Boolean(ctx.quiet?.()));
    } else if (route) {
      say(`${whoList}${flat(out.text)}\n· ${route}`, out.type, { list: true, wrapTitle: true });
    } else {
      say(`${who}${out.text}`, out.type);
    }
    return out;
  }

  // The exit test of a refresh, into the caches a 测试代理 IP fills (latency / failure reason,
  // exit geo): the rows' flags, tips and inspector show the new exit. Every window on the very same
  // proxy (proxySig: endpoint and login) shares that exit, so all of them get it, not only the one
  // the refresh came from. The old exit's geo is stale once the provider switched, so it goes when
  // the test brought none. A window whose proxy changed meanwhile is not touched (the result is
  // about the old one).
  function applyRotateToWindows(testedSig, test) {
    if (!testedSig || testedSig.startsWith("none|")) return;
    const hit = state.profiles.filter((x) => hasValidProxy(x) && proxySig(x.proxy) === testedSig);
    if (!hit.length) return;
    const geo = test && test.ok && test.geo && typeof test.geo === "object" ? test.geo : null;
    for (const x of hit) {
      if (!test) {
        safeDel(state.proxyLatency, x.id);
      } else if (test.ok) {
        const ms = Number(test.latencyMs) || Number(test.geo?.latencyMs) || 0;
        safeSet(state.proxyLatency, x.id, { ok: true, label: ms > 0 ? `${Math.round(ms)}ms` : "已连通" });
      } else {
        safeSet(state.proxyLatency, x.id, { ok: false, label: "失败", err: proxyTestErrText(test) });
      }
      A.cacheProxyGeo(x.id, geo);
    }
    renderWindowsTable();
    renderSecondaryDynamic();
  }

  // A refresh result about window `pid`'s proxy `sig`, for the edit-proxy drawer when it shows that
  // window and its form still holds that proxy: like a passing 点击检测代理 IP, the new exit can be
  // synced (时区 / 语言) and saved.
  function applyRotateToDrawer(pid, sig, test) {
    if (!epShows(pid)) return;
    // The form's proxy the way 点击检测代理 IP / 刷新代理 IP send it (validated host and port).
    const v = validateProxyFields($("#ep-scheme").value, $("#ep-host").value, $("#ep-port").value);
    if (!v.ok || v.scheme === "none") return;
    if (proxySig({ scheme: v.scheme, host: v.host, port: v.port, username: $("#ep-user").value, password: $("#ep-pass").value }) !== sig) return;
    const geo = test && test.ok && test.geo && typeof test.geo === "object" ? test.geo : null;
    state.epLastGeo = geo;
    state.epLastGeoKey = geo ? sig : "";
    state.epSyncGeoFlag = false;
    $("#btn-ep-sync-geo").classList.toggle("hidden", !geo);
  }

  // The drawer's result line for a refresh summary (runProxyRotate): escaped, never the URL. The
  // route (and after a failure through the system proxy, the way to 直连) closes it as a muted part.
  function epRotateLineHtml(sum) {
    const g = sum.geo && asStr(sum.geo.ip).trim() ? sum.geo : null;
    const via = [sum.route, sum.routeHint].map((s) => asStr(s)).filter(Boolean)
      .map((s) => ` · <span class="test-note">${esc(s)}</span>`).join("");
    const tail = `${sum.restart ? ` · <span class="test-warn">窗口运行中，重启窗口后生效</span>` : ""}${via}`;
    if (sum.ok && g) {
      const where = `IP: <strong>${esc(asStr(g.ip))}</strong> | ${esc(geoLabel(g))}${asStr(g.timezone).trim() ? ` | ${esc(asStr(g.timezone))}` : ""}`;
      return sum.same
        ? `<span class="test-warn">出口 IP 未变化</span> · ${where} · 代理商可能尚未切换，可稍后再刷新${tail}`
        : `<span class="test-ok">已刷新</span> · 新出口 ${where}${tail}`;
    }
    const cls = sum.type === "ok" ? "test-ok" : sum.type === "warn" ? "test-warn" : "test-bad";
    return `<span class="${cls}">${esc(asStr(sum.text))}</span>${tail}`;
  }
  const epShows = (pid) => $("#drawer-edit-proxy")?.classList.contains("open") && $("#ep-profile-id").value === pid;

  // Everything that shows a window's 刷新代理 IP busy state: its row, the drawer's button and result
  // line, the proxies page and a window menu left open across the start / end of the refresh.
  function syncRotateBusy() {
    renderWindowsTable();
    syncEpRotateBtn();
    renderProxiesView();
    resyncRotateMenus();
  }

  // 刷新代理 IP of a saved window (flag menu, row menu, proxies page): its vaulted rotation URL; the
  // engine tests the window's saved proxy (profileId) and says whether the window runs. While it
  // runs the window's flag node spins and its menu items show 刷新中… (disabled, aria-busy).
  async function rotateProxyForProfile(id) {
    if (!cap("proxyRefresh")) return toast("当前引擎不支持刷新代理 IP，请使用「复制刷新链接」", "warn");
    const key = rotKey("win", id);
    if (state.rotatingProxy.has(key)) return toast("该窗口的代理 IP 正在刷新中，请稍候", "info");
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    if (!hasValidProxy(p)) return toast(hasIncompleteProxy(p) ? "该窗口的代理配置不完整，请先在「编辑代理 IP」中补全" : "该窗口未绑定代理 IP", "warn");
    state.rotatingProxy.add(key);
    syncRotateBusy();
    try {
      if (!(await refreshSecretReady("pmeta", id, "刷新代理 IP"))) return;
      const url = asStr(safeGet(A.getExtras().proxyMeta, id, {})?.refreshUrl).trim();
      if (!url) return toast("该代理为静态代理，未配置刷新链接", "warn");
      const cur = state.profiles.find((x) => x.id === id) || p;
      const testedSig = proxySig(cur.proxy);
      const sum = await runProxyRotate({
        url,
        key,
        pid: id,
        name: asStr(cur.name, "Profile"),
        prevIp: asStr(getProfileGeo(cur)?.ip).trim(),
        // The drawer opened on this window meanwhile shows the result in its line (below): no toast
        // over it then (asked when the result comes in).
        quiet: () => epShows(id),
        fixHint: "请在「编辑代理 IP」中修改刷新 URL",
        body: { refreshUrl: url, profileId: id },
        onRefreshed: (test) => {
          applyRotateToWindows(testedSig, test);
          applyRotateToDrawer(id, testedSig, test);
        },
      });
      // The drawer was opened on this window meanwhile: its result line gets the result (instead of
      // a toast: quiet).
      if (epShows(id)) {
        const out = $("#ep-test-out");
        delete out.dataset.rotBusy;
        out.innerHTML = epRotateLineHtml(sum);
      }
    } finally {
      state.rotatingProxy.delete(key);
      syncRotateBusy();
    }
  }

  // The drawer's 刷新 URL field is empty (and nothing is saved): mark it, put the cursor in it and
  // say so in the result line (a toast would only cover the drawer's title).
  function markEpRefreshUrlMissing() {
    const inp = $("#ep-refresh-url");
    if (!inp) return;
    inp.classList.add("is-invalid");
    inp.setAttribute("aria-invalid", "true");
    $("#ep-test-out").innerHTML = testResultHtml(false, "请先在上方「刷新 URL」中填写代理商提供的换 IP 链接，再点「刷新代理 IP」");
    try { inp.focus(); } catch {}
  }

  // The edit-proxy drawer's 刷新代理 IP: the URL in its field (or the saved one, waited for when it is
  // not loaded yet). Unsaved proxy edits are tested as typed (the same proxy as 点击检测代理 IP);
  // a form equal to the saved proxy lets the engine test the window's own (profileId), and the row
  // then shows the new exit too. While the drawer shows this window the result goes in its result
  // line only (no toast over the drawer, like 点击检测代理 IP); closed meanwhile, it is a toast.
  async function rotateProxyFromDrawer() {
    // Read the form now: a drawer closed while the vault loads or the call runs empties its fields.
    const pid = $("#ep-profile-id").value;
    const typedUrl = $("#ep-refresh-url").value.trim();
    const form = { scheme: $("#ep-scheme").value, host: $("#ep-host").value, port: $("#ep-port").value, username: $("#ep-user").value, password: $("#ep-pass").value };
    if (!pid) return;
    if (!cap("proxyRefresh")) {
      syncEpRotateBtn(); // the engine changed under an open drawer: the button goes
      return toast("当前引擎不支持刷新代理 IP，请使用「复制刷新链接」", "warn");
    }
    const key = rotKey("win", pid);
    if (state.rotatingProxy.has(key)) return toast("该窗口的代理 IP 正在刷新中，请稍候", "info");
    const v = validateProxyFields(form.scheme, form.host, form.port);
    if (!v.ok) {
      $("#ep-test-out").innerHTML = testResultHtml(false, v.error);
      markProxyFieldError(v, { scheme: "ep-scheme", host: "ep-host", port: "ep-port" });
      return toast(v.error, "err");
    }
    if (v.scheme === "none") return toast("当前为直连（未设置代理），没有可刷新的代理 IP", "warn");
    if (!typedUrl && !A.secretPending("pmeta", pid, "refreshUrl")) return markEpRefreshUrlMissing();
    const px = { scheme: v.scheme, host: v.host, port: v.port, username: form.username, password: form.password };
    const formSig = proxySig(px);
    const stillHere = () => epShows(pid);
    const prevOut = $("#ep-test-out").innerHTML; // put back when the refresh never ran
    let wrote = false;
    state.rotatingProxy.add(key);
    syncRotateBusy();
    try {
      let url = typedUrl;
      if (!url) {
        if (!(await refreshSecretReady("pmeta", pid, "刷新代理 IP"))) return;
        url = asStr(safeGet(A.getExtras().proxyMeta, pid, {})?.refreshUrl).trim();
        refillRefreshFields();
      }
      if (!url) {
        if (!stillHere()) return toast("请先在「编辑代理 IP」中填写刷新 URL", "warn");
        wrote = true;
        delete $("#ep-test-out").dataset.rotBusy;
        return markEpRefreshUrlMissing();
      }
      const p = state.profiles.find((x) => x.id === pid);
      const asSaved = Boolean(p) && proxySig(p.proxy) === formSig;
      const prevIp = state.epLastGeo && state.epLastGeoKey === formSig
        ? asStr(state.epLastGeo.ip).trim()
        : asSaved ? asStr(getProfileGeo(p)?.ip).trim() : "";
      const sum = await runProxyRotate({
        url,
        key,
        pid,
        name: asStr(p?.name, "Profile"),
        prevIp,
        quiet: stillHere,
        fixHint: () => (stillHere() ? "请修改上方的「刷新 URL」" : "请在「编辑代理 IP」中修改刷新 URL"),
        body: asSaved ? { refreshUrl: url, profileId: pid } : { refreshUrl: url, proxy: px },
        onRefreshed: (test) => {
          if (asSaved) applyRotateToWindows(formSig, test);
          applyRotateToDrawer(pid, formSig, test);
        },
      });
      if (!stillHere()) return;
      wrote = true;
      const out = $("#ep-test-out");
      delete out.dataset.rotBusy;
      out.innerHTML = epRotateLineHtml(sum);
    } finally {
      state.rotatingProxy.delete(key);
      // The refresh never ran (vault not loaded …): the line goes back to what it said before,
      // unless the drawer was reopened meanwhile (it then shows that opening's line).
      const out = $("#ep-test-out");
      if (!wrote && stillHere() && out.textContent === ROTATE_BUSY_TIP) {
        delete out.dataset.rotBusy;
        out.innerHTML = prevOut;
      }
      syncRotateBusy();
    }
  }

  // The drawer's 刷新代理 IP button: shown only with proxyRefresh; 刷新中… with a turning icon while
  // this window's refresh runs (aria-busy + aria-disabled, never the disabled property, which would
  // throw a keyboard user's focus to <body>; a press meanwhile does nothing). Meanwhile (refresh
  // started here or from a menu) the result line says so and 点击检测代理 IP waits: both write
  // that line and the detected exit.
  function syncEpRotateBtn() {
    const btn = $("#btn-ep-rotate");
    if (!btn) return;
    const on = cap("proxyRefresh");
    btn.classList.toggle("hidden", !on);
    const pid = $("#ep-profile-id")?.value;
    const busy = on && Boolean(pid) && state.rotatingProxy.has(rotKey("win", pid));
    setBtnBusy(btn, busy);
    const lbl = $(".rot-lbl", btn);
    if (lbl) lbl.textContent = busy ? "刷新中…" : "刷新代理 IP";
    const testBtn = $("#btn-ep-test");
    const out = $("#ep-test-out");
    if (busy) {
      if (testBtn && !testBtn.dataset.rotBusy) { testBtn.dataset.rotBusy = "1"; setBtnBusy(testBtn, true); }
      if (out && !out.dataset.rotBusy) { out.dataset.rotBusy = "1"; out.textContent = ROTATE_BUSY_TIP; }
    } else {
      if (testBtn?.dataset.rotBusy) { delete testBtn.dataset.rotBusy; setBtnBusy(testBtn, false); }
      if (out?.dataset.rotBusy) {
        delete out.dataset.rotBusy;
        if (out.textContent === ROTATE_BUSY_TIP) out.textContent = EP_TEST_HINT;
      }
    }
  }

  // Why a window's 刷新代理 IP cannot run ("" when it can): no proxy, an incomplete one, or no
  // rotation URL. Plain text (a data-tip).
  function rotateOffReason(p) {
    if (!p) return "未绑定代理 IP";
    if (!hasValidProxy(p)) return hasIncompleteProxy(p) ? "代理配置不完整：请先在「编辑代理 IP」中补全" : "未绑定代理 IP";
    return hasRefreshUrl(p.id) ? "" : "未配置刷新链接：可在「编辑代理 IP」中填写刷新 URL";
  }

  // A window menu's 刷新代理 IP item (flag menu / row menu): shown only with proxyRefresh (else kept
  // hidden and disabled, so the menus are exactly the older ones); disabled with its reason as the
  // tip (offReason: rotateOffReason) or in a multi-selection; 刷新中… with a spinner, disabled and
  // aria-busy while this window's refresh runs.
  function syncRotateMenuItem(btn, id, offReason, multi = false) {
    if (!btn) return;
    const on = cap("proxyRefresh");
    btn.classList.toggle("hidden", !on);
    if (!on) { btn.disabled = true; return; }
    const busy = !multi && state.rotatingProxy.has(rotKey("win", id));
    btn.disabled = multi || busy || Boolean(offReason);
    if (busy) btn.setAttribute("aria-busy", "true"); else btn.removeAttribute("aria-busy");
    const lbl = $(".rot-lbl", btn);
    if (lbl) lbl.textContent = busy ? "刷新中…" : "刷新代理 IP";
    // The flag menu's item turns its own icon; the row menu's (text only) gets a spinner while busy.
    const own = $("svg:not(.rot-spin)", btn);
    if (own) own.classList.toggle("spinning", busy);
    else if (busy && !$(".rot-spin", btn)) btn.insertAdjacentHTML("afterbegin", SPIN_RING_SVG.replace('class="spinning"', 'class="spinning rot-spin"'));
    if (!busy) $(".rot-spin", btn)?.remove();
    if (multi) btn.removeAttribute("data-tip");
    else if (busy) btn.setAttribute("data-tip", ROTATE_BUSY_TIP);
    else if (offReason) btn.setAttribute("data-tip", offReason);
    else btn.removeAttribute("data-tip");
  }

  // A window menu left open while a refresh starts or ends shows the current state of its item.
  function resyncRotateMenus() {
    if ($("#pop-proxy-menu")?.classList.contains("open") && state.pxMenuId) {
      const p = state.profiles.find((x) => x.id === state.pxMenuId);
      if (p) syncRotateMenuItem($("#pxm-rotate-btn"), p.id, rotateOffReason(p));
    }
    const cm = $("#ctx-menu");
    if (cm?.classList.contains("open") && !cm.classList.contains("is-recycle") && !cm.classList.contains("is-multi") && state.ctxId) {
      const p = state.profiles.find((x) => x.id === state.ctxId);
      const item = $("#ctx-px-rotate");
      if (p && item) {
        syncRotateMenuItem(item, p.id, rotateOffReason(p));
        // Its submenu's entry is disabled only while every item in it is.
        const row = item.closest(".ctx-row");
        const kids = row ? $$(".ctx-submenu [data-ctx]", row) : [];
        const head = row ? $(":scope > .ctx-item", row) : null;
        if (head) head.disabled = kids.length > 0 && kids.every((k) => k.disabled);
      }
    }
  }

  // A pool entry's refresh result, the way 测活 records it (status, latency, region, IP); its old
  // region / IP are stale once the provider switched.
  function applyRotateToPool(poolId, test) {
    const px = (A.getExtras().proxyPool || []).find((x) => x && x.id === poolId);
    if (!px) return;
    if (!test) {
      px.checked = false; px.ok = null; px.latency = 0;
    } else {
      px.checked = true;
      px.ok = Boolean(test.ok);
      const ms = Number(test.latencyMs) || Number(test.geo?.latencyMs) || 0;
      px.latency = test.ok ? Math.max(1, Math.round(ms)) : 0;
    }
    const cc = asStr(test?.ok ? test.geo?.countryCode : "").trim().toUpperCase();
    const city = asStr(test?.ok ? test.geo?.city : "").trim();
    px.region = /^[A-Z]{2}$/.test(cc) ? (city ? `${cc}/${city}` : cc) : "";
    px.ip = asStr(test?.ok ? test.geo?.ip : "").trim();
    A.saveExtras();
  }

  // A proxy-pool entry has a rotation URL (loaded, or saved but not loaded yet).
  const poolHasRefresh = (px) => Boolean(asStr(px?.refreshUrl).trim()) || A.secretPending("pool", px?.id, "refreshUrl");

  // 刷新代理 IP of a proxy-pool entry: its vaulted rotation URL and its own proxy (password included,
  // both waited for when not loaded yet); the result is recorded like its 测活, and windows bound to
  // the very same proxy get the new exit too (applyRotateToWindows).
  async function rotatePoolProxy(poolId) {
    if (!cap("proxyRefresh")) return toast("当前引擎不支持刷新代理 IP，请使用「复制刷新链接」", "warn");
    const key = rotKey("pool", poolId);
    if (state.rotatingProxy.has(key)) return toast("这条代理正在刷新中，请稍候", "info");
    state.rotatingProxy.add(key);
    renderProxiesView();
    try {
      if (!(await poolSecretReady(poolId, "刷新代理 IP", true))) return;
      const px = (A.getExtras().proxyPool || []).find((x) => x && x.id === poolId);
      if (!px) return;
      const url = asStr(px.refreshUrl).trim();
      if (!url) return toast("这条代理未配置刷新链接", "warn");
      const v = validateProxyFields(px.scheme, px.host, px.port);
      if (!v.ok) return toast(v.error, "err");
      const h = A.stripHostBrackets(v.host);
      const proxy = { scheme: v.scheme, host: v.host, port: v.port, username: asStr(px.username), password: asStr(px.password) };
      const sig = proxySig(proxy);
      await runProxyRotate({
        url,
        key,
        name: `${h.includes(":") ? `[${h}]` : h}:${v.port}`,
        prevIp: asStr(px.ip).trim(),
        body: { refreshUrl: url, proxy },
        onRefreshed: (test) => {
          applyRotateToPool(poolId, test);
          applyRotateToWindows(sig, test);
        },
      });
    } finally {
      state.rotatingProxy.delete(key);
      renderProxiesView();
    }
  }

  // Tests only windows that have a proxy bound (Roxy filters noproxy rows). The button shows the
  // run (aria-busy + spinner) and a second click while it runs does nothing.
  async function testAllProxies() {
    if (state.testingAllProxies) return;
    const targets = state.profiles.filter(hasValidProxy);
    if (!targets.length) return toast("当前没有已绑定代理 IP 的窗口", "warn");
    state.testingAllProxies = true;
    const btn = $("#btn-test-all-proxy");
    btn?.setAttribute("aria-busy", "true");
    try {
      const results = await runBoundedPool(targets, 4, (p) => testOneProxy(p.id, true));
      const okCnt = results.filter((r) => r?.ok).length;
      const failCnt = results.filter((r) => r && !r.ok && !r.skipped && !r.stale).length;
      toast(`代理检测完成：成功 ${okCnt} / 失败 ${failCnt}`, failCnt ? "warn" : "ok");
    } finally {
      state.testingAllProxies = false;
      btn?.removeAttribute("aria-busy");
    }
  }

  async function quickCreateWindow() {
    if (state.quickCreating) return;
    state.quickCreating = true;
    const qBtn = $("#btn-quick-create");
    try {
      // The default proxy's password (with an older UI: the whole default proxy) is in the vault: a
      // window is never created without it (the proxy login would fail, or it would connect directly).
      if (A.quickProxyPending()) {
        setBtnBusy(qBtn, true);
        await A.ensureVault();
        if (A.quickProxyPending()) {
          const adv = A.getVaultState().permanent ? vaultRetryAdvice("在「快速创建偏好」中重新填写代理密码") : "请稍后重试，或在「快速创建偏好」中重新填写代理";
          toast(`默认代理密码未能从加密存储读取，已中止快速创建（拒绝静默直连）。${adv}`, "err");
          return;
        }
      }
      // The saved password is gone from the (readable) vault: the window would get a proxy whose
      // login fails, so nothing is created until the password is entered again.
      if (A.quickProxyLost()) {
        toast("默认代理已保存的密码在引擎加密存储中找不到（可能已被删除或存储被重置），已中止快速创建：请在「快速创建偏好」中重新填写代理密码", "err");
        return;
      }
      // Its refresh URL (a vault secret too) is waited for once; the window works without it.
      let refreshMissing = false;
      if (A.quickRefreshPending()) {
        setBtnBusy(qBtn, true);
        await A.ensureVault();
        refreshMissing = A.quickRefreshPending();
      }
      const qp = A.getExtras().quickPrefs || {};
      let os = qp.os || "windows";
      let bp = qp.browser || "chrome";
      if (bp === "safari" && os !== "macos") os = "macos";
      if (bp === "firefox" && os === "android") {
        return toast("快速创建偏好冲突：Android 移动端不支持 Firefox (Junglefox)，请调整偏好", "err");
      }
      const folder = $("#flt-folder").value !== ALL_FOLDER ? $("#flt-folder").value : resolveFolderPref(qp.folder);
      let parsedPx = null;
      if (asStr(qp.proxy).trim()) {
        const det = A.parseProxyStringDetailed(qp.proxy);
        if (!det.ok) {
          return toast("快速创建已中止（拒绝静默直连）：" + det.error, "err");
        }
        parsedPx = det.value;
        const pw = asStr(qp.proxyPassword);
        if (pw && !parsedPx.password) parsedPx.password = pw;
        const ref = asStr(qp.proxyRefreshUrl).trim();
        if (ref && !parsedPx.refreshUrl) parsedPx.refreshUrl = ref;
      }
      const globalBs = getEnabledGlobalBrowserExtras();
      const payload = {
        name: `${qp.prefix || "Quick"}-${Math.random().toString(36).slice(2, 6).toUpperCase()}`,
        folder, osFamily: os, browserProduct: bp,
      };
      if (globalBs.bookmarks.length || globalBs.extensions.length) {
        payload.browserSettings = {};
        if (globalBs.bookmarks.length) payload.browserSettings.bookmarks = globalBs.bookmarks;
        if (globalBs.extensions.length) payload.browserSettings.extensions = globalBs.extensions;
      }
      if (parsedPx) {
        payload.proxy = {
          scheme: parsedPx.scheme, host: parsedPx.host, port: parsedPx.port,
          username: parsedPx.username, password: parsedPx.password,
          useLocalTunnel: true, webrtcSocks5Udp: true, quicSocks5Udp: true,
        };
      }
      const created = await A.createProfile(payload);
      if (parsedPx && (parsedPx.refreshUrl || parsedPx.ipVersion === "ipv6")) {
        const ex = A.getExtras();
        ex.proxyMeta = ex.proxyMeta || Object.create(null);
        safeSet(ex.proxyMeta, created.id, { ipVersion: parsedPx.ipVersion || "ipv4", refreshUrl: parsedPx.refreshUrl || "" });
        A.saveExtras();
      }
      flashProfile(created.id);
      toast(`已快速创建 ${created.name}（${osName(os)} · ${browserName(bp)}）`);
      if (parsedPx && refreshMissing && !parsedPx.refreshUrl) toast(`${vaultDownWord()}，默认代理的刷新 URL 未载入，新窗口未设置刷新 URL`, "warn");
      resetToAllWindowsTab();
      await refreshAll(true);
      if (qp.autoOpen) await startProf(created.id);
    } catch (e) {
      toast("快速创建失败: " + e.message, "err");
    } finally {
      state.quickCreating = false;
      setBtnBusy(qBtn, false);
    }
  }

  // Per-item outcome of a recycle-bin call ({ok, status, error}) in words. 409 means "running" for a
  // delete and "a window with this id already exists" for a restore.
  function recycleFailText(op, r) {
    const st = Number(r?.status) || 0;
    if (op === "delete" && st === 409) return "窗口运行中，请先关闭窗口再删除";
    if (op === "delete" && st === 404) return "窗口已不存在";
    if (op === "restore" && st === 409) return "已有同 ID 的窗口，请先删除或改名后再恢复";
    if ((op === "restore" || op === "purge") && st === 404) return "回收站中已不存在该窗口";
    return asStr(r?.error) || (st ? `HTTP ${st}` : "未知错误");
  }

  // One toast for a batch: "成功 8 个，2 个运行中未删除，1 个失败（原因）".
  // (A raw engine error can be a paragraph with a full data-dir path: the toast gets its first ~80
  // characters; the whole text goes to the console.)
  function shortErr(text, max = 80) {
    const s = asStr(text).replace(/\s+/g, " ").trim();
    if (s.length <= max) return s;
    console.warn("[kameleo] " + s);
    return `${s.slice(0, max - 1)}…`;
  }

  function recycleSummary(op, results, extra = {}) {
    const verb = { delete: "删除", restore: "恢复", purge: "彻底删除" }[op] || "操作";
    const ok = results.filter((r) => r.ok).length;
    const fails = results.filter((r) => !r.ok);
    const running = (extra.skippedRunning || 0) + (op === "delete" ? fails.filter((r) => Number(r.status) === 409).length : 0);
    const others = fails.filter((r) => !(op === "delete" && Number(r.status) === 409));
    const firstErr = others.length ? shortErr(recycleFailText(op, others[0])) : "";
    // An engine without the full bin (old version): the delete kept a config-only snapshot.
    const legacy = op === "delete" && results.some((r) => r.ok && r.legacy);
    const later = results.some((r) => r.ok && r.cleanupPending) ? "，部分文件稍后清理" : "";
    if (!fails.length && !running) {
      if (op === "delete" && legacy) return { level: "warn", text: (ok === 1 ? "已删除（引擎不支持完整回收站，仅保留配置快照）" : `已删除 ${ok} 个窗口（引擎不支持完整回收站，仅保留配置快照）`) + later };
      if (op === "delete") return { level: "warn", text: (ok === 1 ? "已移至回收站，可在回收站恢复" : `已将 ${ok} 个窗口移至回收站，可在回收站恢复`) + later };
      if (op === "restore") return { level: "ok", text: ok === 1 ? "已恢复窗口" : `已恢复 ${ok} 个窗口` };
      return { level: "warn", text: (ok === 1 ? "已彻底删除" : `已彻底删除 ${ok} 个窗口`) + later };
    }
    if (!ok && !others.length) return { level: "warn", text: running === 1 ? "窗口运行中，请先关闭窗口再删除" : `${running} 个窗口运行中，请先关闭窗口再删除` };
    if (!ok && others.length === 1 && !running) return { level: "err", text: `${verb}失败：${firstErr}` };
    const parts = [`成功 ${ok} 个`];
    if (running) parts.push(`${running} 个运行中未删除`);
    if (others.length) parts.push(`${others.length} 个失败（${firstErr}）`);
    return { level: ok ? "warn" : "err", text: parts.join("，") + (legacy ? "（仅保留配置快照）" : "") + later };
  }

  async function deleteProfiles(ids) {
    if (!ids.length) return;
    // Roxy guard before the dialog: an open (or opening / closing) window cannot be deleted. Running
    // ones in a batch are skipped and reported; the engine also refuses them (409).
    const isLive = (x) => state.busyIds.has(x) || state.profiles.find((p) => p.id === x)?.status?.state === "Running";
    const liveIds = ids.filter(isLive);
    const todo = ids.filter((x) => !isLive(x));
    if (!todo.length) return toast(ids.length === 1 ? "窗口运行中，请先关闭窗口再删除" : "所选窗口都在运行中，请先关闭窗口再删除", "warn");
    const targets = todo.map((x) => state.profiles.find((p) => p.id === x)).filter(Boolean);
    // An old-engine answer may be stale (one 404 while the engine restarted): ask again before the
    // prompt promises that only a config snapshot is kept.
    if (state.trashMode === "legacy") state.trashMode = asStr(await A.refreshTrashMode(), "unknown");
    const fullBin = state.trashMode !== "legacy";
    if (!A.getExtras().skipRecycleConfirm) {
      // Name the targets (first 3 + 等 N 个), so the prompt can never be read as "the selected rows".
      const names = confirmNameList(targets.map((p) => p.name), todo.length);
      const keepNote = fullBin
        ? "窗口的 Cookie、缓存和扩展数据会一起保留，可在回收站中原样恢复。"
        : "当前引擎版本只能保留配置快照，窗口的隔离缓存数据（Cookie、本地存储等）会被清除。";
      const skipNote = liveIds.length ? `\n另有 ${liveIds.length} 个窗口正在运行，将跳过。` : "";
      const r = await confirmDialog({
        title: "删除窗口",
        message: `您确认要将${names}移至回收站吗？\n${keepNote}${skipNote}`,
        okText: "确认",
        danger: true,
      });
      if (!r.ok) return;
    }
    let results;
    if (todo.length === 1) {
      try {
        const res = await A.moveToRecycle(todo[0]);
        results = [{ id: todo[0], ok: true, status: 200, error: "", legacy: Boolean(res?.legacy), cleanupPending: Boolean(res?.cleanupPending) }];
      } catch (e) {
        results = [{ id: todo[0], ok: false, status: e.status || 0, error: e.message || String(e) }];
      }
    } else {
      try {
        results = (await A.moveManyToRecycle(todo)).results || [];
      } catch (e) {
        results = todo.map((id) => ({ id, ok: false, status: e.status || 0, error: e.message || String(e) }));
      }
    }
    results.forEach((r) => { if (r.ok) state.selected.delete(r.id); });
    const sum = recycleSummary("delete", results, { skippedRunning: liveIds.length });
    toast(sum.text, sum.level);
    await refreshAll(true);
  }

  // --------------------------------------------------------------------------
  // Inline Rename, Quick Note, Quick Tag, Column Config
  // --------------------------------------------------------------------------
  function startInlineRename(id, span) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    // A running window can be renamed too (the save sends just {name}, which the engine accepts then).
    const origName = asStr(p.name, "Profile");
    const inp = document.createElement("input");
    inp.className = "name-inline-input";
    inp.value = origName;
    inp.dataset.renameId = String(id);
    // The name element this editor stands in for (a re-render moves the editor into the new row and
    // points this at that row's name element).
    inp._nameSpan = span;
    span.replaceWith(inp);
    // select() scrolls a name longer than the box to its end (synchronously, whatever the
    // selection direction); scroll back so the start of the name stays in view.
    inp.focus(); inp.select(); inp.scrollLeft = 0;
    let done = false;
    // The name element comes back at once (never waiting for the save's refresh, so two editors
    // never exist side by side), showing the new name while it is being saved. The keyboard
    // (Enter / Escape) gets its row back as the focus.
    const restore = (text, refocus) => {
      const sp = inp._nameSpan;
      if (!inp.isConnected || !sp) return;
      sp.textContent = text;
      inp.replaceWith(sp);
      if (refocus) {
        const tr = sp.closest("tr[data-row-id]");
        if (tr && document.activeElement === document.body) {
          state.focusRowId = tr.dataset.rowId;
          syncRowSelectedClasses();
          tr.focus({ preventScroll: true });
        }
      }
    };
    const commit = async (save, refocus = false) => {
      if (done) return; done = true;
      const next = inp.value.trim();
      const changed = save && next && next !== origName;
      restore(changed ? next : origName, refocus);
      if (!changed) return;
      try {
        await A.patchProfileQuick(id, { name: next });
        toast(`已重命名为「${next}」`);
      } catch (e) {
        toast("重命名失败: " + e.message, "err");
        const sp = inp._nameSpan;
        if (sp?.isConnected) sp.textContent = origName;
      }
      await refreshAll(true);
    };
    inp._renameCommit = commit;
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); commit(true, true); }
      else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); commit(false, true); }
    });
    // Only a real blur commits: the blur fired while a re-render moves the editor to the new row
    // (or by its own removal) is not the user leaving the field.
    inp.addEventListener("blur", () => { if (inp._moving || !inp.isConnected) return; commit(true); });
  }

  function openQuickNote(id, anchor) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    // Running windows included: a note is sent alone ({notes}), which the engine accepts while it runs.
    // Its own trigger toggles the open popover closed (an edited note is saved, like any dismissal).
    if ($("#pop-note").classList.contains("open") && state.popNoteId === id) return closeAllMenus();
    closeAllMenus();
    state.popNoteId = id;
    state.popNoteOrig = asStr(p.notes);
    setCtxRow(id);
    // A draft whose save failed after the popover closed comes back (still unsaved, so dismissing
    // the popover tries the save again; Escape / 取消 drop it).
    const draft = safeGet(state.popNoteDrafts, id, null);
    $("#pop-note-input").value = typeof draft === "string" ? draft : state.popNoteOrig;
    openPopover($("#pop-note"), anchor, { focus: false });
    setTimeout(() => { if ($("#pop-note").classList.contains("open")) $("#pop-note-input").focus(); }, 30);
  }

  function openQuickTag(id, anchor) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    // Running windows included: tags are sent alone ({tags}), which the engine accepts while it runs.
    closeAllMenus();
    state.popTagId = id;
    setCtxRow(id);
    renderQuickTagPopover(p);
    openPopover($("#pop-tag"), anchor, { focus: false });
    setTimeout(() => { if ($("#pop-tag").classList.contains("open")) $("#pop-tag-input").focus(); }, 30);
  }

  function renderQuickTagPopover(p) {
    // The tag / colour button that has focus (a Space / Enter toggle re-renders at once) gets it
    // back in the new markup, so the keyboard user stays in the popover.
    const ae = document.activeElement;
    const inPop = Boolean(ae && ae !== document.body && $("#pop-tag").contains(ae));
    const focusTag = inPop ? ae.dataset?.toggleTag : undefined;
    const focusColor = inPop ? ae.dataset?.pickColor : undefined;
    const focusIdx = focusTag !== undefined ? $$("#pop-tag-existing [data-toggle-tag]").indexOf(ae) : -1;
    const ex = A.getExtras();
    const cur = new Set(safeTagsList(p));
    const pool = Array.from(new Set([...Object.keys(ex.tagColors || {}), ...state.profiles.flatMap(safeTagsList)]));
    $("#pop-tag-existing").innerHTML = pool.map((t) => {
      const tc = tagColor(t);
      return `
      <button type="button" class="rx-tag${cur.has(t) ? " is-on" : ""}" data-toggle-tag="${esc(t)}" aria-pressed="${cur.has(t)}">
        <span class="rx-tag-dot${colorClasses(tc)}" style="background-color:${esc(tc)}"></span>${esc(t)}${cur.has(t) ? `<svg class="rx-tag-check" viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.4l3 3 6-6.4" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>` : ""}
      </button>`;
    }).join("") || `<span class="field-help">输入标签名按回车添加</span>`;
    $("#pop-tag-colors").innerHTML = RAINBOW.map((c) => {
      const sc = safeCssColor(c.val, DEFAULT_TAG_COLOR);
      const on = state.popTagColor === sc;
      return `<button type="button" class="swatch${colorClasses(sc)}${on ? " active" : ""}" style="background-color:${esc(sc)};color:${esc(sc)}" data-pick-color="${esc(sc)}" aria-label="${esc(c.label)}" aria-pressed="${on}"></button>`;
    }).join("");
    const tagBtns = $$("#pop-tag-existing [data-toggle-tag]");
    let again = focusTag !== undefined ? tagBtns.find((b) => b.dataset.toggleTag === focusTag)
      : focusColor !== undefined ? $$("#pop-tag-colors [data-pick-color]").find((b) => b.dataset.pickColor === focusColor) : null;
    // The focused tag is gone (removed from the only window that used it): focus stays in the
    // popover, on the tag now in its place (or the last one), else on the tag name field.
    if (!again && focusTag !== undefined) {
      again = tagBtns.length ? tagBtns[Math.min(Math.max(focusIdx, 0), tagBtns.length - 1)] : $("#pop-tag-input");
    }
    if (again && document.activeElement !== again) { try { again.focus({ preventScroll: true }); } catch {} }
  }

  // The string tags of a profile as the engine returned it (patch functions get the fresh profile).
  function tagsOfProfile(full) {
    return Array.isArray(full?.tags) ? full.tags.filter((t) => typeof t === "string") : [];
  }

  // Quick-tag edits (Roxy: each toggle applies to the current tag set):
  //  - optimistic: the popover (and any re-render) shows the toggle at once, through state.tagOverlay
  //    until every save of that window settled;
  //  - the save applies just this toggle to the engine's current set (A.patchProfileQuick runs the
  //    quick patches of one window one after another, each on a fresh GET), so two quick toggles,
  //    or a toggle next to a note / rename save, never overwrite each other;
  //  - one refresh after the last save of that window.
  async function setProfileTag(id, tagName, on, failMsg) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    const ov = state.tagOverlay[id] || (state.tagOverlay[id] = new Map());
    ov.set(tagName, on);
    applyTagOverlay(p);
    if ($("#pop-tag").classList.contains("open") && state.popTagId === id) renderQuickTagPopover(p);
    state.tagPending[id] = (state.tagPending[id] || 0) + 1;
    try {
      await A.patchProfileQuick(id, (full) => {
        const set = new Set(tagsOfProfile(full));
        if (on) set.add(tagName); else set.delete(tagName);
        return { tags: Array.from(set) };
      });
    } catch (e) {
      // This toggle did not land: stop showing it (the refresh below shows the engine's set).
      if (state.tagOverlay[id]?.get(tagName) === on) state.tagOverlay[id].delete(tagName);
      toast(`${failMsg}: ${e.message}`, "err");
    } finally {
      state.tagPending[id] = Math.max(0, (state.tagPending[id] || 1) - 1);
      if (!state.tagPending[id]) {
        delete state.tagPending[id];
        delete state.tagOverlay[id];
        await refreshAll(true);
        const up = state.profiles.find((x) => x.id === id);
        if (up && $("#pop-tag").classList.contains("open") && state.popTagId === id && !state.tagPending[id]) renderQuickTagPopover(up);
      }
    }
  }

  async function toggleTagOnProfile(id, tagName) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    await setProfileTag(id, tagName, !safeTagsList(p).includes(tagName), "更新标签失败");
  }

  async function addTagToProfile(id, tagName) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    if (safeTagsList(p).includes(tagName)) {
      renderWindowsTable();
      if ($("#pop-tag").classList.contains("open")) renderQuickTagPopover(p);
      return toast(`标签「${tagName}」已存在，已保留并同步颜色`);
    }
    await setProfileTag(id, tagName, true, "添加标签失败");
  }

  function renderColumnConfigPopover() {
    const ex = A.getExtras();
    applyDensity(ex.density || "normal");
    $("#col-cfg-list").innerHTML = ex.columns.map((c, idx) => `
      <div class="col-cfg-row">
        <label><input type="checkbox" class="cb" data-col-vis="${esc(c.key)}" ${c.visible ? "checked" : ""} ${c.key === "name" || c.key === "action" ? "disabled" : ""} /><span>${esc(c.key === "updated" ? dateColLabel(c) : c.label)}</span>${c.key === "updated" ? `<span class="col-cfg-fit-hint${tableFit.hideUpdated ? "" : " hidden"}" title="窗口宽度不足，已自动隐藏此列；缩窄或隐藏其他列即可显示">空间不足已隐藏</span>` : ""}</label>
        <div style="display:inline-flex;gap:2px">
          <button class="micro-btn" data-col-move="${idx}:-1" aria-label="上移" ${idx === 0 ? "disabled" : ""}>${ARROW_UP_SVG}</button>
          <button class="micro-btn" data-col-move="${idx}:1" aria-label="下移" ${idx === ex.columns.length - 1 ? "disabled" : ""}>${ARROW_DOWN_SVG}</button>
        </div>
      </div>
    `).join("");
  }

  // --------------------------------------------------------------------------
  // Roxy-style Language & Timezone Catalogs + Searchable Dropdown Picker (v2.4.2)
  // --------------------------------------------------------------------------
  const LANG_CATALOG_RAW = Object.freeze([
    ["zh-CN", "中文 (简体)", "中文 (简体)", "Chinese Simplified China"],
    ["zh-TW", "中文 (繁体 · 台湾)", "繁體中文 (台灣)", "Chinese Traditional Taiwan"],
    ["zh-HK", "中文 (繁体 · 香港)", "繁體中文 (香港)", "Chinese Traditional Hong Kong"],
    ["zh-SG", "中文 (新加坡)", "中文 (新加坡)", "Chinese Simplified Singapore"],
    ["zh-MO", "中文 (澳门)", "繁體中文 (澳門)", "Chinese Traditional Macao"],
    ["en-US", "英语 (美国)", "English (United States)", "English US America"],
    ["en-GB", "英语 (英国)", "English (United Kingdom)", "English UK Britain"],
    ["en-CA", "英语 (加拿大)", "English (Canada)", "English Canada"],
    ["en-AU", "英语 (澳大利亚)", "English (Australia)", "English Australia"],
    ["en-NZ", "英语 (新西兰)", "English (New Zealand)", "English New Zealand"],
    ["en-IN", "英语 (印度)", "English (India)", "English India"],
    ["en-SG", "英语 (新加坡)", "English (Singapore)", "English Singapore"],
    ["en-IE", "英语 (爱尔兰)", "English (Ireland)", "English Ireland"],
    ["en-ZA", "英语 (南非)", "English (South Africa)", "English South Africa"],
    ["en-PH", "英语 (菲律宾)", "English (Philippines)", "English Philippines"],
    ["en-HK", "英语 (香港)", "English (Hong Kong)", "English Hong Kong"],
    ["ja-JP", "日语 (日本)", "日本語", "Japanese Japan"],
    ["ko-KR", "韩语 (韩国)", "한국어", "Korean South Korea"],
    ["fr-FR", "法语 (法国)", "Français (France)", "French France"],
    ["fr-CA", "法语 (加拿大)", "Français (Canada)", "French Canada"],
    ["fr-CH", "法语 (瑞士)", "Français (Suisse)", "French Switzerland"],
    ["fr-BE", "法语 (比利时)", "Français (Belgique)", "French Belgium"],
    ["de-DE", "德语 (德国)", "Deutsch (Deutschland)", "German Germany"],
    ["de-AT", "德语 (奥地利)", "Deutsch (Österreich)", "German Austria"],
    ["de-CH", "德语 (瑞士)", "Deutsch (Schweiz)", "German Switzerland"],
    ["es-ES", "西班牙语 (西班牙)", "Español (España)", "Spanish Spain"],
    ["es-MX", "西班牙语 (墨西哥)", "Español (México)", "Spanish Mexico"],
    ["es-US", "西班牙语 (美国)", "Español (Estados Unidos)", "Spanish US"],
    ["es-AR", "西班牙语 (阿根廷)", "Español (Argentina)", "Spanish Argentina"],
    ["es-CO", "西班牙语 (哥伦比亚)", "Español (Colombia)", "Spanish Colombia"],
    ["es-CL", "西班牙语 (智利)", "Español (Chile)", "Spanish Chile"],
    ["es-PE", "西班牙语 (秘鲁)", "Español (Perú)", "Spanish Peru"],
    ["es-419", "西班牙语 (拉丁美洲)", "Español (Latinoamérica)", "Spanish Latin America"],
    ["pt-BR", "葡萄牙语 (巴西)", "Português (Brasil)", "Portuguese Brazil"],
    ["pt-PT", "葡萄牙语 (葡萄牙)", "Português (Portugal)", "Portuguese Portugal"],
    ["ru-RU", "俄语 (俄罗斯)", "Русский", "Russian Russia"],
    ["uk-UA", "乌克兰语 (乌克兰)", "Українська", "Ukrainian Ukraine"],
    ["it-IT", "意大利语 (意大利)", "Italiano (Italia)", "Italian Italy"],
    ["it-CH", "意大利语 (瑞士)", "Italiano (Svizzera)", "Italian Switzerland"],
    ["nl-NL", "荷兰语 (荷兰)", "Nederlands (Nederland)", "Dutch Netherlands"],
    ["nl-BE", "荷兰语 (比利时)", "Nederlands (België)", "Dutch Belgium"],
    ["pl-PL", "波兰语 (波兰)", "Polski", "Polish Poland"],
    ["tr-TR", "土耳其语 (土耳其)", "Türkçe", "Turkish Turkey"],
    ["ar-SA", "阿拉伯语 (沙特阿拉伯)", "العربية (السعودية)", "Arabic Saudi Arabia"],
    ["ar-AE", "阿拉伯语 (阿联酋)", "العربية (الإمارات)", "Arabic UAE"],
    ["ar-EG", "阿拉伯语 (埃及)", "العربية (مصر)", "Arabic Egypt"],
    ["ar-MA", "阿拉伯语 (摩洛哥)", "العربية (المغرب)", "Arabic Morocco"],
    ["th-TH", "泰语 (泰国)", "ไทย", "Thai Thailand"],
    ["vi-VN", "越南语 (越南)", "Tiếng Việt", "Vietnamese Vietnam"],
    ["id-ID", "印度尼西亚语 (印尼)", "Bahasa Indonesia", "Indonesian Indonesia"],
    ["ms-MY", "马来语 (马来西亚)", "Bahasa Melayu", "Malay Malaysia"],
    ["fil-PH", "菲律宾语 (菲律宾)", "Filipino", "Filipino Tagalog Philippines"],
    ["hi-IN", "印地语 (印度)", "हिन्दी", "Hindi India"],
    ["bn-BD", "孟加拉语 (孟加拉国)", "বাংলা", "Bengali Bangla Bangladesh"],
    ["ta-IN", "泰米尔语 (印度)", "தமிழ்", "Tamil India"],
    ["ur-PK", "乌尔都语 (巴基斯坦)", "اردو", "Urdu Pakistan"],
    ["fa-IR", "波斯语 (伊朗)", "فارسی", "Persian Farsi Iran"],
    ["he-IL", "希伯来语 (以色列)", "עברית", "Hebrew Israel"],
    ["el-GR", "希腊语 (希腊)", "Ελληνικά", "Greek Greece"],
    ["sv-SE", "瑞典语 (瑞典)", "Svenska", "Swedish Sweden"],
    ["nb-NO", "挪威语 (挪威)", "Norsk bokmål", "Norwegian Bokmal Norway"],
    ["da-DK", "丹麦语 (丹麦)", "Dansk", "Danish Denmark"],
    ["fi-FI", "芬兰语 (芬兰)", "Suomi", "Finnish Finland"],
    ["is-IS", "冰岛语 (冰岛)", "Íslenska", "Icelandic Iceland"],
    ["cs-CZ", "捷克语 (捷克)", "Čeština", "Czech Czechia"],
    ["sk-SK", "斯洛伐克语 (斯洛伐克)", "Slovenčina", "Slovak Slovakia"],
    ["hu-HU", "匈牙利语 (匈牙利)", "Magyar", "Hungarian Hungary"],
    ["ro-RO", "罗马尼亚语 (罗马尼亚)", "Română", "Romanian Romania"],
    ["bg-BG", "保加利亚语 (保加利亚)", "Български", "Bulgarian Bulgaria"],
    ["hr-HR", "克罗地亚语 (克罗地亚)", "Hrvatski", "Croatian Croatia"],
    ["sr-RS", "塞尔维亚语 (塞尔维亚)", "Српски", "Serbian Serbia"],
    ["sl-SI", "斯洛文尼亚语 (斯洛文尼亚)", "Slovenščina", "Slovenian Slovenia"],
    ["be-BY", "白俄罗斯语 (白俄罗斯)", "Беларуская", "Belarusian Belarus"],
    ["lt-LT", "立陶宛语 (立陶宛)", "Lietuvių", "Lithuanian Lithuania"],
    ["lv-LV", "拉脱维亚语 (拉脱维亚)", "Latviešu", "Latvian Latvia"],
    ["et-EE", "爱沙尼亚语 (爱沙尼亚)", "Eesti", "Estonian Estonia"],
    ["ca-ES", "加泰罗尼亚语 (西班牙)", "Català", "Catalan Spain"],
    ["eu-ES", "巴斯克语 (西班牙)", "Euskara", "Basque Spain"],
    ["gl-ES", "加利西亚语 (西班牙)", "Galego", "Galician Spain"],
    ["ga-IE", "爱尔兰语 (爱尔兰)", "Gaeilge", "Irish Ireland"],
    ["sq-AL", "阿尔巴尼亚语 (阿尔巴尼亚)", "Shqip", "Albanian Albania"],
    ["kk-KZ", "哈萨克语 (哈萨克斯坦)", "Қазақ тілі", "Kazakh Kazakhstan"],
    ["uz-UZ", "乌兹别克语 (乌兹别克斯坦)", "Oʻzbek", "Uzbek Uzbekistan"],
    ["my-MM", "缅甸语 (缅甸)", "မြန်မာ", "Burmese Myanmar"],
    ["km-KH", "高棉语 (柬埔寨)", "ខ្មែរ", "Khmer Cambodia"],
    ["lo-LA", "老挝语 (老挝)", "ລາວ", "Lao Laos"],
    ["ne-NP", "尼泊尔语 (尼泊尔)", "नेपाली", "Nepali Nepal"],
    ["si-LK", "僧伽罗语 (斯里兰卡)", "සිංහල", "Sinhala Sri Lanka"],
    ["mn-MN", "蒙古语 (蒙古)", "Монгол", "Mongolian Mongolia"],
    ["ka-GE", "格鲁吉亚语 (格鲁吉亚)", "ქართული", "Georgian Georgia"],
    ["hy-AM", "亚美尼亚语 (亚美尼亚)", "Հայերեն", "Armenian Armenia"],
    ["az-AZ", "阿塞拜疆语 (阿塞拜疆)", "Azərbaycan", "Azerbaijani Azerbaijan"],
    ["sw-KE", "斯瓦希里语 (肯尼亚)", "Kiswahili", "Swahili Kenya"],
    ["af-ZA", "南非荷兰语 (南非)", "Afrikaans", "Afrikaans South Africa"],
    ["zu-ZA", "祖鲁语 (南非)", "isiZulu", "Zulu South Africa"],
    ["am-ET", "阿姆哈拉语 (埃塞俄比亚)", "አማርኛ", "Amharic Ethiopia"],
  ]);

  const LANG_CATALOG = Object.freeze(LANG_CATALOG_RAW.map(([code, zh, native, en]) => {
    const primaryLabel = zh === native ? zh : `${zh} - ${native}`;
    return Object.freeze({
      value: code,
      code,
      zh,
      native,
      en,
      primaryLabel,
      subLabel: en,
      codeBadge: code,
      offsetBadge: "",
      curated: true,
      searchText: `${code} ${zh} ${native} ${en}`.toLowerCase(),
    });
  }));
  const LANG_BY_CODE = new Map(LANG_CATALOG.map((it) => [it.code.toLowerCase(), it]));

  function buildLanguageStack(codeRaw) {
    const code = asStr(codeRaw).trim();
    if (!code) return "";
    const parts = code.split("-");
    if (parts.length >= 2) {
      const base = parts[0].toLowerCase();
      if (base && base !== code.toLowerCase()) return `${code},${base}`;
    }
    return code;
  }

  function lookupLanguageEntry(codeRaw) {
    const k = asStr(codeRaw).trim().toLowerCase();
    return k ? (LANG_BY_CODE.get(k) || null) : null;
  }

  function formatLanguageTrigger(codeRaw) {
    const code = asStr(codeRaw).trim();
    const hit = lookupLanguageEntry(code);
    if (hit) {
      return { main: hit.primaryLabel, codeBadge: hit.code, fullLabel: `${hit.primaryLabel} · ${hit.code}` };
    }
    if (!code) return { main: "选择语言…", codeBadge: "", fullLabel: "选择语言" };
    return { main: "自定义语言", codeBadge: code, fullLabel: `自定义语言 · ${code}` };
  }

  function formatLanguageShort(codeRaw) {
    const code = asStr(codeRaw).trim();
    const hit = lookupLanguageEntry(code);
    if (hit) return `${hit.zh} · ${hit.code}`;
    return code || "en-US";
  }

  const TZ_CURATED_RAW = Object.freeze([
    ["Asia/Shanghai", "中国 / 上海", "北京 深圳 广州 杭州 成都 重庆 China Shanghai Beijing CST"],
    ["Asia/Hong_Kong", "中国 / 香港", "China Hong Kong HKT"],
    ["Asia/Taipei", "中国 / 台北", "台湾 高雄 China Taiwan Taipei"],
    ["Asia/Macau", "中国 / 澳门", "China Macau Macao"],
    ["Asia/Urumqi", "中国 / 乌鲁木齐", "新疆 China Urumqi Xinjiang"],
    ["Asia/Tokyo", "日本 / 东京", "大阪 京都 名古屋 Japan Tokyo Osaka JST"],
    ["Asia/Seoul", "韩国 / 首尔", "釜山 South Korea Seoul Busan KST"],
    ["Asia/Singapore", "新加坡", "Singapore SGT"],
    ["America/New_York", "美国 / 纽约", "华盛顿 波士顿 迈阿密 亚特兰大 美东 United States US New York Washington Boston Miami EST EDT Eastern"],
    ["America/Chicago", "美国 / 芝加哥", "达拉斯 休斯顿 奥斯汀 美中 United States US Chicago Dallas Houston CST CDT Central"],
    ["America/Denver", "美国 / 丹佛", "盐湖城 United States US Denver Salt Lake City MST MDT Mountain"],
    ["America/Los_Angeles", "美国 / 洛杉矶", "旧金山 硅谷 西雅图 圣地亚哥 拉斯维加斯 美西 United States US Los Angeles San Francisco Seattle PST PDT Pacific"],
    ["America/Phoenix", "美国 / 菲尼克斯", "凤凰城 亚利桑那 United States US Phoenix Arizona"],
    ["America/Anchorage", "美国 / 安克雷奇", "阿拉斯加 United States US Anchorage Alaska"],
    ["Pacific/Honolulu", "美国 / 檀香山 (夏威夷)", "火奴鲁鲁 United States US Honolulu Hawaii"],
    ["America/Detroit", "美国 / 底特律", "United States US Detroit"],
    ["America/Toronto", "加拿大 / 多伦多", "蒙特利尔 渥太华 Canada Toronto Montreal Ottawa"],
    ["America/Vancouver", "加拿大 / 温哥华", "Canada Vancouver"],
    ["America/Edmonton", "加拿大 / 埃德蒙顿", "卡尔加里 Canada Edmonton Calgary"],
    ["America/Winnipeg", "加拿大 / 温尼伯", "Canada Winnipeg"],
    ["America/Halifax", "加拿大 / 哈利法克斯", "Canada Halifax"],
    ["Europe/London", "英国 / 伦敦", "曼彻斯特 爱丁堡 United Kingdom UK London GMT BST"],
    ["Europe/Dublin", "爱尔兰 / 都柏林", "Ireland Dublin"],
    ["Europe/Paris", "法国 / 巴黎", "里昂 马赛 France Paris CET CEST"],
    ["Europe/Berlin", "德国 / 柏林", "法兰克福 慕尼黑 汉堡 Germany Berlin Frankfurt Munich CET CEST"],
    ["Europe/Amsterdam", "荷兰 / 阿姆斯特丹", "鹿特丹 Netherlands Amsterdam"],
    ["Europe/Brussels", "比利时 / 布鲁塞尔", "Belgium Brussels"],
    ["Europe/Luxembourg", "卢森堡", "Luxembourg"],
    ["Europe/Zurich", "瑞士 / 苏黎世", "日内瓦 Switzerland Zurich Geneva"],
    ["Europe/Vienna", "奥地利 / 维也纳", "Austria Vienna"],
    ["Europe/Madrid", "西班牙 / 马德里", "巴塞罗那 Spain Madrid Barcelona"],
    ["Europe/Lisbon", "葡萄牙 / 里斯本", "波尔图 Portugal Lisbon"],
    ["Europe/Rome", "意大利 / 罗马", "米兰 威尼斯 Italy Rome Milan"],
    ["Europe/Stockholm", "瑞典 / 斯德哥尔摩", "Sweden Stockholm"],
    ["Europe/Oslo", "挪威 / 奥斯陆", "Norway Oslo"],
    ["Europe/Copenhagen", "丹麦 / 哥本哈根", "Denmark Copenhagen"],
    ["Europe/Helsinki", "芬兰 / 赫尔辛基", "Finland Helsinki"],
    ["Atlantic/Reykjavik", "冰岛 / 雷克雅未克", "Iceland Reykjavik"],
    ["Europe/Warsaw", "波兰 / 华沙", "Poland Warsaw"],
    ["Europe/Prague", "捷克 / 布拉格", "Czech Prague"],
    ["Europe/Budapest", "匈牙利 / 布达佩斯", "Hungary Budapest"],
    ["Europe/Bucharest", "罗马尼亚 / 布加勒斯特", "Romania Bucharest"],
    ["Europe/Sofia", "保加利亚 / 索菲亚", "Bulgaria Sofia"],
    ["Europe/Athens", "希腊 / 雅典", "Greece Athens"],
    ["Europe/Istanbul", "土耳其 / 伊斯坦布尔", "安卡拉 Turkey Istanbul"],
    ["Europe/Kyiv", "乌克兰 / 基辅", "Ukraine Kyiv Kiev"],
    ["Europe/Moscow", "俄罗斯 / 莫斯科", "圣彼得堡 Russia Moscow MSK"],
    ["Europe/Minsk", "白俄罗斯 / 明斯克", "Belarus Minsk"],
    ["Europe/Belgrade", "塞尔维亚 / 贝尔格莱德", "Serbia Belgrade"],
    ["Europe/Zagreb", "克罗地亚 / 萨格勒布", "Croatia Zagreb"],
    ["Europe/Bratislava", "斯洛伐克 / 布拉迪斯拉发", "Slovakia Bratislava"],
    ["Europe/Ljubljana", "斯洛文尼亚 / 卢布尔雅那", "Slovenia Ljubljana"],
    ["Europe/Vilnius", "立陶宛 / 维尔纽斯", "Lithuania Vilnius"],
    ["Europe/Riga", "拉脱维亚 / 里加", "Latvia Riga"],
    ["Europe/Tallinn", "爱沙尼亚 / 塔林", "Estonia Tallinn"],
    ["Asia/Novosibirsk", "俄罗斯 / 新西伯利亚", "Russia Novosibirsk"],
    ["Asia/Vladivostok", "俄罗斯 / 海参崴", "符拉迪沃斯托克 Russia Vladivostok"],
    ["Australia/Sydney", "澳大利亚 / 悉尼", "堪培拉 Australia Sydney Canberra AEST AEDT"],
    ["Australia/Melbourne", "澳大利亚 / 墨尔本", "Australia Melbourne"],
    ["Australia/Brisbane", "澳大利亚 / 布里斯班", "Australia Brisbane"],
    ["Australia/Adelaide", "澳大利亚 / 阿德莱德", "Australia Adelaide"],
    ["Australia/Perth", "澳大利亚 / 珀斯", "Australia Perth"],
    ["Pacific/Auckland", "新西兰 / 奥克兰", "惠灵顿 New Zealand Auckland"],
    ["Pacific/Fiji", "斐济 / 苏瓦", "Fiji Suva"],
    ["Pacific/Guam", "关岛", "Guam"],
    ["Asia/Bangkok", "泰国 / 曼谷", "清迈 普吉 Thailand Bangkok"],
    ["Asia/Ho_Chi_Minh", "越南 / 胡志明市", "河内 西贡 Vietnam Ho Chi Minh Hanoi Saigon"],
    ["Asia/Jakarta", "印尼 / 雅加达", "印度尼西亚 Indonesia Jakarta"],
    ["Asia/Makassar", "印尼 / 望加锡", "巴厘岛 Indonesia Makassar Bali"],
    ["Asia/Kuala_Lumpur", "马来西亚 / 吉隆坡", "槟城 Malaysia Kuala Lumpur"],
    ["Asia/Manila", "菲律宾 / 马尼拉", "宿务 Philippines Manila"],
    ["Asia/Yangon", "缅甸 / 仰光", "Myanmar Burma Yangon"],
    ["Asia/Phnom_Penh", "柬埔寨 / 金边", "Cambodia Phnom Penh"],
    ["Asia/Vientiane", "老挝 / 万象", "Laos Vientiane"],
    ["Asia/Ulaanbaatar", "蒙古 / 乌兰巴托", "Mongolia Ulaanbaatar"],
    ["Asia/Kolkata", "印度 / 加尔各答 · 孟买", "新德里 班加罗尔 India Kolkata Calcutta Mumbai Delhi IST"],
    ["Asia/Dhaka", "孟加拉国 / 达卡", "Bangladesh Dhaka"],
    ["Asia/Karachi", "巴基斯坦 / 卡拉奇", "伊斯兰堡 拉合尔 Pakistan Karachi"],
    ["Asia/Kathmandu", "尼泊尔 / 加德满都", "Nepal Kathmandu"],
    ["Asia/Colombo", "斯里兰卡 / 科伦坡", "Sri Lanka Colombo"],
    ["Asia/Almaty", "哈萨克斯坦 / 阿拉木图", "阿斯塔纳 Kazakhstan Almaty"],
    ["Asia/Tashkent", "乌兹别克斯坦 / 塔什干", "Uzbekistan Tashkent"],
    ["Asia/Baku", "阿塞拜疆 / 巴库", "Azerbaijan Baku"],
    ["Asia/Tbilisi", "格鲁吉亚 / 第比利斯", "Georgia Tbilisi"],
    ["Asia/Yerevan", "亚美尼亚 / 埃里温", "Armenia Yerevan"],
    ["Asia/Dubai", "阿联酋 / 迪拜", "阿布扎比 UAE Dubai Abu Dhabi"],
    ["Asia/Riyadh", "沙特 / 利雅得", "吉达 Saudi Arabia Riyadh"],
    ["Asia/Qatar", "卡塔尔 / 多哈", "Qatar Doha"],
    ["Asia/Kuwait", "科威特", "Kuwait"],
    ["Asia/Jerusalem", "以色列 / 耶路撒冷", "特拉维夫 Israel Jerusalem Tel Aviv"],
    ["Asia/Tehran", "伊朗 / 德黑兰", "Iran Tehran"],
    ["Asia/Baghdad", "伊拉克 / 巴格达", "Iraq Baghdad"],
    ["Asia/Amman", "约旦 / 安曼", "Jordan Amman"],
    ["Asia/Beirut", "黎巴嫩 / 贝鲁特", "Lebanon Beirut"],
    ["America/Mexico_City", "墨西哥 / 墨西哥城", "Mexico City"],
    ["America/Tijuana", "墨西哥 / 蒂华纳", "Mexico Tijuana"],
    ["America/Cancun", "墨西哥 / 坎昆", "Mexico Cancun"],
    ["America/Sao_Paulo", "巴西 / 圣保罗", "里约热内卢 Brazil Sao Paulo Rio"],
    ["America/Argentina/Buenos_Aires", "阿根廷 / 布宜诺斯艾利斯", "Argentina Buenos Aires"],
    ["America/Bogota", "哥伦比亚 / 波哥大", "Colombia Bogota"],
    ["America/Lima", "秘鲁 / 利马", "Peru Lima"],
    ["America/Santiago", "智利 / 圣地亚哥", "Chile Santiago"],
    ["America/Caracas", "委内瑞拉 / 加拉加斯", "Venezuela Caracas"],
    ["America/Panama", "巴拿马", "Panama"],
    ["America/Costa_Rica", "哥斯达黎加", "Costa Rica"],
    ["America/Guayaquil", "厄瓜多尔 / 瓜亚基尔", "基多 Ecuador Guayaquil"],
    ["America/Montevideo", "乌拉圭 / 蒙得维的亚", "Uruguay Montevideo"],
    ["America/Havana", "古巴 / 哈瓦那", "Cuba Havana"],
    ["Africa/Cairo", "埃及 / 开罗", "Egypt Cairo"],
    ["Africa/Johannesburg", "南非 / 约翰内斯堡", "开普敦 South Africa Johannesburg Cape Town"],
    ["Africa/Lagos", "尼日利亚 / 拉各斯", "Nigeria Lagos"],
    ["Africa/Nairobi", "肯尼亚 / 内罗毕", "Kenya Nairobi"],
    ["Africa/Casablanca", "摩洛哥 / 卡萨布兰卡", "Morocco Casablanca"],
    ["Africa/Algiers", "阿尔及利亚 / 阿尔及尔", "Algeria Algiers"],
    ["Africa/Tunis", "突尼斯", "Tunisia Tunis"],
    ["Africa/Accra", "加纳 / 阿克拉", "Ghana Accra"],
    ["Africa/Addis_Ababa", "埃塞俄比亚 / 亚的斯亚贝巴", "Ethiopia Addis Ababa"],
    ["UTC", "协调世界时", "格林威治标准时间 UTC GMT Coordinated Universal Time"],
  ]);

  const TZ_REGION_ZH = Object.freeze(Object.assign(Object.create(null), {
    Africa: "非洲",
    America: "美洲",
    Antarctica: "南极洲",
    Arctic: "北极",
    Asia: "亚洲",
    Atlantic: "大西洋",
    Australia: "大洋洲",
    Europe: "欧洲",
    Indian: "印度洋",
    Pacific: "太平洋",
    Etc: "通用",
  }));

  function computeTzOffsetInfo(tz, refDate = new Date()) {
    try {
      const fmt = new Intl.DateTimeFormat("en-US", {
        timeZone: tz,
        timeZoneName: "longOffset",
        year: "numeric",
      });
      const parts = fmt.formatToParts(refDate);
      const raw = parts.find((p) => p.type === "timeZoneName")?.value || "";
      if (raw === "GMT" || raw === "UTC") {
        return { offsetStr: "UTC+00:00", offsetMin: 0, aliases: "utc utc+0 utc-0 utc+00:00 gmt gmt+0 +0 +00:00" };
      }
      const m = /^GMT([+-])(\d{1,2})(?::?(\d{2}))?$/.exec(raw);
      if (m) {
        const sign = m[1];
        const hNum = Number(m[2]);
        const mNum = Number(m[3] || 0);
        const hh = String(hNum).padStart(2, "0");
        const mm = String(mNum).padStart(2, "0");
        const offsetStr = `UTC${sign}${hh}:${mm}`;
        const offsetMin = (sign === "-" ? -1 : 1) * (hNum * 60 + mNum);
        const shortH = mNum === 0 ? `${sign}${hNum}` : `${sign}${hNum}:${mm}`;
        const padH = `${sign}${hh}:${mm}`;
        const aliases = `utc${shortH} gmt${shortH} utc${padH} gmt${padH} ${shortH} ${padH}`;
        return { offsetStr, offsetMin, aliases };
      }
    } catch {}
    return { offsetStr: "", offsetMin: 9999, aliases: "" };
  }

  let tzCatalogCache = null;
  let tzByIdCache = null;

  function buildDynamicTzLabel(id) {
    const segs = asStr(id).split("/");
    if (segs.length >= 2) {
      const reg = TZ_REGION_ZH[segs[0]] || segs[0];
      const city = segs.slice(1).join(" / ").replace(/_/g, " ");
      return `${reg} / ${city}`;
    }
    return asStr(id).replace(/_/g, " ");
  }

  function getTimezoneCatalog() {
    if (tzCatalogCache) return tzCatalogCache;
    const refDate = new Date();
    const seen = new Set();
    const curatedItems = [];
    for (const [id, zh, en] of TZ_CURATED_RAW) {
      const key = id.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      const off = computeTzOffsetInfo(id, refDate);
      curatedItems.push(Object.freeze({
        value: id,
        id,
        zh,
        en,
        primaryLabel: zh,
        subLabel: "",
        codeBadge: id,
        offsetBadge: off.offsetStr,
        offsetStr: off.offsetStr,
        offsetMin: off.offsetMin,
        curated: true,
        searchText: `${id} ${zh} ${en} ${off.offsetStr} ${off.aliases}`.toLowerCase(),
      }));
    }
    const extraItems = [];
    let dynamicZones = [];
    try {
      if (typeof Intl !== "undefined" && typeof Intl.supportedValuesOf === "function") {
        dynamicZones = Intl.supportedValuesOf("timeZone");
      }
    } catch {}
    for (const rawId of dynamicZones) {
      const id = asStr(rawId).trim();
      if (!id) continue;
      const key = id.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      const zh = buildDynamicTzLabel(id);
      const off = computeTzOffsetInfo(id, refDate);
      extraItems.push(Object.freeze({
        value: id,
        id,
        zh,
        en: id.replace(/[/_]/g, " "),
        primaryLabel: zh,
        subLabel: "",
        codeBadge: id,
        offsetBadge: off.offsetStr,
        offsetStr: off.offsetStr,
        offsetMin: off.offsetMin,
        curated: false,
        searchText: `${id} ${zh} ${id.replace(/[/_]/g, " ")} ${off.offsetStr} ${off.aliases}`.toLowerCase(),
      }));
    }
    extraItems.sort((a, b) => (a.offsetMin - b.offsetMin) || a.id.localeCompare(b.id));
    tzCatalogCache = Object.freeze([...curatedItems, ...extraItems]);
    tzByIdCache = new Map(tzCatalogCache.map((it) => [it.id.toLowerCase(), it]));
    return tzCatalogCache;
  }

  function lookupTimezoneEntry(tzRaw) {
    const k = asStr(tzRaw).trim().toLowerCase();
    if (!k) return null;
    if (!tzByIdCache) getTimezoneCatalog();
    return tzByIdCache.get(k) || null;
  }

  function formatTimezoneTrigger(tzRaw) {
    const tz = asStr(tzRaw).trim();
    const hit = lookupTimezoneEntry(tz);
    if (hit) {
      const meta = hit.offsetStr ? `${hit.id} (${hit.offsetStr})` : hit.id;
      return { main: hit.zh, codeBadge: meta, fullLabel: `${hit.zh} · ${meta}` };
    }
    if (!tz) return { main: "选择时区…", codeBadge: "", fullLabel: "选择时区" };
    const off = computeTzOffsetInfo(tz);
    const meta = off.offsetStr ? `${tz} (${off.offsetStr})` : tz;
    return { main: "自定义时区", codeBadge: meta, fullLabel: `自定义时区 · ${meta}` };
  }

  function formatTimezoneShort(tzRaw) {
    const tz = asStr(tzRaw).trim();
    const hit = lookupTimezoneEntry(tz);
    if (hit) return `${hit.zh} · ${hit.id}`;
    return tz || "America/New_York";
  }

  function filterSearchPickerOptions(options, rawQuery) {
    const trimmed = asStr(rawQuery).trim();
    if (!trimmed) return options.slice();
    const qLow = trimmed.toLowerCase();
    const tokens = qLow.split(/\s+/).filter(Boolean);
    const scored = [];
    let exactMatch = false;
    for (let i = 0; i < options.length; i++) {
      const opt = options[i];
      const hay = opt.searchText || `${opt.value} ${opt.primaryLabel}`.toLowerCase();
      let ok = true;
      for (let t = 0; t < tokens.length; t++) {
        if (!hay.includes(tokens[t])) { ok = false; break; }
      }
      if (!ok) continue;
      const valLow = opt.value.toLowerCase();
      if (valLow === qLow) exactMatch = true;
      let rank = 4;
      if (valLow === qLow) rank = 0;
      else if (valLow.startsWith(qLow)) rank = 1;
      else if (asStr(opt.primaryLabel).toLowerCase().startsWith(qLow)) rank = 2;
      else if (opt.curated) rank = 3;
      scored.push({ opt, rank, idx: i });
    }
    scored.sort((a, b) => (a.rank - b.rank) || (a.idx - b.idx));
    const out = scored.map((x) => x.opt);
    if (!exactMatch) {
      out.push({
        value: trimmed,
        isCustom: true,
        primaryLabel: `使用自定义值: "${trimmed}"`,
        subLabel: "",
        codeBadge: "自定义",
        offsetBadge: "",
      });
    }
    return out;
  }

  const searchPickerState = {
    activeKey: "",
    trigger: null,
    options: [],
    rendered: [],
    activeIdx: -1,
    selectedValue: "",
    onSelect: null,
    flipped: false,
  };

  function resetSearchPickerState() {
    if (searchPickerState.trigger) {
      searchPickerState.trigger.setAttribute("aria-expanded", "false");
      searchPickerState.trigger.classList.remove("is-open");
    }
    const inp = $("#sp-search-input");
    if (inp) {
      inp.value = "";
      inp.removeAttribute("aria-activedescendant");
    }
    searchPickerState.activeKey = "";
    searchPickerState.trigger = null;
    searchPickerState.options = [];
    searchPickerState.rendered = [];
    searchPickerState.activeIdx = -1;
    searchPickerState.selectedValue = "";
    searchPickerState.onSelect = null;
    searchPickerState.flipped = false;
  }

  function closeSearchPicker({ restoreFocus = false } = {}) {
    const pop = $("#pop-searchable-select");
    const prevTrigger = searchPickerState.trigger;
    if (pop) pop.classList.remove("open");
    if (prevTrigger && state.popTrigger === prevTrigger) state.popTrigger = null;
    if (prevTrigger && state.menuReturnFocus === prevTrigger) {
      state.menuReturnFocus = null;
      state.menuReturnKey = null;
    }
    resetSearchPickerState();
    if (restoreFocus && prevTrigger && prevTrigger.isConnected !== false) {
      try { prevTrigger.focus({ preventScroll: true }); } catch {}
    }
  }

  function positionSearchPicker(pop, trigger) {
    if (!pop || !trigger) return;
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 800;
    const a = typeof trigger.getBoundingClientRect === "function"
      ? trigger.getBoundingClientRect()
      : { left: 0, right: 320, top: 0, bottom: 32, width: 320, height: 32 };
    const width = Math.round(Math.min(vw - 16, Math.max(320, a.width || 320)));
    pop.style.width = `${width}px`;
    const listEl = $("#sp-option-list");
    const spaceBelow = Math.max(0, vh - a.bottom - 12);
    const spaceAbove = Math.max(0, a.top - 12);
    const searchChromeH = 48;
    const flipUp = spaceBelow < 280 && spaceAbove > spaceBelow;
    searchPickerState.flipped = flipUp;
    const availH = flipUp ? spaceAbove : spaceBelow;
    const listMaxH = Math.max(120, Math.min(260, Math.floor(availH - searchChromeH)));
    if (listEl) listEl.style.maxHeight = `${listMaxH}px`;

    pop.style.left = "0px";
    pop.style.top = "0px";
    pop.classList.add("open");
    const rect = typeof pop.getBoundingClientRect === "function" ? pop.getBoundingClientRect() : { width, height: 300 };
    const popW = pop.offsetWidth || rect.width || width;
    const popH = pop.offsetHeight || rect.height || Math.min(310, listMaxH + searchChromeH);
    const x = Math.max(8, Math.min(vw - popW - 8, a.left));
    let y = flipUp ? (a.top - popH - 4) : (a.bottom + 4);
    y = Math.max(8, Math.min(vh - popH - 8, y));
    pop.style.left = `${Math.round(x)}px`;
    pop.style.top = `${Math.round(y)}px`;
    pop.style.setProperty?.("--menu-origin", `${flipUp ? "bottom" : "top"} left`);
  }

  function updateSearchPickerActiveDom(scrollIntoView = true) {
    const listEl = $("#sp-option-list");
    const inp = $("#sp-search-input");
    if (!listEl) return;
    const nodes = $$(".sp-opt", listEl);
    nodes.forEach((n, idx) => n.classList.toggle("is-active", idx === searchPickerState.activeIdx));
    const activeNode = nodes[searchPickerState.activeIdx] || null;
    if (inp) {
      if (activeNode && activeNode.id) inp.setAttribute("aria-activedescendant", activeNode.id);
      else inp.removeAttribute("aria-activedescendant");
    }
    if (scrollIntoView && activeNode) activeNode.scrollIntoView?.({ block: "nearest" });
  }

  function renderSearchPickerList(scrollSelected = false) {
    const listEl = $("#sp-option-list");
    const inp = $("#sp-search-input");
    if (!listEl) return;
    const query = inp ? inp.value : "";
    const items = filterSearchPickerOptions(searchPickerState.options, query);
    searchPickerState.rendered = items;
    const selLow = asStr(searchPickerState.selectedValue).trim().toLowerCase();

    if (!items.length) {
      searchPickerState.activeIdx = -1;
      listEl.textContent = "";
      const empty = document.createElement("div");
      empty.className = "sp-empty";
      empty.textContent = "无匹配项";
      listEl.appendChild(empty);
      if (inp) inp.removeAttribute("aria-activedescendant");
      return;
    }

    let selIdx = -1;
    for (let i = 0; i < items.length; i++) {
      if (!items[i].isCustom && items[i].value.toLowerCase() === selLow) {
        selIdx = i;
        break;
      }
    }
    searchPickerState.activeIdx = (!asStr(query).trim() && selIdx >= 0) ? selIdx : 0;

    listEl.textContent = "";
    const frag = typeof document.createDocumentFragment === "function" ? document.createDocumentFragment() : listEl;
    for (let i = 0; i < items.length; i++) {
      const opt = items[i];
      const isSelected = !opt.isCustom && opt.value.toLowerCase() === selLow;
      const isActive = i === searchPickerState.activeIdx;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.tabIndex = -1;
      btn.className = "sp-opt" + (opt.isCustom ? " sp-opt-custom" : "") + (isSelected ? " is-selected" : "") + (isActive ? " is-active" : "");
      btn.setAttribute("role", "option");
      btn.setAttribute("aria-selected", isSelected ? "true" : "false");
      btn.dataset.spIdx = String(i);
      btn.dataset.spVal = opt.value;
      if (opt.isCustom) btn.dataset.spCustom = "1";
      btn.id = `sp-opt-${i}`;

      const main = document.createElement("span");
      main.className = "sp-opt-main";
      const title = document.createElement("span");
      title.className = "sp-opt-title";
      title.textContent = opt.primaryLabel;
      main.appendChild(title);
      if (opt.subLabel) {
        const sub = document.createElement("span");
        sub.className = "sp-opt-sub";
        sub.textContent = opt.subLabel;
        main.appendChild(sub);
      }
      btn.appendChild(main);

      const right = document.createElement("span");
      right.className = "sp-opt-right";
      if (opt.codeBadge) {
        const code = document.createElement("span");
        code.className = "sp-opt-code mono";
        code.textContent = opt.codeBadge;
        right.appendChild(code);
      }
      if (opt.offsetBadge) {
        const off = document.createElement("span");
        off.className = "sp-opt-offset mono";
        off.textContent = opt.offsetBadge;
        right.appendChild(off);
      }
      if (isSelected) {
        const chk = document.createElement("span");
        chk.className = "sp-opt-check";
        chk.setAttribute("aria-hidden", "true");
        chk.innerHTML = CHECK_SM_SVG;
        right.appendChild(chk);
      }
      btn.appendChild(right);
      frag.appendChild(btn);
    }
    if (frag !== listEl) listEl.appendChild(frag);

    if (inp && searchPickerState.activeIdx >= 0) {
      inp.setAttribute("aria-activedescendant", `sp-opt-${searchPickerState.activeIdx}`);
    }
    if (scrollSelected && searchPickerState.activeIdx >= 0) {
      const target = $$(".sp-opt", listEl)[searchPickerState.activeIdx];
      target?.scrollIntoView?.({ block: "center" });
    }
    if (searchPickerState.flipped && searchPickerState.trigger) {
      const pop = $("#pop-searchable-select");
      if (pop && pop.classList.contains("open")) positionSearchPicker(pop, searchPickerState.trigger);
    }
  }

  function selectSearchPickerItem(idx) {
    const item = searchPickerState.rendered[idx] || searchPickerState.rendered[0];
    if (!item) return;
    const cb = searchPickerState.onSelect;
    const val = item.value;
    closeSearchPicker({ restoreFocus: true });
    if (typeof cb === "function") cb(val, item);
  }

  function openSearchPicker({ key, trigger, options, selectedValue, placeholder, onSelect }) {
    const pop = $("#pop-searchable-select");
    const inp = $("#sp-search-input");
    if (!pop || !trigger || trigger.disabled) return;
    if (typeof getComputedStyle === "function" ? !isShown(trigger) : Boolean(trigger.closest?.(".hidden"))) return;
    if (searchPickerState.activeKey === key && pop.classList.contains("open")) {
      closeSearchPicker({ restoreFocus: true });
      return;
    }
    if ($(".rx-menu.open, .popover.open")) closeAllMenus();

    searchPickerState.activeKey = key;
    searchPickerState.trigger = trigger;
    searchPickerState.options = options || [];
    searchPickerState.selectedValue = asStr(selectedValue).trim();
    searchPickerState.onSelect = onSelect;
    searchPickerState.flipped = false;

    trigger.setAttribute("aria-expanded", "true");
    trigger.classList.add("is-open");
    state.popTrigger = trigger;
    state.menuReturnFocus = trigger;
    state.menuReturnKey = "";

    if (inp) {
      inp.value = "";
      if (placeholder) inp.placeholder = placeholder;
    }
    renderSearchPickerList(false);
    positionSearchPicker(pop, trigger);
    const listEl = $("#sp-option-list");
    if (listEl && searchPickerState.activeIdx >= 0) {
      const activeNode = $$(".sp-opt", listEl)[searchPickerState.activeIdx];
      activeNode?.scrollIntoView?.({ block: "center" });
    }
    if (inp) {
      try { inp.focus({ preventScroll: true }); } catch {}
    }
  }

  function syncLanguagePickerLabel() {
    const val = $("#f-language")?.value || "";
    const fmt = formatLanguageTrigger(val);
    const lbl = $("#f-lang-picker-label");
    const code = $("#f-lang-picker-code");
    const btn = $("#f-lang-picker-btn");
    if (lbl) lbl.textContent = fmt.main;
    if (code) code.textContent = fmt.codeBadge;
    if (btn) btn.title = fmt.fullLabel;
  }

  function syncTimezonePickerLabel() {
    const val = $("#f-timezone")?.value || "";
    const fmt = formatTimezoneTrigger(val);
    const lbl = $("#f-tz-picker-label");
    const code = $("#f-tz-picker-code");
    const btn = $("#f-tz-picker-btn");
    if (lbl) lbl.textContent = fmt.main;
    if (code) code.textContent = fmt.codeBadge;
    if (btn) btn.title = fmt.fullLabel;
  }

  function syncSpoofModeUI() {
    const langMode = $("#f-lang-mode")?.value || "automatic";
    const isLangManual = langMode === "manual";
    $$("#f-lang-radios .seg-radio").forEach((b) => {
      const on = b.dataset.langMode === langMode;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    const langHint = $("#f-lang-mode-hint");
    if (langHint) {
      langHint.textContent = "启动时自动根据代理 IP 匹配网站首选语言与语言栈（无代理时跟随本机语言）。";
      langHint.classList.toggle("hidden", isLangManual);
    }
    $("#f-lang-manual-wrap")?.classList.toggle("hidden", !isLangManual);
    syncLanguagePickerLabel();
    if (!isLangManual && searchPickerState.activeKey === "language") {
      closeSearchPicker({ restoreFocus: false });
    }

    const tzMode = $("#f-tz-mode")?.value || "automatic";
    const isTzManual = tzMode === "manual";
    $$("#f-tz-radios .seg-radio").forEach((b) => {
      const on = b.dataset.tzMode === tzMode;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
    });
    const tzHint = $("#f-tz-mode-hint");
    if (tzHint) {
      tzHint.textContent = tzMode === "off"
        ? "关闭时区伪装，使用本机系统真实时区。"
        : "启动时自动根据代理 IP 匹配对应 IANA 时区。";
      tzHint.classList.toggle("hidden", isTzManual);
    }
    $("#f-tz-manual-wrap")?.classList.toggle("hidden", !isTzManual);
    syncTimezonePickerLabel();
    if (!isTzManual && searchPickerState.activeKey === "timezone") {
      closeSearchPicker({ restoreFocus: false });
    }
  }

  function applyEditorProxyGeoSync() {
    const g = state.lastProxyGeo; if (!g) return;
    $("#f-tz-mode").value = "manual"; $("#f-timezone").value = g.timezone;
    $("#f-geo-mode").value = "manual"; $("#f-geo-lat").value = g.latitude; $("#f-geo-lng").value = g.longitude;
    $("#f-webrtc-mode").value = "manual"; $("#f-webrtc-ip").value = g.ip;
    $("#f-lang-mode").value = "manual"; $("#f-language").value = g.language; $("#f-languages").value = g.languages;
    state.edGeoSyncedKey = state.lastProxyGeoKey; // these values belong to this exit: keep them on save
    syncWebrtcIpField();
    syncSpoofModeUI();
    hintEditorTimezone();
    renderFingerprintOverview();
    toast(`已按代理出口 (${g.ip} · ${g.timezone}) 同步时区/定位/WebRTC/语言`);
  }

  function bindSpoofPickerEvents() {
    $$("#drawer-editor .d-tab").forEach((b) => {
      b.onclick = () => {
        closeSearchPicker({ restoreFocus: false });
        $$("#drawer-editor .d-tab").forEach((x) => x.classList.toggle("active", x === b));
        $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === b.dataset.ftab));
      };
    });
    $("#drawer-editor .editor-left")?.addEventListener("scroll", () => {
      if ($("#pop-searchable-select")?.classList.contains("open")) closeSearchPicker({ restoreFocus: false });
    }, { passive: true });

    const handleLangModeChanged = () => {
      syncSpoofModeUI();
      renderFingerprintOverview();
    };
    const handleTzModeChanged = () => {
      syncSpoofModeUI();
      hintEditorTimezone();
      renderFingerprintOverview();
    };
    $("#f-lang-mode")?.addEventListener("change", handleLangModeChanged);
    $("#f-tz-mode")?.addEventListener("change", handleTzModeChanged);
    $("#f-lang-radios")?.addEventListener("click", (e) => {
      const b = e.target.closest("[data-lang-mode]"); if (!b) return;
      if ($("#f-lang-mode")) $("#f-lang-mode").value = b.dataset.langMode;
      handleLangModeChanged();
    });
    $("#f-tz-radios")?.addEventListener("click", (e) => {
      const b = e.target.closest("[data-tz-mode]"); if (!b) return;
      if ($("#f-tz-mode")) $("#f-tz-mode").value = b.dataset.tzMode;
      handleTzModeChanged();
    });
    const openLangPicker = () => {
      if ($("#f-lang-mode")?.value !== "manual") return;
      openSearchPicker({
        key: "language",
        trigger: $("#f-lang-picker-btn"),
        options: LANG_CATALOG,
        selectedValue: $("#f-language")?.value || "",
        placeholder: "搜索中文名、英文名或语言代码（如 zh-CN / 英语）…",
        onSelect: (val) => {
          const langEl = $("#f-language");
          const langsEl = $("#f-languages");
          if (langEl) langEl.value = val;
          if (langsEl) langsEl.value = buildLanguageStack(val);
          syncLanguagePickerLabel();
          renderFingerprintOverview();
        },
      });
    };
    const openTzPicker = () => {
      if ($("#f-tz-mode")?.value !== "manual") return;
      openSearchPicker({
        key: "timezone",
        trigger: $("#f-tz-picker-btn"),
        options: getTimezoneCatalog(),
        selectedValue: $("#f-timezone")?.value || "",
        placeholder: "搜索国家/城市、IANA 时区或 UTC 偏移（如 纽约 / UTC+8）…",
        onSelect: (val) => {
          const tzEl = $("#f-timezone");
          if (tzEl) {
            tzEl.value = val;
            clearFieldError(tzEl);
          }
          syncTimezonePickerLabel();
          hintEditorTimezone();
          renderFingerprintOverview();
        },
      });
    };
    $("#f-lang-picker-btn")?.addEventListener("click", openLangPicker);
    $("#f-lang-picker-btn")?.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); openLangPicker(); }
    });
    $("#f-tz-picker-btn")?.addEventListener("click", openTzPicker);
    $("#f-tz-picker-btn")?.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); openTzPicker(); }
    });
    $("#f-language")?.addEventListener("input", () => { syncLanguagePickerLabel(); renderFingerprintOverview(); });
    $("#f-language")?.addEventListener("change", () => { syncLanguagePickerLabel(); renderFingerprintOverview(); });
    $("#f-timezone")?.addEventListener("input", () => { syncTimezonePickerLabel(); hintEditorTimezone(); renderFingerprintOverview(); });

    $("#sp-search-input")?.addEventListener("input", () => {
      renderSearchPickerList(false);
    });
    $("#sp-search-input")?.addEventListener("keydown", (e) => {
      if (e.isComposing) return;
      const total = searchPickerState.rendered.length;
      if (e.key === "Escape" || e.key === "Tab") {
        e.preventDefault();
        e.stopPropagation();
        closeSearchPicker({ restoreFocus: true });
      } else if (e.key === "ArrowDown" && total) {
        e.preventDefault();
        searchPickerState.activeIdx = (searchPickerState.activeIdx + 1) % total;
        updateSearchPickerActiveDom(true);
      } else if (e.key === "ArrowUp" && total) {
        e.preventDefault();
        searchPickerState.activeIdx = (searchPickerState.activeIdx - 1 + total) % total;
        updateSearchPickerActiveDom(true);
      } else if (e.key === "Home" && total) {
        e.preventDefault();
        searchPickerState.activeIdx = 0;
        updateSearchPickerActiveDom(true);
      } else if (e.key === "End" && total) {
        e.preventDefault();
        searchPickerState.activeIdx = total - 1;
        updateSearchPickerActiveDom(true);
      } else if (e.key === "Enter") {
        e.preventDefault();
        if (total) selectSearchPickerItem(searchPickerState.activeIdx >= 0 ? searchPickerState.activeIdx : 0);
      }
    });
    let spPtrX = -1, spPtrY = -1;
    $("#sp-option-list")?.addEventListener("mousedown", (e) => {
      if (e.target.closest?.(".sp-opt")) e.preventDefault();
    });
    $("#sp-option-list")?.addEventListener("click", (e) => {
      const btn = e.target.closest?.(".sp-opt");
      if (!btn) return;
      const idx = Number(btn.dataset.spIdx);
      if (Number.isInteger(idx)) selectSearchPickerItem(idx);
    });
    $("#sp-option-list")?.addEventListener("pointermove", (e) => {
      if (e.clientX === spPtrX && e.clientY === spPtrY) return;
      spPtrX = e.clientX; spPtrY = e.clientY;
      const btn = e.target.closest?.(".sp-opt");
      if (!btn) return;
      const idx = Number(btn.dataset.spIdx);
      if (!Number.isInteger(idx) || idx === searchPickerState.activeIdx) return;
      searchPickerState.activeIdx = idx;
      updateSearchPickerActiveDom(false);
    });
  }

  // --------------------------------------------------------------------------
  // Full Dual-Pane Editor (Hardened with Initial Snapshot, Retina & Prefs Preservation)
  // --------------------------------------------------------------------------
  function updateFirefoxProxyWarning() {
    const warn = $("#ff-socks-warn");
    if (!warn) return;
    const show = calcFirefoxProxyRoutesLocalSocks(
      $("#f-browser-product")?.value,
      $("#f-px-scheme")?.value,
      $("#f-px-tunnel")?.checked !== false,
      $("#f-px-user")?.value,
      $("#f-px-pass")?.value
    );
    warn.classList.toggle("hidden", !show);
  }

  function syncKernelSelectionForBrowser() {
    const kSel = $("#f-kernel");
    if (!kSel) return;
    const bp = asLow($("#f-browser-product")?.value, "chrome");
    const wantEngine = bp === "firefox" ? "junglefox" : "chroma";
    Array.from(kSel.options).forEach((opt) => {
      if (!opt.value) {
        opt.disabled = false;
        return;
      }
      const k = state.kernels.find((x) => x.id === opt.value);
      opt.disabled = Boolean(k && asLow(k.engine, "chroma") !== wantEngine);
    });
    const curKid = kSel.value || "";
    if (curKid) {
      const k = state.kernels.find((x) => x.id === curKid);
      if (k && asLow(k.engine, "chroma") !== wantEngine) {
        kSel.value = "";
      }
    }
  }

  function syncEditorSegRadios() {
    const bp = $("#f-browser-product").value, os = $("#f-os").value;
    $$("#f-browser-radios .seg-radio").forEach((b) => b.classList.toggle("active", b.dataset.bp === bp));
    $$("#f-os-radios .seg-radio").forEach((b) => b.classList.toggle("active", b.dataset.os === os));
    updateFirefoxProxyWarning();
  }

  // Every form value of #drawer-editor in one string: compared with the copy taken when the editor
  // opened to decide whether a backdrop click would throw edits away.
  function editorFormSignature() {
    return $$("#drawer-editor input, #drawer-editor select, #drawer-editor textarea")
      .filter((el) => el.type !== "file" && el.dataset?.noDirty !== "1")
      .map((el) => (el.type === "checkbox" || el.type === "radio" ? (el.checked ? "1" : "0") : el.value))
      .join("\u0001");
  }

  // 设备内存: Chromium's navigator.deviceMemory buckets. A stored value outside them (an old
  // profile) is shown as its own option, never changed silently.
  const MEM_BUCKETS = Object.freeze(["0.25", "0.5", "1", "2", "4", "8", "16", "32"]);
  function setEditorMem(v) {
    const sel = $("#f-mem");
    if (!sel) return;
    $$("option[data-custom]", sel).forEach((o) => o.remove());
    const n = Number(v);
    if (v === null || v === undefined || v === "" || !Number.isFinite(n) || n <= 0) {
      sel.value = "";
      return;
    }
    const key = String(n);
    if (!MEM_BUCKETS.includes(key)) {
      const o = document.createElement("option");
      o.value = key;
      o.dataset.custom = "1";
      o.textContent = `${key} GB（非标准档位）`;
      sel.appendChild(o);
    }
    sel.value = key;
  }

  function snapshotEditorInitial() {
    state.editingInitial = {
      scrW: Number($("#f-scr-w").value) || 0,
      scrH: Number($("#f-scr-h").value) || 0,
      hw: Number($("#f-hw").value) || 0,
      mem: Number($("#f-mem").value) || 0,
      touch: Number($("#f-touch").value) || 0,
      ua: $("#f-ua").value.trim(),
      platform: $("#f-platform").value.trim(),
    };
  }

  // WebRTC 公网 IP is only meaningful (and only saved) in Manual mode. In any other mode the field is
  // disabled and emptied, so an IP pinned for an old proxy exit cannot linger and leak.
  function syncWebrtcIpField() {
    const manual = $("#f-webrtc-mode").value === "manual";
    const ip = $("#f-webrtc-ip");
    if (!ip) return;
    if (!manual) ip.value = "";
    ip.disabled = !manual;
    ip.placeholder = manual ? "例如 203.0.113.8" : "自动模式按代理出口检测";
  }

  // The UA the editor wrote itself (generated or loaded). Only a value that differs from it is a manual
  // edit: focusing or retyping the same UA must not pin it across an OS / browser switch.
  function setEditorUa(ua) {
    const v = asStr(ua);
    $("#f-ua").value = v;
    state.edUaBase = v.trim();
    state.editingUaDirty = false;
  }

  function uaOsFamily(ua) {
    if (/Android/i.test(ua)) return "android";
    if (/iPhone|iPad|iPod/i.test(ua)) return "ios";
    if (/Windows/i.test(ua)) return "windows";
    if (/Macintosh|Mac OS X/i.test(ua)) return "macos";
    if (/X11|Linux/i.test(ua)) return "linux";
    return "";
  }
  function uaBrowserProduct(ua) {
    if (/Firefox\/|FxiOS\//.test(ua)) return "firefox";
    if (/Edg(e|A|iOS)?\//.test(ua)) return "edge";
    if (/Chrome\/|CriOS\//.test(ua)) return "chrome";
    if (/Version\/[\d.]+.*Safari\//.test(ua)) return "safari";
    return "";
  }
  // Mismatches between the UA string and the selected OS / browser, as user-facing notes.
  function uaConsistencyWarnings(ua, os, bp) {
    const s = asStr(ua).trim();
    if (!s) return [];
    const out = [];
    const uaOs = uaOsFamily(s), uaBp = uaBrowserProduct(s);
    if (uaOs !== os) out.push(`UA 系统（${uaOs ? osName(uaOs) : "未识别"}）与所选 ${osName(os)} 不一致`);
    if (uaBp !== bp) out.push(`UA 浏览器（${uaBp ? browserName(uaBp) : "未识别"}）与所选 ${browserName(bp)} 不一致`);
    return out;
  }

  function renderFingerprintOverview() {
    const fp = state.editingFp || {};
    const bp = $("#f-browser-product").value, os = $("#f-os").value;
    const sc = $("#f-px-scheme").value, h = $("#f-px-host").value.trim(), pt = $("#f-px-port").value;
    const pxCheck = validateProxyFields(sc, h, pt);
    const pxOverviewTxt = sc === "none"
      ? "Direct 直连"
      : pxCheck.ok
        ? `${sc.toUpperCase()} ${pxCheck.host}:${pxCheck.port}`
        : `${sc.toUpperCase()} 配置不完整`;
    const langMode = $("#f-lang-mode")?.value || "automatic";
    const langVal = $("#f-language")?.value.trim() || asStr(fp.language, "en-US");
    const langOverviewTxt = langMode === "automatic" ? "基于 IP 匹配" : formatLanguageShort(langVal);
    const tzMode = $("#f-tz-mode")?.value || "automatic";
    const tzVal = $("#f-timezone")?.value.trim() || asStr(fp.timezone, "America/New_York");
    const tzOverviewTxt = tzMode === "automatic"
      ? "基于 IP 匹配"
      : tzMode === "off"
        ? "关闭（本机时区）"
        : formatTimezoneShort(tzVal);
    const rows = [
      ["浏览器内核", `${browserName(bp)} ${asStr(fp.browser?.major)} (${bp === "firefox" ? "Junglefox" : "Chroma"})`],
      ["操作系统", `${osName(os)} · ${$("#f-platform").value || asStr(fp.os?.platform, "-")}`],
      ["代理通道", pxOverviewTxt],
      ["语言", langOverviewTxt],
      ["时区", tzOverviewTxt],
      ["屏幕分辨率", `${$("#f-scr-w").value} × ${$("#f-scr-h").value}`],
      // 跟随指纹 ("") saves the fingerprint's own value; none at all = the API is not exposed.
      ["CPU / 内存", `${$("#f-hw").value} 核 / ${(() => {
        const m = $("#f-mem").value || asStr(fp.deviceMemory);
        return m ? `${m} GB` : "内存隐藏";
      })()}`],
      ["WebRTC", $("#f-webrtc-mode").value.toUpperCase()],
      ["Canvas / WebGL", `${$("#f-canvas").value} / ${$("#f-webgl").value}`],
      ["GPU 渲染器", $("#f-gpu-renderer").value.trim() || asStr(fp.webglMeta?.renderer, "-")],
    ];
    $("#fp-overview-list").innerHTML = rows.map(([k, v]) => `<div class="fp-ov-row"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join("");

    const box = $("#fp-consistency-box");
    const warns = uaConsistencyWarnings($("#f-ua").value, os, bp);
    if (bp === "firefox" && calcFirefoxProxyRoutesLocalSocks(bp, sc, $("#f-px-tunnel").checked, $("#f-px-user").value, $("#f-px-pass").value)) {
      warns.push("Junglefox 中继代理下已自动阻断 WebRTC 防漏");
    }
    if ($("#f-webgl").value === "noise") warns.push("WebGL 噪声模式部分检测站可能提示加噪");
    // Status line: a 16px filled status icon (CSS ::before) + text; no glyph characters.
    box.classList.toggle("ok", !warns.length);
    box.classList.toggle("warn", warns.length > 0);
    box.textContent = warns.length ? warns.join("；") : "参数与内核完全对齐";
  }

  async function regenerateEditingFp(silent = false, opts = {}) {
    const osFamily = $("#f-os").value || "windows";
    const browserProduct = $("#f-browser-product").value || "chrome";
    const deviceType = (osFamily === "android" || osFamily === "ios") ? "mobile" : "desktop";
    const openSeq = state.editorOpenSeq;
    const seq = ++state.fpReqSeq;
    const reqKey = `${osFamily.toLowerCase()}|${browserProduct.toLowerCase()}`;
    if (opts.forceOverwriteUa) state.editingUaDirty = false;
    const preserveManualUa = Boolean(!opts.forceOverwriteUa && state.editingUaDirty && $("#f-ua").value.trim());
    const manualUaSnapshot = preserveManualUa ? $("#f-ua").value : "";
    const reqPromise = (async () => {
      const fp = await A.generateFingerprint({
        deviceType, osFamily, browserProduct,
        language: $("#f-language").value || "en-US",
        timezone: $("#f-timezone").value || "America/New_York",
      });
      if (seq !== state.fpReqSeq || openSeq !== state.editorOpenSeq) return state.editingFp;
      state.editingFp = fp;
      state.editingFpRerolled = true;
      if (!preserveManualUa && !state.editingUaDirty) {
        setEditorUa(fp.userAgent?.full);
      } else if (preserveManualUa && !$("#f-ua").value.trim()) {
        $("#f-ua").value = manualUaSnapshot;
      }
      $("#f-platform").value = asStr(fp.os?.platform, "Win32");
      $("#f-scr-w").value = fp.screen?.width || 1920;
      $("#f-scr-h").value = fp.screen?.height || 1080;
      $("#f-hw").value = fp.hardwareConcurrency || 8;
      setEditorMem(fp.deviceMemory);
      $("#f-touch").value = fp.maxTouchPoints ?? 0;
      snapshotEditorInitial();
      syncSpoofModeUI();
      renderFingerprintOverview();
      if (!silent) toast(`已同步生成 ${osName(osFamily)} · ${browserName(browserProduct)} 真实硬件指纹`);
      return fp;
    })();
    state.pendingFpKey = reqKey;
    state.pendingFpPromise = reqPromise;
    try {
      return await reqPromise;
    } finally {
      if (state.pendingFpPromise === reqPromise) {
        state.pendingFpPromise = null;
        state.pendingFpKey = "";
      }
    }
  }

  function setEditorSaveReadOnly(isRunning) {
    const saveBtn = $("#btn-save-profile");
    if (!saveBtn) return;
    saveBtn.disabled = Boolean(isRunning);
    saveBtn.textContent = isRunning ? "运行中（请先关闭窗口）" : "确认保存";
    saveBtn.title = isRunning ? "窗口运行中，请先关闭窗口再修改配置" : "";
  }

  // A pending open (its GET / fingerprint request still loading; the drawer only opens after it,
  // T2) is abandoned by Escape with no layer open, or by going to another page: it must not pop up
  // later over whatever the user turned to. The busy cue goes at once.
  function cancelPendingEditorOpen() {
    if (!state.editorLoading || $("#drawer-editor")?.classList.contains("open")) return false;
    state.editorOpenSeq++;
    document.documentElement.classList.remove("is-busy");
    state.editorTriggers.forEach((t) => t?.classList?.remove("is-loading"));
    state.editorTriggers.clear();
    return true;
  }

  async function openEditor(id = null, presetFp = null, tab = "basic", trigger = null) {
    closeAllMenus();
    const openSeq = ++state.editorOpenSeq;
    state.editorLoading++;
    document.documentElement.classList.add("is-busy");
    if (trigger instanceof Element) { trigger.classList.add("is-loading"); state.editorTriggers.add(trigger); }
    state.fpReqSeq++;
    state.edTestSeq++;
    state.pendingFpPromise = null;
    state.pendingFpKey = "";
    state.lastProxyGeo = null;
    state.lastProxyGeoKey = "";
    state.edGeoSyncedKey = "";
    const ex = A.getExtras();

    try {
      let loadedProfile = null;
      let generatedFp = null;
      let initOs = "windows";
      let initBp = "chrome";

      if (!id) {
        initOs = asLow(presetFp?.os?.family, ex.quickPrefs?.os || "windows") || "windows";
        initBp = asLow(presetFp?.browser?.product, "chrome") || "chrome";
        if (initBp === "safari" && initOs !== "macos") initOs = "macos";
        if (initBp === "firefox" && initOs === "android") initBp = "chrome";
        generatedFp = presetFp || await A.generateFingerprint({
          deviceType: (initOs === "android" || initOs === "ios") ? "mobile" : "desktop",
          osFamily: initOs,
          browserProduct: initBp,
        });
      } else {
        loadedProfile = await A.getProfile(id);
      }

      // Bidirectional async race guard: if a newer openEditor or close happened while awaiting, abort!
      if (openSeq !== state.editorOpenSeq) return;

      $("#proxy-test-res").textContent = "";
      $("#btn-sync-geoip").classList.add("hidden");
      $("#f-px-smart").value = "";
      const fSmartHint = $("#f-px-smart-hint");
      if (fSmartHint) { fSmartHint.textContent = ""; fSmartHint.classList.add("hidden"); }
      $("#f-px-pool-pick").innerHTML = `<option value="">-- 选用已有代理 --</option>` +
        (ex.proxyPool || []).map((px) => `<option value="${esc(px.id)}">[${esc(asStr(px.scheme).toUpperCase())}] ${esc(asStr(px.host))}:${esc(asStr(px.port))}${px.username ? ` (${esc(asStr(px.username))})` : ""} (${esc(asStr(px.region))})</option>`).join("");
      $("#f-account-id").innerHTML = `<option value="">-- 不绑定 --</option>` +
        (ex.accounts || []).map((ac) => `<option value="${esc(ac.id)}">${esc(asStr(ac.platform))} · ${esc(asStr(ac.username))}</option>`).join("");

      state.editingUaDirty = false;
      state.editingFpRerolled = false;

      if (!id) {
        const fp = generatedFp;
        state.editingProfile = null;
        state.editingFp = fp;

        $("#ed-title").textContent = "创建浏览器窗口";
        setEditorSaveReadOnly(false);
        $("#f-id").value = "";
        $("#f-name").value = `Profile-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
        $("#f-folder").value = $("#flt-folder").value !== ALL_FOLDER ? $("#flt-folder").value : defaultFolderName();
        $("#f-tags").value = "";
        $("#f-notes").value = "";
        $("#f-os").value = initOs;
        $("#f-browser-product").value = initBp;
        $("#f-kernel").value = "";

        setEditorUa(fp.userAgent?.full);
        $("#f-platform").value = asStr(fp.os?.platform, "Win32");
        $("#f-canvas").value = "intelligent";
        $("#f-webgl").value = "off";
        $("#f-audio").value = "noise";
        $("#f-webgl-meta-mode").value = "automatic";
        $("#f-gpu-vendor").value = "";
        $("#f-gpu-renderer").value = "";
        $("#f-webrtc-mode").value = "automatic";
        $("#f-webrtc-ip").value = "";
        $("#f-fonts").value = "automatic";
        $("#f-tz-mode").value = "automatic";
        $("#f-timezone").value = asStr(fp.timezone, "America/New_York");
        $("#f-lang-mode").value = "automatic";
        $("#f-language").value = asStr(fp.language, "en-US");
        $("#f-languages").value = "";
        $("#f-scr-w").value = fp.screen?.width || 1920;
        $("#f-scr-h").value = fp.screen?.height || 1080;
        $("#f-hw").value = fp.hardwareConcurrency || 8;
        setEditorMem(fp.deviceMemory);
        $("#f-touch").value = fp.maxTouchPoints ?? 0;
        $("#f-geo-mode").value = "automatic";
        $("#f-geo-lat").value = "";
        $("#f-geo-lng").value = "";
        $("#f-md-ai").value = 1; $("#f-md-ao").value = 1; $("#f-md-vi").value = 1;
        $("#f-wgpu-block").checked = false;
        $("#f-battery").checked = true;
        $("#f-bluetooth").checked = true;
        $("#f-shadow").checked = false;

        $("#f-px-scheme").value = "none";
        $("#f-px-host").value = ""; $("#f-px-port").value = "0";
        $("#f-px-user").value = ""; $("#f-px-pass").value = "";
        $("#f-px-pass").type = "password";
        $("#btn-f-px-toggle-pass")?.setAttribute("aria-pressed", "false");
        fillRefreshField($("#f-px-refresh-url"), $("#btn-f-px-toggle-refresh"), "", false, "静态代理留空");
        $("#f-px-tunnel").checked = true; $("#f-px-udp").checked = true; $("#f-px-quic-udp").checked = true;
        $("#f-start-page").value = "about:blank";
        $("#f-pwd-mgr").value = "enabled";
        syncDebugTransportField("");
        $("#f-args").value = "";
        $("#f-headless").checked = false;
        $("#f-account-id").value = "";
      } else {
        const p = loadedProfile;
        const fp = (p.fingerprint && typeof p.fingerprint === "object") ? p.fingerprint : {};
        const sp = (p.spoofing && typeof p.spoofing === "object") ? p.spoofing : {};
        const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
        const bs = (p.browserSettings && typeof p.browserSettings === "object") ? p.browserSettings : {};
        state.editingProfile = p;
        state.editingFp = fp;

        const isRunning = p.status?.state === "Running";
        const safeName = asStr(p.name, "Profile");
        $("#ed-title").textContent = isRunning ? `编辑窗口 · ${safeName}（运行中·只读）` : `编辑窗口 · ${safeName}`;
        setEditorSaveReadOnly(isRunning);
        // Read-only while it runs (the engine takes only name / note / tags / project then, and those
        // are edited in place in the list: double-click the name, the 备注 / 标签 cells, 移到项目).
        if (isRunning) toast("该窗口正在运行中（只读预览）：名称、备注、标签、项目可直接在列表中修改，其他配置请先关闭窗口", "warn");

        $("#f-id").value = asStr(p.id);
        $("#f-name").value = safeName;
        $("#f-folder").value = asStr(p.folder, "Default") || "Default";
        $("#f-tags").value = safeTagsList(p).join(", ");
        $("#f-notes").value = asStr(p.notes);
        $("#f-os").value = asLow(fp.os?.family, "windows") || "windows";
        $("#f-browser-product").value = asLow(fp.browser?.product, "chrome") || "chrome";
        $("#f-kernel").value = asStr(bs.kernelId);
        setEditorUa(fp.userAgent?.full);
        $("#f-platform").value = asStr(fp.os?.platform, "Win32");

        $("#f-canvas").value = asStr(sp.canvas, "intelligent") || "intelligent";
        $("#f-webgl").value = asStr(sp.webgl, "off") || "off";
        $("#f-audio").value = asStr(sp.audio, "noise") || "noise";
        $("#f-webgl-meta-mode").value = asStr(sp.webglMeta?.mode, "automatic") || "automatic";
        $("#f-gpu-vendor").value = asStr(sp.webglMeta?.vendor);
        $("#f-gpu-renderer").value = asStr(sp.webglMeta?.renderer);
        $("#f-webrtc-mode").value = asStr(sp.webrtc?.mode, "automatic") || "automatic";
        $("#f-webrtc-ip").value = asStr(sp.webrtc?.publicIp);
        $("#f-fonts").value = asStr(sp.fonts, "automatic") || "automatic";
        $("#f-tz-mode").value = asStr(sp.timezone?.mode, "automatic") || "automatic";
        $("#f-timezone").value = asStr(sp.timezone?.value) || asStr(fp.timezone, "America/New_York");
        const spLang = asStr(sp.language);
        const isAutoLang = spLang === "automatic";
        $("#f-lang-mode").value = isAutoLang ? "automatic" : "manual";
        $("#f-language").value = isAutoLang ? asStr(fp.language, "en-US") : (spLang || asStr(fp.language, "en-US"));
        $("#f-languages").value = asStr(sp.languages);
        $("#f-scr-w").value = sp.screen?.width || fp.screen?.width || 1920;
        $("#f-scr-h").value = sp.screen?.height || fp.screen?.height || 1080;
        $("#f-hw").value = sp.hardwareConcurrency?.value || fp.hardwareConcurrency || 8;
        setEditorMem(sp.deviceMemory?.value ?? fp.deviceMemory);
        $("#f-touch").value = sp.maxTouchPoints?.value ?? fp.maxTouchPoints ?? 0;
        $("#f-geo-mode").value = asStr(sp.geolocation?.mode, "automatic") || "automatic";
        $("#f-geo-lat").value = sp.geolocation?.mode === "manual" ? (sp.geolocation.latitude ?? "") : "";
        $("#f-geo-lng").value = sp.geolocation?.mode === "manual" ? (sp.geolocation.longitude ?? "") : "";
        $("#f-md-ai").value = sp.mediaDevices?.audioIn ?? 1;
        $("#f-md-ao").value = sp.mediaDevices?.audioOut ?? 1;
        $("#f-md-vi").value = sp.mediaDevices?.videoIn ?? 1;
        $("#f-wgpu-block").checked = Boolean(sp.webgpu?.block || sp.webgpu?.mode === "block");
        $("#f-battery").checked = sp.battery !== false;
        $("#f-bluetooth").checked = sp.bluetooth !== false;
        $("#f-shadow").checked = Boolean(sp.forceOpenShadowRoot);

        $("#f-px-scheme").value = asLow(px.scheme, "none") || "none";
        $("#f-px-host").value = asStr(px.host);
        $("#f-px-port").value = Number.isFinite(Number(px.port)) ? Number(px.port) : 0;
        $("#f-px-user").value = asStr(px.username);
        $("#f-px-pass").value = asStr(px.password);
        $("#f-px-pass").type = "password";
        $("#btn-f-px-toggle-pass")?.setAttribute("aria-pressed", "false");
        fillRefreshField($("#f-px-refresh-url"), $("#btn-f-px-toggle-refresh"), asStr(safeGet(ex.proxyMeta, id, {})?.refreshUrl), A.secretPending("pmeta", id, "refreshUrl"), "静态代理留空");
        $("#f-px-tunnel").checked = px.useLocalTunnel !== false;
        $("#f-px-udp").checked = px.webrtcSocks5Udp !== false;
        $("#f-px-quic-udp").checked = px.quicSocks5Udp !== false;
        $("#f-start-page").value = asStr(bs.startPage, "about:blank") || "about:blank";
        $("#f-pwd-mgr").value = asStr(bs.passwordManager, "enabled") || "enabled";
        syncDebugTransportField(bs.debugTransport);
        $("#f-args").value = (Array.isArray(bs.arguments) ? bs.arguments.map((a) => asStr(a)).filter(Boolean) : []).join("\n");
        $("#f-headless").checked = Boolean(bs.headless);
        const bound = (ex.accounts || []).find((a) => a.profileId === id);
        $("#f-account-id").value = bound?.id || "";
      }
      syncWebrtcIpField();
      snapshotEditorInitial();
      syncKernelSelectionForBrowser();
      syncEditorSegRadios();
      syncSpoofModeUI();
      renderFingerprintOverview();
      $$("#drawer-editor .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.ftab === tab));
      $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === tab));
      state.editorFormSig = editorFormSignature();
      openMask("#drawer-editor");
    } catch (e) {
      if (openSeq !== state.editorOpenSeq) return;
      toast("加载配置失败: " + e.message, "err");
    } finally {
      // Non-blocking busy cue (T2: nothing modal opens before the awaits above settle).
      state.editorLoading = Math.max(0, state.editorLoading - 1);
      if (!state.editorLoading) document.documentElement.classList.remove("is-busy");
      trigger?.classList?.remove("is-loading");
      if (trigger) state.editorTriggers.delete(trigger);
    }
  }

  async function saveEditorProfile() {
    if (state.savingEditor) return;
    const id = $("#f-id").value;
    if (id && state.editingProfile?.status?.state === "Running") {
      return toast("窗口运行中，请先关闭窗口再保存配置修改", "warn");
    }

    // 窗口名称 is required (the * on its label): say so under the field instead of saving "Profile".
    const nameEl = $("#f-name");
    if (nameEl && !nameEl.value.trim()) {
      const tab = nameEl.closest(".fpane")?.dataset.fpane;
      if (tab) {
        $$("#drawer-editor .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.ftab === tab));
        $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === tab));
      }
      setFieldError(nameEl, "请填写窗口名称");
      toast("请填写窗口名称", "warn");
      nameEl.focus();
      return;
    }

    // Fail-Closed proxy validation BEFORE any API call or fingerprint wait!
    const pxVal = validateProxyFields($("#f-px-scheme").value, $("#f-px-host").value, $("#f-px-port").value);
    if (!pxVal.ok) {
      toast(pxVal.error, "err");
      $$("#drawer-editor .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.ftab === "proxy"));
      $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === "proxy"));
      markProxyFieldError(pxVal, { scheme: "f-px-scheme", host: "f-px-host", port: "f-px-port" });
      if (pxVal.field === "host") $("#f-px-host")?.focus();
      else if (pxVal.field === "port") $("#f-px-port")?.focus();
      return;
    }
    // A 直连 window keeps no refresh URL, so only a proxied one's is checked. And only a URL changed in
    // this editor (edited, or not the one saved for this window): one saved by v2.1.2, which did not
    // check them (no scheme, a space from a bracket import), and left as it is must not block saving
    // the name, the OS or anything else (刷新代理 IP still says what is wrong with it when used).
    const refNow = $("#f-px-refresh-url").value.trim();
    const refSaved = id ? asStr(safeGet(A.getExtras().proxyMeta, id, {})?.refreshUrl).trim() : "";
    const refChanged = refreshFieldEdited($("#f-px-refresh-url")) || refNow !== refSaved;
    const refBad = pxVal.scheme === "none" || !refChanged ? "" : refreshUrlProblem(refNow);
    if (refBad) {
      $$("#drawer-editor .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.ftab === "proxy"));
      $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === "proxy"));
      return rejectRefreshField($("#f-px-refresh-url"), refBad);
    }

    const openSeq = state.editorOpenSeq;
    state.savingEditor = true;
    const saveBtn = $("#btn-save-profile");
    if (saveBtn) saveBtn.disabled = true;
    // Read now: a drawer closed while the save is in flight empties its refresh-URL field.
    const refUrlTyped = $("#f-px-refresh-url").value.trim();
    // An existing window's field left empty and never edited here keeps the saved URL (if any).
    const refUrlKeep = Boolean(id) && !refUrlTyped && !refreshFieldEdited($("#f-px-refresh-url"));

    try {
      const selOs = $("#f-os").value || "windows";
      const selBrowser = $("#f-browser-product").value || "chrome";
      const selKey = `${selOs.toLowerCase()}|${selBrowser.toLowerCase()}`;
      const uaWasManual = state.editingUaDirty;
      const manualUaBeforeWait = $("#f-ua").value.trim();

      if (state.pendingFpPromise && state.pendingFpKey === selKey) {
        try { await state.pendingFpPromise; }
        catch (e) { return toast("生成匹配指纹失败: " + e.message, "err"); }
      }
      if (openSeq !== state.editorOpenSeq || !$("#drawer-editor").classList.contains("open")) return;
      if (
        !state.editingFp ||
        typeof state.editingFp !== "object" ||
        !state.editingFp.os ||
        !state.editingFp.userAgent ||
        asLow(state.editingFp.os?.family) !== selOs.toLowerCase() ||
        asLow(state.editingFp.browser?.product) !== selBrowser.toLowerCase()
      ) {
        try { await regenerateEditingFp(true); }
        catch (e) { return editorFailToast("生成匹配指纹失败", e); }
      }
      if (openSeq !== state.editorOpenSeq || !$("#drawer-editor").classList.contains("open")) return;

      const fp = JSON.parse(JSON.stringify(state.editingFp));
    if (!fp.userAgent || typeof fp.userAgent !== "object") fp.userAgent = { full: "", reduced: "" };
    if (!fp.os || typeof fp.os !== "object") fp.os = { family: selOs, platform: "Win32" };
    const prevProf = state.editingProfile;
    const prevSp = (prevProf?.spoofing && typeof prevProf.spoofing === "object") ? prevProf.spoofing : {};
    const init = state.editingInitial;

    const uaInput = uaWasManual && manualUaBeforeWait ? manualUaBeforeWait : $("#f-ua").value.trim();
    if (uaInput && (uaWasManual || (uaInput !== fp.userAgent.full && uaInput !== fp.userAgent.reduced))) {
      fp.userAgent.full = uaInput;
      fp.userAgent.reduced = uaInput;
    }
    fp.os.platform = $("#f-platform").value.trim() || fp.os.platform;

    const scrW = Number($("#f-scr-w").value) || fp.screen?.width || 1920;
    const scrH = Number($("#f-scr-h").value) || fp.screen?.height || 1080;
    const hwVal = Number($("#f-hw").value) || fp.hardwareConcurrency || 8;
    const memRaw = $("#f-mem").value.trim();
    const memVal = memRaw === "" ? (fp.deviceMemory ?? null) : (Number(memRaw) || fp.deviceMemory || 8);
    const touchVal = Number($("#f-touch").value) || 0;

    const scrChanged = !init || scrW !== init.scrW || scrH !== init.scrH;
    const hwChanged = !init || hwVal !== init.hw;
    const memChanged = !init || (Number(memRaw) || 0) !== init.mem;
    const touchChanged = !init || touchVal !== init.touch;

    // Preserve macOS Retina colorDepth/devicePixelRatio AND existing `off`/`automatic` modes when untouched!
    const prevScr = (prevSp.screen && typeof prevSp.screen === "object") ? prevSp.screen : {};
    const screenObj = state.editingFpRerolled
      ? {
          mode: scrChanged ? "manual" : "automatic",
          width: scrW, height: scrH,
          colorDepth: fp.screen?.colorDepth ?? 24,
          devicePixelRatio: fp.screen?.devicePixelRatio ?? 1.0,
        }
      : (prevProf && !scrChanged)
        ? {
            ...prevScr,
            mode: prevScr.mode || "automatic",
            width: scrW, height: scrH,
            colorDepth: prevScr.colorDepth ?? fp.screen?.colorDepth ?? 24,
            devicePixelRatio: prevScr.devicePixelRatio ?? fp.screen?.devicePixelRatio ?? 1.0,
          }
        : {
            mode: scrChanged ? "manual" : (prevScr.mode || "automatic"),
            width: scrW, height: scrH,
            colorDepth: prevScr.colorDepth ?? fp.screen?.colorDepth ?? 24,
            devicePixelRatio: prevScr.devicePixelRatio ?? fp.screen?.devicePixelRatio ?? 1.0,
          };

    const hwObj = state.editingFpRerolled
      ? { mode: hwChanged ? "manual" : "automatic", value: hwVal }
      : (prevProf && !hwChanged)
        ? { mode: prevSp.hardwareConcurrency?.mode || "automatic", value: hwVal }
        : { mode: hwChanged ? "manual" : (prevSp.hardwareConcurrency?.mode || "automatic"), value: hwVal };

    const memObj = state.editingFpRerolled
      ? { mode: memChanged ? "manual" : "automatic", value: memVal }
      : (prevProf && !memChanged)
        ? { mode: prevSp.deviceMemory?.mode || "automatic", value: memVal }
        : { mode: memChanged ? "manual" : (prevSp.deviceMemory?.mode || "automatic"), value: memVal };

    const touchObj = state.editingFpRerolled
      ? { mode: touchChanged ? "manual" : "automatic", value: touchVal }
      : (prevProf && !touchChanged)
        ? { mode: prevSp.maxTouchPoints?.mode || "automatic", value: touchVal }
        : { mode: touchChanged ? "manual" : (prevSp.maxTouchPoints?.mode || "automatic"), value: touchVal };

    const geoMode = $("#f-geo-mode").value;
    const lat = $("#f-geo-lat").value.trim();
    const lng = $("#f-geo-lng").value.trim();
    const geoObj = geoMode === "manual" && lat && lng
      ? { mode: "manual", latitude: Number(lat), longitude: Number(lng), accuracy: prevSp.geolocation?.accuracy ?? 120 }
      : { mode: geoMode };

    const langMode = $("#f-lang-mode").value;
    const langVal = langMode === "automatic" ? "automatic" : ($("#f-language").value.trim() || "en-US");
    const langsVal = $("#f-languages").value.trim();

    // Preserve bookmarks, preferences, extensions, startupUrls, additionalOptions on edit;
    // on create (`!id`), inherit enabled global presets from the Extensions & Bookmarks library!
    const prevBs = prevProf?.browserSettings || {};
    const browserSettings = {
      kernelId: $("#f-kernel").value,
      startPage: $("#f-start-page").value.trim() || "about:blank",
      passwordManager: $("#f-pwd-mgr").value,
      headless: $("#f-headless").checked,
      arguments: $("#f-args").value.split("\n").map((s) => s.trim()).filter(Boolean),
    };
    const dtSel = $("#f-debug-transport");
    if (dtSel && !dtSel.disabled) {
      const dtVal = asLow(dtSel.value);
      if (dtVal === "pipe" || dtVal === "port") {
        browserSettings.debugTransport = dtVal;
      } else if (asLow(prevBs.debugTransport)) {
        browserSettings.debugTransport = "";
      }
    } else if (prevBs.debugTransport !== undefined) {
      browserSettings.debugTransport = prevBs.debugTransport;
    }
    if (!id) {
      const globalBs = getEnabledGlobalBrowserExtras();
      if (globalBs.bookmarks.length) browserSettings.bookmarks = globalBs.bookmarks;
      if (globalBs.extensions.length) browserSettings.extensions = globalBs.extensions;
    }
    if (prevBs.bookmarks !== undefined) browserSettings.bookmarks = prevBs.bookmarks;
    if (prevBs.preferences !== undefined) browserSettings.preferences = prevBs.preferences;
    if (prevBs.extensions !== undefined) browserSettings.extensions = prevBs.extensions;
    if (prevBs.startupUrls !== undefined) browserSettings.startupUrls = prevBs.startupUrls;
    if (prevBs.additionalOptions !== undefined) browserSettings.additionalOptions = prevBs.additionalOptions;

    const payload = {
      name: $("#f-name").value.trim() || "Profile",
      folder: $("#f-folder").value.trim() || defaultFolderName(),
      tags: $("#f-tags").value.split(/[,，]/).map((s) => s.trim()).filter(Boolean),
      notes: $("#f-notes").value,
      fingerprint: fp,
      spoofing: {
        canvas: $("#f-canvas").value,
        webgl: $("#f-webgl").value,
        audio: $("#f-audio").value,
        webglMeta: { mode: $("#f-webgl-meta-mode").value, vendor: $("#f-gpu-vendor").value.trim() || null, renderer: $("#f-gpu-renderer").value.trim() || null },
        webgpu: { mode: $("#f-wgpu-block").checked ? "block" : "automatic", block: $("#f-wgpu-block").checked },
        // Only Manual IP pins a public IP: in Automatic (防漏) a stored IP would win over the
        // detected exit, so it is never sent there (U2).
        webrtc: { mode: $("#f-webrtc-mode").value, publicIp: $("#f-webrtc-mode").value === "manual" ? $("#f-webrtc-ip").value.trim() : "" },
        fonts: $("#f-fonts").value,
        timezone: { mode: $("#f-tz-mode").value, value: $("#f-timezone").value.trim() || "America/New_York" },
        language: langVal,
        languages: langsVal,
        screen: screenObj,
        hardwareConcurrency: hwObj,
        deviceMemory: memObj,
        maxTouchPoints: touchObj,
        geolocation: geoObj,
        mediaDevices: { audioIn: Number($("#f-md-ai").value) || 0, audioOut: Number($("#f-md-ao").value) || 0, videoIn: Number($("#f-md-vi").value) || 0 },
        battery: $("#f-battery").checked,
        bluetooth: $("#f-bluetooth").checked,
        forceOpenShadowRoot: $("#f-shadow").checked,
      },
      proxy: {
        scheme: pxVal.scheme,
        host: pxVal.host,
        port: pxVal.port,
        username: pxVal.scheme === "none" ? "" : $("#f-px-user").value,
        password: pxVal.scheme === "none" ? "" : $("#f-px-pass").value,
        useLocalTunnel: $("#f-px-tunnel").checked,
        webrtcSocks5Udp: $("#f-px-udp").checked,
        quicSocks5Udp: $("#f-px-quic-udp").checked,
      },
      browserSettings,
    };

    const prevPxSig = proxySig(prevProf?.proxy);
    const nextPxSig = proxySig(payload.proxy);
    const proxyChanged = prevPxSig !== nextPxSig;
    // A new exit, unless 同步出口 Geo was applied for it in this editor: the old exit's derived
    // WebRTC IP / timezone / geolocation / language are reset to be re-detected (U2).
    let staleGeoReset = false;
    if (prevProf && proxyExitSig(prevProf.proxy) !== proxyExitSig(payload.proxy) && state.edGeoSyncedKey !== nextPxSig) {
      const sp = resetProxyDerivedSpoofing(payload.spoofing, getProfileGeo(state.profiles.find((x) => x.id === id) || prevProf));
      if (sp) { payload.spoofing = sp; staleGeoReset = true; }
    }

    const saved = id ? await A.updateProfile(id, payload) : await A.createProfile(payload);
      const ex = A.getExtras();
      ex.proxyMeta = ex.proxyMeta || Object.create(null);
      if (pxVal.scheme === "none") {
        safeDel(ex.proxyMeta, saved.id);
        safeDel(state.proxyLatency, saved.id);
        A.cacheProxyGeo(saved.id, null);
      } else {
        const ipVer = pxVal.host.includes(":") ? "ipv6" : "ipv4";
        // Untouched and empty: what the record holds now (read after the awaits above) stays.
        const refUrl = refUrlKeep ? asStr(safeGet(ex.proxyMeta, saved.id, {})?.refreshUrl) : refUrlTyped;
        // Left empty while the saved one is not loaded yet: it is kept (filled in from the vault).
        // Untouched, a record this page has stays too even when empty: removing it would leave a
        // tombstone whose first vault write deletes a URL saved for this window from another browser
        // profile that this page has not read yet (the vault load fills the kept record instead).
        const keepRec = refUrlKeep && hasOwn(ex.proxyMeta, saved.id);
        if (refUrl || ipVer === "ipv6" || keepRec || (id && A.secretPending("pmeta", saved.id, "refreshUrl"))) {
          safeSet(ex.proxyMeta, saved.id, { ipVersion: ipVer, refreshUrl: refUrl });
        } else {
          safeDel(ex.proxyMeta, saved.id);
        }
        if (state.lastProxyGeo && state.lastProxyGeoKey === nextPxSig) {
          A.cacheProxyGeo(saved.id, state.lastProxyGeo);
        } else if (proxyChanged) {
          A.cacheProxyGeo(saved.id, null);
          safeDel(state.proxyLatency, saved.id);
        }
      }
      const chosenAc = $("#f-account-id").value;
      (ex.accounts || []).forEach((ac) => {
        if (ac.profileId === saved.id && ac.id !== chosenAc) ac.profileId = "";
        if (ac.id === chosenAc) ac.profileId = saved.id;
      });
      A.saveExtras();
      flashProfile(saved.id);
      if (openSeq === state.editorOpenSeq) closeMask("#drawer-editor");
      toast(id ? (staleGeoReset ? `已保存配置修改；${STALE_GEO_NOTE}` : "已保存配置修改") : `新窗口创建成功：${asStr(saved.name)}`);
      await refreshAll(true);
    } catch (e) {
      editorFailToast("保存失败", e);
    } finally {
      state.savingEditor = false;
      const isStillRunning = Boolean($("#f-id").value && state.editingProfile?.status?.state === "Running");
      if (saveBtn) saveBtn.disabled = isStillRunning;
    }
  }

  // Account secrets (password, 2FA seed) never go into the DOM: elements carry the account id and
  // the value is looked up when it is needed (copy click, the 1s TOTP tick). An account without an
  // id (an old import) is found through the window it is bound to (the inspector's window).
  function inspAccount(acctId, profileId = state.inspId) {
    const accts = A.getExtras().accounts || [];
    return (acctId ? accts.find((a) => a && a.id === acctId) : null)
      || (profileId ? accts.find((a) => a && a.profileId === profileId) : null)
      || null;
  }

  // An account secret held in the vault but not loaded here (the vault is loading or unavailable) is
  // "not loaded", never "empty": a use waits for the vault once, then says so instead of acting as if
  // there were none.
  // A vault that is gone for good (an engine without one, or a page it refuses) is never "try again
  // later": the advice says what does help.
  const vaultDownWord = () => {
    const v = A.getVaultState();
    if (v.state === "loading") return "加密存储载入中";
    if (v.state === "unavailable" && v.permanent) return v.noVault ? "当前引擎不支持加密存储" : "无权读取引擎加密存储";
    return "加密存储暂不可用";
  };
  const vaultRetryAdvice = (refill) => {
    const v = A.getVaultState();
    if (v.state === "unavailable" && v.permanent) {
      return v.noVault ? `已保存的值无法读取，请${refill}` : "请刷新页面后重试（令牌无效或不是同一 Windows 用户）";
    }
    return "请稍后重试";
  };
  async function accountSecretReady(acctId, field, label) {
    if (!acctId || !A.secretPending("acct", acctId, field)) return true;
    await A.ensureVault();
    if (!A.secretPending("acct", acctId, field)) return true;
    toast(`${vaultDownWord()}，${label}未载入，未复制；${vaultRetryAdvice("在账号设置中重新填写")}`, "warn");
    return false;
  }
  // A proxy-pool entry whose password is in the vault but not loaded is never copied, tested or
  // applied without it (a window would be saved with a proxy that cannot log in). Applying it also
  // waits for its refresh URL (else the window would lose the one it is given).
  async function poolSecretReady(poolId, verb, withRefresh = false) {
    const pending = () => A.secretPending("pool", poolId, "password") || (withRefresh && A.secretPending("pool", poolId, "refreshUrl"));
    if (!poolId || !pending()) return true;
    await A.ensureVault();
    if (!pending()) return true;
    const what = A.secretPending("pool", poolId, "password") ? "密码" : "刷新 URL";
    toast(`${vaultDownWord()}，该代理的${what}未载入，已中止${verb}；${vaultRetryAdvice(`在代理管理中重新填写该代理的${what}`)}`, "warn");
    return false;
  }

  // Proxy refresh (IP rotation) URLs are vault secrets (provider links often carry an API key): never
  // in an attribute, tooltip or toast; a field shows one masked (revealed by its eye button) and only
  // while its drawer / dialog is open; copying is an explicit click.
  // A window has one (loaded, or saved but not loaded yet).
  const hasRefreshUrl = (id) => Boolean(safeGet(A.getExtras().proxyMeta, id, {})?.refreshUrl) || A.secretPending("pmeta", id, "refreshUrl");
  // A use of a window's refresh URL waits for the vault once, then says so instead of acting as if
  // there were none.
  async function refreshSecretReady(kind, id, verb) {
    if (!id || !A.secretPending(kind, id, "refreshUrl")) return true;
    await A.ensureVault();
    if (!A.secretPending(kind, id, "refreshUrl")) return true;
    toast(`${vaultDownWord()}，刷新 URL 未载入，已中止${verb}；${vaultRetryAdvice("在「编辑代理 IP」中重新填写刷新 URL")}`, "warn");
    return false;
  }
  // The refresh-URL fields the user changed since they were filled: typed into, cleared, or set by an
  // action of theirs (smart paste, 直连 emptying it, a pool pick). A save never turns a saved URL into
  // "" unless its field was changed here: one left empty and untouched (a URL the drawer could not
  // show, e.g. saved from another browser profile and not loaded yet) keeps the saved value.
  const refreshFieldsEdited = new WeakSet();
  const refreshFieldEdited = (inp) => Boolean(inp) && refreshFieldsEdited.has(inp);
  function setRefreshFieldValue(inp, value) {
    if (!inp) return;
    inp.value = value;
    refreshFieldsEdited.add(inp);
  }
  // Fills a (masked) refresh-URL field: the saved value, or an empty field whose placeholder says a
  // saved one is not loaded yet (left empty, it is kept).
  const REFRESH_PENDING_PH = "已保存，暂未载入（留空则沿用）";
  function fillRefreshField(inp, toggle, value, pending, ph) {
    if (!inp) return;
    inp.type = "password";
    inp.value = value;
    inp.dataset.ph = ph;
    inp.placeholder = !value && pending ? REFRESH_PENDING_PH : ph;
    toggle?.setAttribute("aria-pressed", "false");
    refreshFieldsEdited.delete(inp);
  }
  // A character Rust's char::is_whitespace or char::is_control refuses (by code point: C0 / C1
  // controls, space, NBSP and the other Unicode spaces and line / paragraph separators).
  const refreshUrlBadChar = (c) => {
    const n = c.codePointAt(0);
    return n <= 0x20 || (n >= 0x7f && n <= 0xa0) || n === 0x1680 || (n >= 0x2000 && n <= 0x200a)
      || n === 0x2028 || n === 0x2029 || n === 0x202f || n === 0x205f || n === 0x3000;
  };
  const REFRESH_URL_FORMAT_MSG = "刷新 URL 格式不对：需为 http:// 或 https:// 开头的完整链接";
  // A 刷新 URL the engine's 刷新代理 IP accepts (proxy_refresh.rs parse_refresh_url, its invalid_url
  // check): at most 2048 bytes, no whitespace or control character, an absolute http:// or https://
  // URL with a host. Every form that saves one checks it with this (the edit-proxy drawer, the window
  // editor, the proxy-pool import, the quick-create default proxy), so a bad link is refused there and
  // not at the first refresh. "" (no rotation URL) is fine. Returns the Chinese reason, "" when fine;
  // the reason never quotes the URL (it may carry a provider key).
  function refreshUrlProblem(raw) {
    const s = asStr(raw);
    if (!s) return "";
    let bytes = s.length;
    try { bytes = new TextEncoder().encode(s).length; } catch {}
    if (bytes > 2048) return "刷新 URL 过长（最多 2048 字节）";
    if (Array.from(s).some(refreshUrlBadChar)) return "刷新 URL 不能含空格、换行等空白或控制字符";
    let u = null;
    try { u = new URL(s); } catch { return REFRESH_URL_FORMAT_MSG; }
    if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname) return REFRESH_URL_FORMAT_MSG;
    return "";
  }
  // A refresh-URL field holding a URL refreshUrlProblem refuses: marked (editing it clears the mark),
  // focused, and the reason as an error toast; the caller saves nothing.
  function rejectRefreshField(inp, why) {
    toast(why, "err");
    if (!inp) return;
    inp.classList.add("is-invalid");
    inp.setAttribute("aria-invalid", "true");
    try { inp.focus(); } catch {}
  }
  // The vault was read (or went away) while a drawer / dialog with a "not loaded" refresh-URL field
  // is open: that field gets the loaded value (or keeps saying it is not loaded).
  // A window's field also when it is empty and was never edited here (`untouched`): a URL saved from
  // another browser profile has no record (so no "not loaded" placeholder) until the vault read adopts
  // it; the open drawer / editor then shows it, and its 刷新代理 IP uses it.
  function refillRefreshFields() {
    const one = (layer, sel, pending, value, untouched = false) => {
      const inp = $(sel);
      if (!inp || !$(layer)?.classList.contains("open") || inp.value) return;
      if (inp.placeholder !== REFRESH_PENDING_PH) {
        if (!untouched || refreshFieldEdited(inp)) return;
        const u = asStr(value()).trim();
        if (u) inp.value = u;
        return;
      }
      const v = asStr(value()).trim();
      if (v) inp.value = v;
      inp.placeholder = !v && pending() ? REFRESH_PENDING_PH : (inp.dataset.ph || "");
    };
    const epId = $("#ep-profile-id")?.value;
    one("#drawer-edit-proxy", "#ep-refresh-url", () => A.secretPending("pmeta", epId, "refreshUrl"), () => safeGet(A.getExtras().proxyMeta, epId, {})?.refreshUrl, true);
    const fId = $("#f-id")?.value;
    // A window editor with no change of the user's before this fill has none after it either: the
    // loaded URL is not theirs, so the discard guard's baseline follows it (closing then asks nothing).
    const edOpen = Boolean($("#drawer-editor")?.classList.contains("open"));
    const edClean = edOpen && editorFormSignature() === state.editorFormSig;
    one("#drawer-editor", "#f-px-refresh-url", () => Boolean(fId) && A.secretPending("pmeta", fId, "refreshUrl"), () => (fId ? safeGet(A.getExtras().proxyMeta, fId, {})?.refreshUrl : ""), true);
    if (edClean) state.editorFormSig = editorFormSignature();
    const qpSame = () => asStr($("#qp-proxy")?.value).trim() === asStr(A.getExtras().quickPrefs?.proxy).trim();
    one("#modal-quick-prefs", "#qp-proxy-refresh", () => qpSame() && A.quickRefreshPending(), () => (qpSame() ? A.getExtras().quickPrefs?.proxyRefreshUrl : ""));
  }
  async function copyAccountPassword(findAcct, label = "密码") {
    const ac = findAcct();
    if (ac?.id && !(await accountSecretReady(ac.id, "password", label))) return false;
    return copyText(findAcct()?.password, label);
  }

  async function openInspector(id) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    const seq = ++state.inspReqSeq;
    state.inspId = id;
    const running = p.status?.state === "Running";
    const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
    const pxScheme = asLow(px.scheme, "none") || "none";
    const pxHost = asStr(px.host).trim();
    const pxPort = asStr(px.port);
    const hasPx = hasValidProxy(p);
    const badPx = hasIncompleteProxy(p);
    const geo = getProfileGeo(p);
    const sp = (p.spoofing && typeof p.spoofing === "object") ? p.spoofing : {};
    const fp = (p.fingerprint && typeof p.fingerprint === "object") ? p.fingerprint : {};
    const acct = (A.getExtras().accounts || []).find((a) => a.profileId === id);

    let acctHtml = "";
    if (acct) {
      const t = await A.computeTotp(acct.secret2fa);
      if (seq !== state.inspReqSeq || state.inspId !== id) return;
      const pwPending = A.secretPending("acct", acct.id, "password");
      const tfaPending = !t.valid && A.secretPending("acct", acct.id, "secret2fa");
      const circ = 2 * Math.PI * 13;
      const period = t.period || 30;
      const codeDisp = t.valid ? `${t.code.slice(0, Math.ceil(t.code.length / 2))} ${t.code.slice(Math.ceil(t.code.length / 2))}` : t.code;
      acctHtml = `
        <div class="sec-card">
          <div class="sec-title"><span>平台账号 · ${esc(asStr(acct.platform))}</span></div>
          <div class="kv-list">
            <div class="kv-row"><span>账号</span><strong style="cursor:pointer" data-insp-copy="${esc(asStr(acct.username))}" data-insp-label="登录账号"><span class="truncate">${esc(asStr(acct.username))}</span>${COPY_SVG}</strong></div>
            <div class="kv-row"><span>密码</span><strong style="cursor:pointer" data-insp-copy-pw="${esc(asStr(acct.id))}" data-insp-label="密码">${pwPending ? `<span class="kv-pending">未载入（${esc(vaultDownWord())}）</span>` : `<span>••••••••</span>${COPY_SVG}`}</strong></div>
          </div>
          ${!t.valid ? (asStr(acct.secret2fa).trim() || tfaPending ? totpOffCard(acct.secret2fa, tfaPending) : "") : `
            <div class="totp-card" data-totp-acct="${esc(asStr(acct.id))}">
              <div><div class="totp-lbl">动态 2FA 验证码（点击复制）</div><div class="totp-code" style="cursor:pointer" data-insp-copy-totp="1">${esc(codeDisp)}</div></div>
              <div style="display:flex;align-items:center;gap:6px"><span class="totp-rem">${t.remaining}s</span><svg class="totp-ring" viewBox="0 0 32 32"><circle class="totp-ring-bg" cx="16" cy="16" r="13"/><circle class="totp-ring-fg" cx="16" cy="16" r="13" stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${(circ * (1 - t.remaining / period)).toFixed(1)}"/></svg></div>
            </div>`}
        </div>`;
    }

    if (seq !== state.inspReqSeq || state.inspId !== id) return;

    $("#insp-title").textContent = asStr(p.name, "Profile");
    $("#insp-title").title = asStr(p.name, "Profile"); // the heading truncates a long name
    $("#btn-insp-launch").innerHTML = running ? `${STOP_SVG}<span>关闭窗口</span>` : `${PLAY_SVG}<span>打开窗口</span>`;
    $("#btn-insp-launch").className = running ? "btn danger sm" : "btn primary sm";

    // Proxy status: never report "Direct 直连" when a proxy is configured!
    // A test result of this session is always reported (never "未检测" once a test ran): a failure
    // with its reason; a pass without a location (GeoIP unreachable) as 已连通 · 地区未知.
    const pxFail = hasPx && !badPx ? proxyFailReason(p.id) : "";
    const pxOkLat = hasPx && !badPx && !pxFail ? proxyOkLatency(p.id) : "";
    const pxTitle = badPx
      ? `${esc(pxScheme.toUpperCase())} 代理配置不完整`
      : !hasPx
        ? "Direct 直连"
        : geo
          ? esc(geoLabel(geo))
          : `${esc(pxScheme.toUpperCase())} 代理（${pxFail ? "检测失败" : pxOkLat ? "已连通 · 地区未知" : "未检测"}）`;
    const pxNoteHtml = pxFail
      ? `<div class="insp-px-err">检测失败：${esc(pxFail)}（点击「编辑代理」重新检测）</div>`
      : pxOkLat && !geo
        ? `<div class="insp-px-note">已连通 · 延迟 ${esc(pxOkLat)} · 未获取到出口地区（GeoIP 不可达）</div>`
        : "";
    const pxSub = badPx
      ? "缺少有效主机或端口（已启用 Fail-Closed 保护）"
      : hasPx
        ? `${esc(pxScheme.toUpperCase())} ${esc(pxHost)}:${esc(pxPort)}`
        : "未绑定代理";
    const pxIpMain = badPx
      ? "配置不完整"
      : !hasPx
        ? "Direct"
        : asStr(geo?.ip) || `${pxHost}:${pxPort}`;

    // Effective spoofing values (honor spoofing.* overrides instead of raw fingerprint.*)
    const scrMode = asLow(sp.screen?.mode, "automatic");
    const effScr = scrMode === "off"
      ? "本机 (Off)"
      : scrMode === "manual"
        ? `${asStr(sp.screen?.width || fp.screen?.width, "-")}×${asStr(sp.screen?.height || fp.screen?.height, "-")}`
        : `${asStr(fp.screen?.width, "-")}×${asStr(fp.screen?.height, "-")}`;
    const hwMode = asLow(sp.hardwareConcurrency?.mode, "automatic");
    const effHw = hwMode === "off"
      ? "本机 (Off)"
      : `${asStr(sp.hardwareConcurrency?.value ?? fp.hardwareConcurrency, "-")}核`;
    const gpuMode = asLow(sp.webglMeta?.mode, "automatic");
    const effGpu = gpuMode === "off"
      ? "本机 (Off)"
      : gpuMode === "manual"
        ? (asStr(sp.webglMeta?.renderer).trim() || asStr(fp.webglMeta?.renderer, "-"))
        : asStr(fp.webglMeta?.renderer, "-");
    const tzMode = asLow(sp.timezone?.mode, "automatic");
    const effTz = p.status?.effectiveTimezone
      ? asStr(p.status.effectiveTimezone)
      : tzMode === "off"
        ? "本机 (Off)"
        : tzMode === "automatic"
          ? (asStr(geo?.timezone) || asStr(sp.timezone?.value) || asStr(fp.timezone) || "Automatic")
          : (asStr(sp.timezone?.value) || asStr(fp.timezone, "-"));
    const spLang = asStr(sp.language).trim();
    const effLang = spLang.toLowerCase() === "automatic"
      ? (asStr(geo?.language) || asStr(fp.language) || "Automatic")
      : (spLang || asStr(fp.language, "-"));
    // This run's start warnings (GeoIP fallback, WebRTC blocked, kernel replaced ...), readable here
    // for as long as the window runs (the toast is gone after a few seconds).
    const runWarns = runWarningsOf(p);
    const warnHtml = runWarns.length ? `
      <div class="sec-card insp-warn" id="insp-run-warnings">
        <div class="sec-title"><span>本次启动提示（${runWarns.length} 条）</span></div>
        <ul class="insp-warn-list">${runWarns.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>
      </div>` : "";
    // Engines that stamp lastOpenedAt (the list's date column is 最后打开 there): both times here. No
    // stamp = not opened since the engine began recording it (earlier opens are not back-filled).
    const timesHtml = cap("profileLastOpenedAt") ? `
      <div class="sec-card" id="insp-times">
        <div class="sec-title"><span>时间记录</span></div>
        <div class="kv-list">
          <div class="kv-row"><span>最后打开</span>${asStr(p.lastOpenedAt) ? `<strong>${esc(fmtTime(p.lastOpenedAt))}</strong>` : `<strong data-tip="${esc(LAST_OPENED_WHY)}">暂无打开记录</strong>`}</div>
          <div class="kv-row"><span>最后更新</span><strong>${esc(fmtTime(p.updatedAt || p.createdAt))}</strong></div>
        </div>
      </div>` : "";

    const prevFocus = document.activeElement;
    const focusId = $("#insp-body")?.contains(prevFocus) ? (prevFocus.id || "insp-body") : "";
    $("#insp-body").innerHTML = `
      <div class="insp-hero">
        <div style="display:flex;align-items:center;justify-content:space-between">
          <div style="display:flex;align-items:center;gap:10px"><span class="insp-flag">${flagNodeHtml(proxyFlagState(p), 34)}</span><div><strong${badPx ? ' style="color:var(--red)"' : ""}>${pxTitle}</strong><div class="mono" style="font-size:12px;color:var(--text-3)">${pxSub}</div>${pxNoteHtml}</div></div>
          <button class="btn xs" id="btn-insp-edit-px">编辑代理</button>
        </div>
        <div class="insp-ip">${esc(pxIpMain)}</div>
      </div>
      ${warnHtml}
      ${acctHtml}
      <div class="sec-card">
        <div class="sec-title"><span>硬件与反检测指纹（生效配置）</span></div>
        <div class="kv-list">
          <div class="kv-row"><span>浏览器 / 内核</span><strong>${esc(browserName(fp.browser?.product, "chrome"))} ${esc(asStr(fp.browser?.major))}</strong></div>
          <div class="kv-row"><span>操作系统</span><strong>${esc(osName(fp.os?.family, "windows"))} · ${esc(asStr(fp.os?.platform))}</strong></div>
          <div class="kv-row"><span>分辨率 / CPU</span><strong>${esc(effScr)} · ${esc(effHw)}</strong></div>
          <div class="kv-row"><span>时区 / 语言</span><strong>${esc(effTz)} · ${esc(effLang)}</strong></div>
          <div class="kv-row"><span>GPU</span><strong style="max-width:260px">${esc(effGpu)}</strong></div>
          <div class="kv-row"><span>Canvas / WebGL / Audio</span><strong>${esc(asStr(sp.canvas, "-"))} / ${esc(asStr(sp.webgl, "-"))} / ${esc(asStr(sp.audio, "-"))}</strong></div>
        </div>
      </div>${timesHtml}`;
    // Re-drawing an inspector that is open already (vault loaded, another row inspected) keeps its
    // place in the overlay stack and leaves menus / a confirm above it alone.
    const drawer = $("#drawer-inspector");
    if (!drawer?.classList.contains("open")) openMask(drawer);
    else if (focusId && !drawer.contains(document.activeElement)) {
      // The re-draw replaced the focused control: focus its new copy (or the drawer) again.
      const back = (focusId !== "insp-body" && document.getElementById(focusId)) || drawer.querySelector("button:not([disabled])");
      if (back) back.focus({ preventScroll: true });
    }
  }

  // --------------------------------------------------------------------------
  // Secondary Sub-Views & Action Modals (Filter-Isolated & XSS-Hardened)
  // --------------------------------------------------------------------------
  // opts (reset on every open): okText, danger (red solid confirm button), enterSubmits (false: Enter
  // in a field does not confirm, for irreversible actions).
  function openActionModal(title, html, onConfirm, opts = {}) {
    $("#ma-title").textContent = title;
    $("#ma-body").innerHTML = html;
    decorateSelects($("#ma-body"));
    $("#ma-body").onclick = null;
    $("#ma-body").oninput = null;
    const okBtn = $("#btn-ma-confirm");
    okBtn.textContent = asStr(opts.okText, "确认") || "确认";
    okBtn.className = `btn ${opts.danger ? "danger solid" : "primary"}`;
    okBtn.disabled = false;
    state.actionModalEnter = opts.enterSubmits !== false;
    state.actionModalSubmit = onConfirm;
    openMask("#modal-action");
  }

  // Keep Projects, Proxies, CDP, Cookies, Sync views synced from full state.profiles
  function renderSecondaryDynamic() {
    renderProjectsView();
    renderProxiesView();
    renderCdpView();
    renderCookiesView();
    if (state.activeNav === "accounts") renderAccountsView();
    else if (state.activeNav === "extensions") renderExtensionsView();
    else if (state.activeNav === "sync") renderSyncView();
    else if (state.activeNav === "kernels") renderKernelsView();
  }

  function renderProjectsView() {
    const counts = Object.create(null);
    state.folders.forEach((f) => { safeSet(counts, asStr(f, "Default") || "Default", 0); });
    state.profiles.forEach((p) => {
      const f = asStr(p.folder, "Default") || "Default";
      safeSet(counts, f, (safeGet(counts, f, 0) || 0) + 1);
    });
    $("#projects-grid").innerHTML = Object.keys(counts).map((name) => `
      <div class="s-card">
        <div class="card-head"><strong class="card-title">${FOLDER_SVG}<span class="truncate">${esc(name)}</span></strong><span class="chip">${counts[name]} 个窗口</span></div>
        <div class="card-desc">独立浏览器数据目录隔离，支持按项目快速筛选</div>
        <div class="card-actions">
          <button class="btn sm soft" style="flex:1" data-act="filter-proj" data-val="${esc(name)}">查看该项目窗口</button>
          ${!DEFAULT_FOLDER_NAMES.includes(name) && counts[name] === 0 ? `<button class="btn sm danger" data-del-proj="${esc(name)}">删除</button>` : ""}
        </div>
      </div>`).join("") || `<div class="empty-state page-empty">暂无项目分组</div>`;
  }

  // Proxies page cells: host:port stays mono (an address), the username is a sans 12px text-3
  // suffix; bound windows are pills that shrink with an ellipsis (every name stays in the DOM, so
  // innerText still lists them all); 项目 lists the projects of the bound windows.
  function pxHostCell(hostDisp, u, notes) {
    const tip = [u ? `${u}@${hostDisp}` : hostDisp, notes ? `备注：${notes}` : ""].filter(Boolean).join("\n");
    return `<td class="px-host-cell" title="${esc(tip)}"><span class="px-host mono">${esc(hostDisp)}</span>${u ? `<span class="px-user">(${esc(u)})</span>` : ""}</td>`;
  }
  function pxBoundCell(profs) {
    if (!profs.length) return `<td><span class="px-muted">未绑定</span></td>`;
    return `<td><div class="px-bound">${profs.map((b) => `<span class="rx-tag" title="${esc(asStr(b.name, "Profile"))}"><span class="rx-tag-label">${esc(asStr(b.name, "Profile"))}</span></span>`).join("")}</div></td>`;
  }
  function pxProjectCell(profs) {
    const folders = [...new Set(profs.map((b) => asStr(b.folder, "Default") || "Default"))];
    if (!folders.length) return `<td><span class="px-muted">-</span></td>`;
    const txt = folders.join("、");
    return `<td><span class="px-proj" title="${esc(txt)}">${esc(txt)}</span></td>`;
  }
  const PX_PENDING = `<span class="px-muted">待测</span>`;
  const PX_TESTING = `<span class="px-testing">${SPIN_RING_SVG}检测中…</span>`;
  // 测活 button of a proxies-page row: disabled + aria-busy while that row's test is in flight.
  function pxTestBtn(attr, id, busy) {
    return `<button class="btn xs" ${attr}="${esc(id)}"${busy ? ` disabled aria-busy="true"` : ""}>测活</button>`;
  }

  // One proxy-pool entry: the row shows 检测中… with a busy 测活 while it runs, and a second click
  // on the same entry does not start a duplicate test (same as profile-bound rows, testOneProxy).
  async function testPoolProxy(px, silent = false) {
    if (!px || state.testingPoolIds.has(px.id)) return;
    // Its password not loaded (vault): a test without it would only report a false login failure.
    if (A.secretPending("pool", px.id, "password") && (silent || !(await poolSecretReady(px.id, "检测")))) return;
    if (state.testingPoolIds.has(px.id)) return;
    state.testingPoolIds.add(px.id);
    renderProxiesView();
    const t0 = performance.now();
    try {
      const res = await A.testProxy({ ...px, checkGeoip: true });
      px.checked = true;
      px.ok = Boolean(res.ok);
      px.latency = res.ok ? (res.geo?.latencyMs || Math.max(1, Math.round(performance.now() - t0))) : 0;
      if (res.ok) {
        // Only what the GeoIP probe returned: a pass without a location clears the old one (D5).
        const cc = asStr(res.geo?.countryCode).trim().toUpperCase();
        const city = asStr(res.geo?.city).trim();
        px.region = /^[A-Z]{2}$/.test(cc) ? (city ? `${cc}/${city}` : cc) : "";
        px.ip = asStr(res.geo?.ip).trim();
      }
      if (!silent) {
        const ft = res.ok ? "" : proxyFailText(proxyTestErrText(res));
        toast(res.ok ? "代理连通正常" : (ft.startsWith("代理") ? ft : `代理${ft}`), res.ok ? "ok" : "err");
      }
    } catch (err) {
      px.checked = true; px.ok = false; px.latency = 0;
      if (!silent) toast(`测活失败：${proxyErrReason(err?.message) || "请求异常"}`, "err");
    } finally {
      state.testingPoolIds.delete(px.id);
      A.saveExtras();
      renderProxiesView();
    }
  }

  // 刷新代理 IP of a proxies-page row with a rotation URL (proxyRefresh engines): a compact 24px icon
  // button (the label is its aria-label and tip), so the actions column barely widens and 绑定窗口
  // keeps its room. While it runs the icon turns and it is aria-busy + aria-disabled (never the
  // disabled property: a keyboard user's focus stays on it; a press meanwhile does nothing). Same
  // size busy or not, so the row never jumps. The URL itself is never in the row.
  // attr: data-px-rotate (pool entry id) or data-px-prof-rotate (window id).
  function pxRotateBtn(attr, id, busy) {
    const label = busy ? "正在刷新代理 IP" : "刷新代理 IP";
    const tip = busy ? ROTATE_BUSY_TIP : "刷新代理 IP（调用刷新链接后检测新出口）";
    return `<button type="button" class="btn xs px-rot-btn${busy ? " is-loading" : ""}" ${attr}="${esc(id)}" aria-label="${label}" data-tip="${esc(tip)}"${busy ? ` aria-busy="true" aria-disabled="true"` : ""}>${ROT_ICON_SVG}</button>`;
  }
  // Focus on a 刷新代理 IP button survives a redraw of the proxies table (its own busy state, the 5 s
  // list refresh).
  const PX_ROT_ATTRS = ["data-px-rotate", "data-px-prof-rotate"];

  function renderProxiesView() {
    const pool = A.getExtras().proxyPool || [];
    renderVaultNotes();
    const seen = new Set();
    const rows = [];
    // The actions column widens a little only while some pool entry shows 刷新代理 IP (else the
    // stock 155px); with the flag the row's buttons sit on its middle line (an icon-only button
    // has no text baseline).
    const rotOn = cap("proxyRefresh");
    const rotAny = rotOn && pool.some((px) => px && poolHasRefresh(px));
    const actTh = $("#pv-proxies .px-table thead th.col-sticky-right");
    if (actTh) actTh.style.width = rotAny ? "180px" : "155px";
    $("#pv-proxies .px-table")?.classList.toggle("px-rot-on", rotOn);

    // 1. Standalone user proxy pool entries (dedup key includes username & normalized brackets!)
    for (const px of pool) {
      const sc = asLow(px.scheme, "socks5");
      const cleanH = A.stripHostBrackets(asStr(px.host));
      const pt = asStr(px.port);
      const u = asStr(px.username);
      const key = `${sc}|${cleanH}|${pt}|${u}`;
      seen.add(key);
      const bound = state.profiles.filter((p) =>
        asLow(p.proxy?.scheme, "none") === sc &&
        A.stripHostBrackets(asStr(p.proxy?.host)) === cleanH &&
        asStr(p.proxy?.port) === pt &&
        asStr(p.proxy?.username) === u
      );
      const hasChecked = Boolean(px.checked) || px.ok === false || (Number(px.latency) > 0);
      const poolBusy = state.testingPoolIds.has(px.id);
      const statusCell = poolBusy
        ? PX_TESTING
        : hasChecked
          ? (px.ok !== false
            ? `<span class="lat-ok">${px.latency ? esc(px.latency) + "ms" : "连通"}</span>`
            : `<span class="lat-err">失败</span>`)
          : PX_PENDING;
      const hostDisp = cleanH.includes(":") ? `[${cleanH}]:${pt}` : `${cleanH}:${pt}`;
      rows.push(`
        <tr>
          <td><span class="px-scheme">${esc(sc.toUpperCase())}</span></td>
          ${pxHostCell(hostDisp, u, asStr(px.notes))}
          <td class="px-geo">${esc(asStr(px.region) || "-")}${asStr(px.ip) ? ` <span class="px-ip mono">${esc(asStr(px.ip))}</span>` : ""}</td>
          <td>${statusCell}</td>
          ${pxBoundCell(bound)}
          ${pxProjectCell(bound)}
          <td class="col-sticky-right">
            ${pxTestBtn("data-px-test", px.id, poolBusy)}
            ${rotOn && poolHasRefresh(px) ? pxRotateBtn("data-px-rotate", px.id, state.rotatingProxy.has(rotKey("pool", px.id))) : ""}
            <button class="btn xs ghost" data-px-copy="${esc(px.id)}">复制</button>
            <button class="btn xs danger" data-px-del="${esc(px.id)}">删除</button>
          </td>
        </tr>`);
    }

    // 2. Profile-bound proxies from SQLite (strictly escaped, bracket-normalized & multi-profile aggregated!)
    for (const p of state.profiles) {
      const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
      const sc = asLow(px.scheme, "none");
      const cleanH = A.stripHostBrackets(asStr(px.host));
      const pt = asStr(px.port);
      const u = asStr(px.username);
      if (!sc || sc === "none" || !cleanH) continue;
      const key = `${sc}|${cleanH}|${pt}|${u}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const boundProfs = state.profiles.filter((bp) =>
        asLow(bp.proxy?.scheme, "none") === sc &&
        A.stripHostBrackets(asStr(bp.proxy?.host)) === cleanH &&
        asStr(bp.proxy?.port) === pt &&
        asStr(bp.proxy?.username) === u
      );
      const lat = safeGet(state.proxyLatency, p.id, null);
      const geo = getProfileGeo(p);
      const badRow = hasIncompleteProxy(p);
      const profBusy = state.testingProxyIds.has(p.id);
      // 刷新代理 IP here too when a window on this proxy has a rotation URL (the first such window's).
      const rotWin = rotOn ? boundProfs.find((bp) => hasValidProxy(bp) && hasRefreshUrl(bp.id)) : null;
      const hostDisp = cleanH.includes(":") ? `[${cleanH}]:${pt}` : `${cleanH}:${pt}`;
      const statusHtml = badRow
        ? `<span class="lat-err">配置异常</span>`
        : boundProfs.some((bp) => state.testingProxyIds.has(bp.id))
          ? PX_TESTING
        : lat
          ? `<span class="${lat.ok ? "lat-ok" : "lat-err"}"${!lat.ok && lat.err ? ` data-tip="${esc(`检测失败：${lat.err}`)}" data-tip-delay="0"` : ""}>${esc(lat.label)}</span>`
          : PX_PENDING;
      rows.push(`
        <tr>
          <td><span class="px-scheme">${esc(sc.toUpperCase())}</span></td>
          ${pxHostCell(hostDisp, u, "")}
          <td class="px-geo">${geo ? esc(geoLabel(geo)) : "-"}${asStr(geo?.ip) ? ` <span class="px-ip mono">${esc(asStr(geo?.ip))}</span>` : ""}</td>
          <td>${statusHtml}</td>
          ${pxBoundCell(boundProfs)}
          ${pxProjectCell(boundProfs)}
          <td class="col-sticky-right">
            ${pxTestBtn("data-px-prof-test", asStr(p.id), profBusy)}
            ${rotWin ? pxRotateBtn("data-px-prof-rotate", asStr(rotWin.id), state.rotatingProxy.has(rotKey("win", rotWin.id))) : ""}
            <button class="btn xs ghost" data-px-prof-edit="${esc(asStr(p.id))}">编辑</button>
          </td>
        </tr>`);
    }

    const tb = $("#proxies-tbody");
    const ae = document.activeElement;
    const focusAttr = ae && tb.contains(ae) ? PX_ROT_ATTRS.find((a) => ae.hasAttribute(a)) : "";
    const focusVal = focusAttr ? ae.getAttribute(focusAttr) : "";
    tb.innerHTML = rows.join("") || `<tr class="px-empty-row"><td colspan="7">暂无已配置代理 IP，点击右上角「批量添加代理 IP」或在窗口国旗菜单中配置。</td></tr>`;
    if (focusAttr) {
      const el = tb.querySelector(`[${focusAttr}="${CSS.escape(focusVal)}"]`);
      if (el) { try { el.focus({ preventScroll: true }); } catch {} }
    }
  }

  // An account without a usable 2FA secret shows a plain note, not a ticking countdown for a code
  // that does not exist.
  // (pending: the seed is in the vault but not loaded, which is not the same as none.)
  function totpOffCard(secret, pending = false) {
    const has = Boolean(asStr(secret).trim());
    const text = pending ? `${vaultDownWord()}，2FA 密钥未载入` : has ? "2FA 密钥无效，请重新录入" : "未配置 2FA 密钥";
    return `<div class="totp-card is-off${pending ? " is-pending" : ""}"><div><div class="totp-lbl">实时 2FA 验证码</div><div class="totp-off">${esc(text)}</div></div></div>`;
  }

  // While the vault cannot be read, the 平台账号 / 代理 IP pages say so in their header (saved secrets
  // are not loaded; new ones stay in memory only), not just in one passing toast.
  function renderVaultNotes() {
    const vs = A.getVaultState();
    const down = vs.state === "unavailable";
    const text = !down ? "" : vs.permanent
      ? "当前引擎不支持或拒绝读取加密存储：已保存的密码 / 2FA 密钥无法载入，新填写的只保存在本页内存中，刷新后需重新填写。"
      : "加密存储暂不可用：已保存的密码 / 2FA 密钥暂未载入，新填写的暂存在本页内存中，恢复连接后自动载入并保存。";
    $$(".vault-note").forEach((n) => {
      n.classList.toggle("hidden", !down);
      const t = n.querySelector(".wb-txt");
      if (t) t.textContent = text;
    });
  }

  async function renderAccountsView() {
    const seq = ++state.acctRenderSeq;
    const accts = A.getExtras().accounts || [];
    renderVaultNotes();
    const cards = await Promise.all(accts.map(async (ac) => {
      const t = await A.computeTotp(ac.secret2fa);
      const tfaPending = !t.valid && A.secretPending("acct", ac.id, "secret2fa");
      const prof = state.profiles.find((p) => p.id === ac.profileId);
      const circ = 2 * Math.PI * 13;
      const period = t.period || 30;
      const codeDisp = t.valid ? `${t.code.slice(0, Math.ceil(t.code.length / 2))} ${t.code.slice(Math.ceil(t.code.length / 2))}` : t.code;
      return `
        <div class="s-card">
          <div class="card-head"><strong class="card-title">${KEY_SVG}<span class="truncate">${esc(asStr(ac.platform))}</span></strong>${prof ? `<span class="chip" title="${esc(asStr(prof.name))}"><span class="truncate">${esc(asStr(prof.name))}</span></span>` : `<span class="chip muted">未绑定</span>`}</div>
          <div class="card-desc truncate">${esc(asStr(ac.username))}</div>
          ${t.valid ? `
          <div class="totp-card" data-totp-acct="${esc(asStr(ac.id))}">
            <div><div class="totp-lbl">实时 2FA 验证码</div><div class="totp-code">${esc(codeDisp)}</div></div>
            <div style="display:flex;align-items:center;gap:6px"><span class="totp-rem">${t.remaining}s</span><svg class="totp-ring" viewBox="0 0 32 32"><circle class="totp-ring-bg" cx="16" cy="16" r="13"/><circle class="totp-ring-fg" cx="16" cy="16" r="13" stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${(circ * (1 - t.remaining / period)).toFixed(1)}"/></svg></div>
          </div>` : totpOffCard(ac.secret2fa, tfaPending)}
          <div class="card-actions"><button class="btn xs" data-ac-u="${esc(ac.id)}">复制账号</button><button class="btn xs" data-ac-p="${esc(ac.id)}">复制密码</button><button class="btn xs soft" data-ac-2="${esc(ac.id)}"${t.valid || tfaPending ? "" : " disabled"}>复制 2FA</button><button class="btn xs danger" style="margin-left:auto" data-ac-d="${esc(ac.id)}">删除</button></div>
        </div>`;
    }));
    if (seq !== state.acctRenderSeq) return;
    $("#accounts-grid").innerHTML = cards.join("") || `<div class="empty-state page-empty"><span class="empty-ill" aria-hidden="true">${EMPTY_ILL.accounts}</span><div class="empty-title">暂无平台账号</div><div class="empty-desc">添加登录凭证与实时 2FA 验证码；密码和 2FA 密钥保存在引擎加密存储中</div><div class="empty-actions"><button type="button" class="btn primary" data-ac-add="1">添加平台账号</button></div></div>`;
  }

  function renderExtensionsView() {
    const ex = A.getExtras();
    $("#bm-tree").innerHTML = (ex.bookmarks || []).map((b) => `<div class="bm-item"><span class="bm-ic">${BOOKMARK_SVG}</span><strong class="truncate" style="max-width:160px">${esc(asStr(b.title))}</strong><span class="bm-url">${esc(asStr(b.url))}</span><button type="button" class="micro-btn del-btn" data-del-bm="${esc(b.id)}" aria-label="删除书签" data-tip="删除书签">${X_SM_SVG}</button></div>`).join("");
    $("#ext-list").innerHTML = (ex.extensions || []).map((e) => `<div class="bm-item"><input type="checkbox" class="cb" data-toggle-ext="${esc(e.id)}" ${e.enabled ? "checked" : ""} /><div style="flex:1;min-width:0"><strong>${esc(asStr(e.name))}</strong><div class="card-mono">${esc(asStr(e.desc))}</div></div><button type="button" class="micro-btn del-btn" data-del-ext="${esc(e.id)}" aria-label="删除扩展路径" data-tip="删除扩展路径">${X_SM_SVG}</button></div>`).join("") || `<div class="page-empty-sm">暂无本地扩展路径预设</div>`;
  }

  // --------------------------------------------------------------------------
  // Multi-Window Arrangement & Input Synchronizer (v2.3.0+, #pv-sync + #sync-float-bar)
  // --------------------------------------------------------------------------
  const SYNC_LAYOUT_ZH = Object.freeze({
    grid: "自动网格",
    horizontal: "横向并排",
    vertical: "纵向堆叠",
    cascade: "阶梯层叠",
  });
  const SYNC_SKIP_REASON_ZH = Object.freeze({
    not_running: "未运行",
    headless: "无头模式",
    no_window: "无可见窗口",
    minimized_skipped: "已最小化跳过",
  });
  const SYNC_STOP_REASON_ZH = Object.freeze({
    hotkey_stop: "已通过紧急快捷键停止键鼠同步",
    master_closed: "主控窗口已关闭，键鼠同步已自动停止",
    master_stopped: "主控窗口已停止，键鼠同步已自动停止",
    stop_all: "全部窗口已关闭，键鼠同步已自动停止",
    shutdown: "引擎正在关闭，键鼠同步已停止",
    no_slaves: "所有从窗已退出，键鼠同步已自动停止",
  });
  const UNSAFE_BCAST_SCHEME_RE = /^(?:javascript|file|chrome|edge|data|vbscript|blob|view-source|ws|wss):/i;

  function clampSyncInt(val, min, max, fallback) {
    if (val === null || val === undefined || val === "") return fallback;
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, Math.round(n)));
  }

  function ensureSyncExtras() {
    const ex = A.getExtras();
    if (!ex.sync || typeof ex.sync !== "object" || Array.isArray(ex.sync)) {
      ex.sync = { active: false, masterId: "", selectedIds: [] };
    }
    if (!Array.isArray(ex.sync.selectedIds)) ex.sync.selectedIds = [];
    if (typeof ex.sync.masterId !== "string") ex.sync.masterId = "";
    const ar = ex.sync.arrange && typeof ex.sync.arrange === "object" && !Array.isArray(ex.sync.arrange) ? ex.sync.arrange : {};
    ex.sync.arrange = {
      layout: SYNC_LAYOUT_ZH[ar.layout] ? ar.layout : "grid",
      cols: ar.cols === null || ar.cols === undefined || ar.cols === "" ? null : clampSyncInt(ar.cols, 1, 16, null),
      rows: ar.rows === null || ar.rows === undefined || ar.rows === "" ? null : clampSyncInt(ar.rows, 1, 16, null),
      gap: clampSyncInt(ar.gap, 0, 64, 8),
      padding: clampSyncInt(ar.padding, 0, 200, 0),
      monitorIndex: clampSyncInt(ar.monitorIndex, 0, 64, 0),
      monitorMode: ar.monitorMode === "active" ? "active" : "index",
      fillLastRow: Boolean(ar.fillLastRow),
      restoreMinimized: typeof ar.restoreMinimized === "boolean" ? ar.restoreMinimized : true,
      bringToFront: Boolean(ar.bringToFront),
      compensateDwmBorder: typeof ar.compensateDwmBorder === "boolean" ? ar.compensateDwmBorder : true,
    };
    const op = ex.sync.options && typeof ex.sync.options === "object" && !Array.isArray(ex.sync.options) ? ex.sync.options : {};
    ex.sync.options = {
      mouseClick: typeof op.mouseClick === "boolean" ? op.mouseClick : true,
      mouseMove: typeof op.mouseMove === "boolean" ? op.mouseMove : true,
      mouseWheel: typeof op.mouseWheel === "boolean" ? op.mouseWheel : true,
      keyboard: typeof op.keyboard === "boolean" ? op.keyboard : true,
      navigation: typeof op.navigation === "boolean" ? op.navigation : false,
      jitterDelayMs: clampSyncInt(op.jitterDelayMs, 0, 500, 35),
      jitterPx: clampSyncInt(op.jitterPx, 0, 12, 2),
      moveThrottleMs: clampSyncInt(op.moveThrottleMs, 16, 200, 33),
    };
    return ex.sync;
  }

  function profileProtoLabel(p) {
    const ap = asLow(p?.status?.automationProtocol);
    if (ap === "juggler") return "Firefox";
    if (ap === "cdp") return "Chroma";
    const bp = asLow(p?.fingerprint?.browser?.product || p?.browserProduct);
    return bp === "firefox" ? "Firefox" : "Chroma";
  }

  function profileNameById(id) {
    const low = asLow(id);
    const p = state.profiles.find((x) => asLow(x.id) === low);
    return p ? asStr(p.name, p.id) : asStr(id, "—");
  }

  function syncApiErrText(err, fallback = "操作失败") {
    const code = asStr(err?.data?.code);
    if (code === "master_not_running") return "主控窗口未运行，请先启动主控窗口";
    if (code === "master_no_window") return "主控窗口无可见桌面窗口（可能为无头模式），请改用可见窗口或取消勾选「启用桌面键鼠钩子」";
    if (code === "no_running_slaves") return "没有运行中的从窗可同步，请先启动并勾选至少 1 个从窗";
    if (code === "hooks_unsupported") return "当前系统不支持桌面键鼠钩子，请取消勾选「启用桌面键鼠钩子」以仅使用广播/接口模式";
    if (code === "sync_not_active") return "当前未启动键鼠同步会话";
    if (code === "invalid_url") return "网址无效：仅支持 http://、https:// 或 about:blank";
    if (code === "not_running") return "该窗口当前未运行";
    if (code === "headless") return "无头模式窗口没有可见桌面窗体，无法聚焦或排列";
    if (code === "no_window") return "暂未检测到该窗口的可见桌面窗体，请稍后重试";
    if (code === "invalid_monitor") return "目标显示器编号无效，请刷新显示器列表";
    if (code === "windows_only") return "该功能仅支持 Windows 桌面环境";
    return asStr(err?.data?.error || err?.message, fallback) || fallback;
  }

  function stopSyncStatusPoll() {
    if (state.syncLive.pollTimer) {
      clearInterval(state.syncLive.pollTimer);
      state.syncLive.pollTimer = 0;
    }
  }

  function startSyncStatusPoll() {
    if (state.syncLive.pollTimer || !cap("windowSync") || document.hidden) return;
    state.syncLive.pollTimer = setInterval(() => {
      refreshSyncStatus(true);
    }, 1500);
  }

  function applySyncStatus(res, notifyStop = true) {
    const prevActive = Boolean(state.syncLive.wasActive);
    state.syncLive.status = res && typeof res === "object" ? res : null;
    const isActive = Boolean(state.syncLive.status?.active);
    state.syncLive.wasActive = isActive;
    if (state.health && typeof state.health === "object") state.health.syncActive = isActive;
    if (isActive) {
      state.syncLive.lastStopKey = "";
      startSyncStatusPoll();
    } else {
      stopSyncStatusPoll();
      const reason = asStr(state.syncLive.status?.stopReason);
      const stopKey = `${asStr(state.syncLive.status?.sessionId)}:${reason}`;
      if (notifyStop && prevActive && reason && reason !== "user" && reason !== "api" && reason !== "api_stop" && reason !== "replaced" && state.syncLive.lastStopKey !== stopKey) {
        state.syncLive.lastStopKey = stopKey;
        const msg = SYNC_STOP_REASON_ZH[reason] || `键鼠同步已停止（${reason}）`;
        toast(msg, "warn");
      }
    }
    renderSyncFloatBar();
    if (state.activeNav === "sync") renderSyncView();
    if ($("#nav-sync-tag") && state.loaded) {
      const selLen = Array.isArray(A.getExtras().sync?.selectedIds) ? A.getExtras().sync.selectedIds.length : 0;
      $("#nav-sync-tag").classList.toggle("hidden", selLen === 0 && !isActive);
    }
  }

  async function refreshSyncStatus(silent = true) {
    if (!cap("windowSync") || state.syncLive.pollInFlight) return null;
    state.syncLive.pollInFlight = true;
    try {
      const res = await A.getSyncStatus({ timeoutMs: 4000 });
      applySyncStatus(res, true);
      return res;
    } catch (e) {
      if (!silent) toast(syncApiErrText(e, "获取同步状态失败"), "err");
      if (e?.status === 404 || e?.status === 405) stopSyncStatusPoll();
      return null;
    } finally {
      state.syncLive.pollInFlight = false;
    }
  }

  function reconcileSyncFromHealth(health) {
    if (!cap("windowSync")) {
      stopSyncStatusPoll();
      state.syncLive.status = null;
      state.syncLive.wasActive = false;
      renderSyncFloatBar();
      return;
    }
    const hActive = Boolean(health?.syncActive);
    if (hActive) {
      startSyncStatusPoll();
      if (!state.syncLive.status?.active) refreshSyncStatus(true);
    } else if (state.syncLive.status?.active || state.syncLive.wasActive || state.syncLive.pollTimer) {
      stopSyncStatusPoll();
      refreshSyncStatus(true);
    }
    renderSyncFloatBar();
  }

  async function loadSyncMonitors(silent = true) {
    if (!cap("windowArrange") || state.syncLive.monitorsLoading) return;
    state.syncLive.monitorsLoading = true;
    try {
      const res = await A.listMonitors();
      state.syncLive.monitors = Array.isArray(res?.monitors) ? res.monitors : [];
      state.syncLive.monitorsLoaded = true;
      if (state.activeNav === "sync") renderSyncView();
      if (!silent) toast(`已检测到 ${state.syncLive.monitors.length} 台显示器`);
    } catch (e) {
      if (!silent) toast(syncApiErrText(e, "获取显示器列表失败"), "err");
    } finally {
      state.syncLive.monitorsLoading = false;
    }
  }

  function renderSyncFloatBar() {
    const bar = $("#sync-float-bar");
    if (!bar) return;
    const live = state.syncLive.status;
    const isActive = Boolean(cap("windowSync") && (live?.active || state.health?.syncActive));
    bar.classList.toggle("open", isActive);
    if (!isActive) {
      bar.classList.remove("is-paused");
      return;
    }
    const paused = Boolean(live?.paused);
    bar.classList.toggle("is-paused", paused);
    const masterEl = $("#sfb-master");
    const metaEl = $("#sfb-meta");
    const pauseBtn = $("#btn-sfb-pause");
    const stopBtn = $("#btn-sfb-stop");
    const hkEl = $("#sfb-hotkey");
    const slaveCnt = Array.isArray(live?.slaves) ? live.slaves.length : 0;
    if (masterEl) masterEl.textContent = live?.masterId ? `主控：${profileNameById(live.masterId)}` : "键鼠同步中";
    if (metaEl) metaEl.textContent = paused ? `已暂停 · ${slaveCnt} 从窗` : `同步中 · ${slaveCnt} 从窗`;
    if (pauseBtn) {
      pauseBtn.textContent = paused ? "继续" : "暂停";
      pauseBtn.disabled = state.syncLive.busy;
    }
    if (stopBtn) stopBtn.disabled = state.syncLive.busy;
    if (hkEl) hkEl.textContent = asStr(live?.stopHotkey, "Ctrl+Alt+Shift+S");
  }

  function renderSyncView() {
    const sync = ensureSyncExtras();
    const visIds = new Set(state.profiles.map((p) => p.id));
    sync.selectedIds = (sync.selectedIds || []).filter((id) => visIds.has(id));
    if (sync.masterId && !visIds.has(sync.masterId)) sync.masterId = "";
    const sel = new Set(sync.selectedIds);
    const live = state.syncLive.status;
    const isActive = Boolean(cap("windowSync") && live?.active);
    const isPaused = Boolean(isActive && live?.paused);
    const effectiveMasterId = isActive ? asLow(live.masterId) : asLow(sync.masterId);
    const canArrange = cap("windowArrange");
    const canSync = cap("windowSync");
    const healthKnown = Boolean(state.health);
    const hooksSupported = live?.hooksSupported !== false;
    const hooksEl = $("#sync-opt-hooks");
    const wantHooks = hooksEl ? (hooksSupported && hooksEl.checked) : hooksSupported;

    // Preserved batch-control counts, pill & disabled semantics
    $("#sync-checked-cnt").textContent = String(sel.size);
    const runProfiles = state.profiles.filter((p) => p.status?.state === "Running");
    const runSelProfiles = runProfiles.filter((p) => sel.has(p.id));
    const runSel = runSelProfiles.length;
    $("#sync-status-pill").textContent = `${runSel} / ${sel.size} 运行中`;
    $("#sync-status-pill").className = runSel > 0 ? "status-chip run" : "status-chip";
    const noSel = sel.size === 0;
    const noRun = runSel === 0;
    $("#btn-sync-batch-start").disabled = noSel;
    $("#btn-sync-batch-stop").disabled = noRun;
    $("#btn-sync-copy-ws").disabled = noRun;
    $$('#pv-sync [data-sync-act]').forEach((b) => { b.disabled = b.dataset.syncAct === "stopAll" ? noRun : noSel; });

    // Left panel: window list with inline master / focus actions + protocol & headless tags
    $("#sync-win-list").innerHTML = state.profiles.map((p) => {
      const running = p.status?.state === "Running";
      const headless = Boolean(p.status?.headless);
      const isMaster = effectiveMasterId && asLow(p.id) === effectiveMasterId;
      const proto = profileProtoLabel(p);
      const rowCls = `sync-win-row${sel.has(p.id) ? " is-selected" : ""}${isMaster ? " is-master" : ""}`;
      let masterBtn = "";
      if (isMaster) {
        masterBtn = `<button type="button" class="sync-mini-btn is-master" data-sync-master="${esc(p.id)}"${isActive ? " disabled" : ""} title="${isActive ? "当前运行中的主控窗口" : "点击取消主控"}">主控</button>`;
      } else if (running && canSync && !isActive) {
        const disHeadless = headless && wantHooks;
        masterBtn = `<button type="button" class="sync-mini-btn" data-sync-master="${esc(p.id)}"${disHeadless ? ` disabled data-tip="无头窗口请先取消勾选「启用桌面键鼠钩子」"` : ""}>设为主控</button>`;
      }
      const focusBtn = running && !headless && canArrange
        ? `<button type="button" class="sync-mini-btn" data-sync-focus="${esc(p.id)}" aria-label="聚焦 ${esc(asStr(p.name, "窗口"))}">聚焦</button>`
        : "";
      return `
      <div class="${rowCls}" data-sync-row="${esc(p.id)}">
        <input type="checkbox" class="cb" data-sync-cb="${esc(p.id)}" ${sel.has(p.id) ? "checked" : ""} aria-label="${esc(asStr(p.name, "Profile"))}" />
        <div class="sync-win-info">
          <div class="truncate sync-win-name">${esc(asStr(p.name, "Profile"))}</div>
          <div class="sync-win-meta">
            <span class="status-chip${running ? " run" : ""}">${running ? "运行中" : "未打开"}</span>
            <span class="sync-proto-tag">${esc(proto)}</span>
            ${headless ? `<span class="sync-headless-tag">无头</span>` : ""}
          </div>
        </div>
        ${(masterBtn || focusBtn) ? `<div class="sync-row-acts">${masterBtn}${focusBtn}</div>` : ""}
      </div>`;
    }).join("") || `<div class="page-empty-sm">暂无窗口</div>`;

    // Card 1: Window Arrangement / One-Click Tiling
    const arrDeg = $("#sync-arr-degraded");
    const arrCtrl = $("#sync-arr-controls");
    if (arrDeg) arrDeg.classList.toggle("hidden", !healthKnown || canArrange);
    if (arrCtrl) {
      arrCtrl.classList.toggle("is-disabled", !canArrange);
      const ar = sync.arrange;
      $$("#sync-arr-controls [data-sync-layout]").forEach((btn) => {
        const active = btn.dataset.syncLayout === ar.layout;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-pressed", String(active));
        btn.disabled = !canArrange || state.syncLive.busy;
      });
      const monSel = $("#sync-arr-monitor");
      const mons = state.syncLive.monitors;
      if (monSel) {
        const monItems = mons.length
          ? [
              ...mons.map((m) => [
                String(m.index),
                `显示器 ${Number(m.index) + 1}${m.isPrimary ? "（主屏）" : ""} · ${Number(m.workArea?.width || m.bounds?.width || 0)}×${Number(m.workArea?.height || m.bounds?.height || 0)}`,
              ]),
              ["active", "跟随首个窗口所在显示器"],
            ]
          : [["0", "主显示器 (0)"], ["active", "跟随首个窗口所在显示器"]];
        const sig = JSON.stringify(monItems);
        if (monSel.dataset.sig !== sig) {
          monSel.innerHTML = monItems.map(([val, lbl]) => `<option value="${esc(val)}">${esc(lbl)}</option>`).join("");
          monSel.dataset.sig = sig;
        }
        const wantMonVal = ar.monitorMode === "active" ? "active" : String(ar.monitorIndex);
        if (monItems.some(([v]) => v === wantMonVal)) monSel.value = wantMonVal;
        else monSel.value = monItems[0]?.[0] || "0";
        monSel.disabled = !canArrange;
      }
      const monChip = $("#sync-arr-monitor-chip");
      if (monChip) {
        monChip.textContent = !canArrange
          ? "需 v2.3.0+"
          : mons.length
            ? `${mons.length} 台显示器`
            : "主显示器";
      }
      const refreshMonBtn = $("#btn-sync-arr-refresh-mon");
      if (refreshMonBtn) refreshMonBtn.disabled = !canArrange || state.syncLive.monitorsLoading;
      const colsSel = $("#sync-arr-cols");
      if (colsSel) {
        colsSel.value = ar.cols === null ? "" : String(ar.cols);
        colsSel.disabled = !canArrange || ar.layout !== "grid";
      }
      const gapEl = $("#sync-arr-gap");
      if (gapEl) {
        if (document.activeElement !== gapEl) gapEl.value = String(ar.gap);
        gapEl.disabled = !canArrange;
      }
      const padEl = $("#sync-arr-padding");
      if (padEl) {
        if (document.activeElement !== padEl) padEl.value = String(ar.padding);
        padEl.disabled = !canArrange;
      }
      const restEl = $("#sync-arr-restore");
      if (restEl) { restEl.checked = Boolean(ar.restoreMinimized); restEl.disabled = !canArrange; }
      const fillEl = $("#sync-arr-fill-last");
      if (fillEl) { fillEl.checked = Boolean(ar.fillLastRow); fillEl.disabled = !canArrange || ar.layout !== "grid"; }

      const runDeskAll = runProfiles.filter((p) => !p.status?.headless).length;
      const runDeskSel = runSelProfiles.filter((p) => !p.status?.headless).length;
      const applyBtn = $("#btn-sync-arrange-apply");
      if (applyBtn) {
        applyBtn.textContent = runDeskSel > 0
          ? `一键排列已选 (${runDeskSel})`
          : runDeskAll > 0
            ? `一键排列全部运行中 (${runDeskAll})`
            : "一键排列已选";
        applyBtn.disabled = !canArrange || state.syncLive.busy || (runDeskSel === 0 && runDeskAll === 0);
      }
    }

    // Card 2: Multi-Window Input Synchronizer
    const ctrlDeg = $("#sync-ctrl-degraded");
    const ctrlWrap = $("#sync-ctrl-controls");
    if (ctrlDeg) ctrlDeg.classList.toggle("hidden", !healthKnown || canSync);
    const liveChip = $("#sync-live-chip");
    const activeSlaves = Array.isArray(live?.slaves) ? live.slaves : [];
    if (liveChip) {
      if (!canSync && healthKnown) {
        liveChip.textContent = "不支持";
        liveChip.className = "status-chip";
      } else if (isActive && isPaused) {
        liveChip.textContent = `已暂停 · ${activeSlaves.length} 从窗`;
        liveChip.className = "status-chip is-paused";
      } else if (isActive) {
        liveChip.textContent = `同步中 · ${activeSlaves.length} 从窗`;
        liveChip.className = "status-chip run";
      } else {
        liveChip.textContent = "未启动";
        liveChip.className = "status-chip";
      }
    }
    if (ctrlWrap) {
      ctrlWrap.classList.toggle("is-disabled", !canSync);
      const effMasterProf = state.profiles.find((p) => asLow(p.id) === effectiveMasterId);
      const masterRunning = effMasterProf?.status?.state === "Running";
      const previewSlaves = isActive
        ? activeSlaves.map((s) => s.profileId)
        : runSelProfiles.map((p) => p.id).filter((id) => asLow(id) !== effectiveMasterId);
      const autoCandidate = !effectiveMasterId || !masterRunning
        ? runSelProfiles.find((p) => !wantHooks || !p.status?.headless)
        : null;
      const mLbl = $("#sync-master-lbl");
      if (mLbl) {
        if (isActive && live?.masterId) {
          mLbl.textContent = `${profileNameById(live.masterId)}${live.captureHooks ? "" : "（仅广播模式）"}`;
        } else if (effMasterProf && masterRunning) {
          mLbl.textContent = asStr(effMasterProf.name, effMasterProf.id);
        } else if (effMasterProf && !masterRunning) {
          mLbl.textContent = `${asStr(effMasterProf.name, effMasterProf.id)}（未运行）`;
        } else if (autoCandidate && runSelProfiles.length >= 2) {
          mLbl.textContent = `${asStr(autoCandidate.name, autoCandidate.id)}（自动默认）`;
        } else {
          mLbl.textContent = "未指定（在左侧点击「设为主控」）";
        }
      }
      const sLbl = $("#sync-slave-lbl");
      if (sLbl) {
        const cnt = isActive
          ? activeSlaves.length
          : (effMasterProf && masterRunning ? previewSlaves.length : (autoCandidate ? Math.max(0, runSelProfiles.length - 1) : 0));
        sLbl.textContent = `从窗 ${cnt} 个`;
      }
      const statsEl = $("#sync-stats-lbl");
      if (statsEl) {
        if (isActive && live?.stats) {
          const capN = Number(live.stats.eventsCaptured) || 0;
          const dspN = Number(live.stats.eventsDispatched) || 0;
          const drpN = Number(live.stats.eventsDropped) || 0;
          statsEl.textContent = `捕获 ${capN} · 分发 ${dspN}${drpN ? ` · 丢弃 ${drpN}` : ""}`;
          statsEl.classList.remove("hidden");
        } else {
          statsEl.textContent = "";
          statsEl.classList.add("hidden");
        }
      }
      const stopHk = $("#sync-stop-hk");
      const pauseHk = $("#sync-pause-hk");
      if (stopHk) stopHk.textContent = asStr(live?.stopHotkey, "Ctrl+Alt+Shift+S");
      if (pauseHk) pauseHk.textContent = asStr(live?.pauseHotkey, "Ctrl+Alt+Shift+P");

      const canStartNow = canSync && !isActive && !state.syncLive.busy && (
        (masterRunning && previewSlaves.length >= 1) ||
        (Boolean(autoCandidate) && runSelProfiles.length >= 2)
      );
      const startBtn = $("#btn-sync-start");
      const pauseBtn = $("#btn-sync-pause");
      const stopBtn = $("#btn-sync-stop");
      if (startBtn) {
        startBtn.disabled = !canStartNow;
        const span = $("span", startBtn);
        if (span) span.textContent = isActive ? "同步运行中" : "开始同步";
      }
      if (pauseBtn) {
        pauseBtn.classList.toggle("hidden", !isActive);
        pauseBtn.textContent = isPaused ? "继续同步" : "暂停同步";
        pauseBtn.disabled = !canSync || !isActive || state.syncLive.busy;
      }
      if (stopBtn) stopBtn.disabled = !canSync || !isActive || state.syncLive.busy;

      const op = isActive && live?.options ? { ...sync.options, ...live.options } : sync.options;
      const setChk = (id, val, dis) => {
        const el = $(id);
        if (!el) return;
        el.checked = Boolean(val);
        el.disabled = Boolean(dis);
      };
      setChk("#sync-opt-click", op.mouseClick, !canSync);
      setChk("#sync-opt-move", op.mouseMove, !canSync);
      setChk("#sync-opt-wheel", op.mouseWheel, !canSync);
      setChk("#sync-opt-key", op.keyboard, !canSync);
      setChk("#sync-opt-nav", op.navigation, !canSync);
      if (hooksEl) {
        if (!hooksSupported) hooksEl.checked = false;
        else if (isActive) hooksEl.checked = Boolean(live?.captureHooks);
        hooksEl.disabled = !canSync || !hooksSupported || isActive;
      }
      const setNum = (id, val) => {
        const el = $(id);
        if (!el) return;
        if (document.activeElement !== el) el.value = String(val);
        el.disabled = !canSync;
      };
      setNum("#sync-opt-jitter-ms", clampSyncInt(op.jitterDelayMs, 0, 500, 35));
      setNum("#sync-opt-jitter-px", clampSyncInt(op.jitterPx, 0, 12, 2));
      setNum("#sync-opt-throttle-ms", clampSyncInt(op.moveThrottleMs, 16, 200, 33));

      const slWrap = $("#sync-slaves-wrap");
      const slList = $("#sync-slaves-list");
      if (slWrap && slList) {
        slWrap.classList.toggle("hidden", !isActive);
        if (isActive) {
          slList.innerHTML = activeSlaves.length
            ? activeSlaves.map((sl) => {
                const st = asLow(sl.state);
                const cls = st === "connected" ? "is-ok" : st === "error" ? "is-err" : "is-wait";
                const protoTxt = asLow(sl.protocol) === "juggler" ? "Juggler" : "CDP";
                const vp = sl.viewport && sl.viewport.width && sl.viewport.height
                  ? `${Math.round(Number(sl.viewport.width))}×${Math.round(Number(sl.viewport.height))}`
                  : "";
                const errTxt = asStr(sl.lastError).trim();
                const name = profileNameById(sl.profileId);
                const dsp = Number(sl.dispatched) || 0;
                return `<span class="sync-slave-chip ${cls}"${errTxt ? ` title="${esc(errTxt)}"` : ""}>
                  <span class="sync-slave-dot" aria-hidden="true"></span>
                  <span class="sync-slave-name">${esc(name)}</span>
                  <span class="sync-slave-meta">${esc(protoTxt)}${vp ? ` ${esc(vp)}` : ""} · ${dsp}</span>
                  ${errTxt ? `<span class="sync-slave-err">${esc(errTxt)}</span>` : ""}
                </span>`;
              }).join("")
            : `<span class="sync-note">暂无已连接从窗</span>`;
        }
      }
    }

    // Card 3: Broadcast URL / Tabs / IME Text
    const bcDeg = $("#sync-bcast-degraded");
    const bcWrap = $("#sync-bcast-controls");
    if (bcDeg) bcDeg.classList.toggle("hidden", !healthKnown || canSync);
    if (bcWrap) {
      bcWrap.classList.toggle("is-disabled", !canSync);
      const hasTargets = isActive || runSel > 0;
      const dis = !canSync || !hasTargets || state.syncLive.bcastBusy;
      const urlEl = $("#sync-bcast-url");
      const txtEl = $("#sync-bcast-text");
      const incEl = $("#sync-bcast-inc-master");
      if (urlEl) urlEl.disabled = !canSync;
      if (txtEl) txtEl.disabled = !canSync;
      if (incEl) incEl.disabled = !canSync;
      const navBtn = $("#btn-sync-bcast-nav");
      const txtBtn = $("#btn-sync-bcast-text");
      if (navBtn) navBtn.disabled = dis;
      if (txtBtn) txtBtn.disabled = dis;
      $$("#sync-bcast-controls [data-sync-tab]").forEach((b) => { b.disabled = dis; });
    }
    renderSyncFloatBar();
  }

  function readArrangePrefsFromDom() {
    const sync = ensureSyncExtras();
    const ar = sync.arrange;
    const monVal = $("#sync-arr-monitor")?.value;
    if (monVal === "active") {
      ar.monitorMode = "active";
    } else if (monVal !== undefined && monVal !== "") {
      ar.monitorMode = "index";
      ar.monitorIndex = clampSyncInt(monVal, 0, 64, 0);
    }
    const colsVal = $("#sync-arr-cols")?.value;
    if (colsVal !== undefined) ar.cols = colsVal === "" ? null : clampSyncInt(colsVal, 1, 16, null);
    const gapVal = $("#sync-arr-gap")?.value;
    if (gapVal !== undefined) ar.gap = clampSyncInt(gapVal, 0, 64, 8);
    const padVal = $("#sync-arr-padding")?.value;
    if (padVal !== undefined) ar.padding = clampSyncInt(padVal, 0, 200, 0);
    const restEl = $("#sync-arr-restore");
    if (restEl) ar.restoreMinimized = Boolean(restEl.checked);
    const fillEl = $("#sync-arr-fill-last");
    if (fillEl) ar.fillLastRow = Boolean(fillEl.checked);
    return ar;
  }

  async function arrangeSelectedWindows(explicitIds = null) {
    if (!cap("windowArrange")) return toast("当前引擎版本不支持窗口排列，请升级至 v2.3.0+", "warn");
    if (state.syncLive.busy) return;
    const sync = ensureSyncExtras();
    const ar = explicitIds ? sync.arrange : readArrangePrefsFromDom();
    const payload = {
      layout: ar.layout,
      gap: ar.gap,
      padding: ar.padding,
      monitorMode: ar.monitorMode,
      monitorIndex: ar.monitorIndex,
      restoreMinimized: ar.restoreMinimized,
      fillLastRow: ar.layout === "grid" ? ar.fillLastRow : false,
      compensateDwmBorder: ar.compensateDwmBorder,
    };
    if (ar.layout === "grid" && ar.cols !== null) payload.cols = ar.cols;
    if (Array.isArray(explicitIds) && explicitIds.length) {
      const runIds = explicitIds.filter((id) => state.profiles.some((p) => p.id === id && p.status?.state === "Running"));
      if (!runIds.length) return toast("选中窗口均未运行，请先打开窗口", "warn");
      payload.profileIds = runIds;
    } else {
      const sel = new Set(sync.selectedIds || []);
      const selRun = state.profiles.filter((p) => sel.has(p.id) && p.status?.state === "Running" && !p.status?.headless).map((p) => p.id);
      if (selRun.length) payload.profileIds = selRun;
    }
    state.syncLive.busy = true;
    if (state.activeNav === "sync") renderSyncView();
    try {
      const res = await A.arrangeWindows(payload);
      const okN = Number(res?.arrangedCount) || 0;
      const skipN = Number(res?.skippedCount) || 0;
      const warns = Array.isArray(res?.warnings) ? res.warnings.filter((w) => typeof w === "string" && w.trim()) : [];
      const layName = SYNC_LAYOUT_ZH[res?.layout || ar.layout] || ar.layout;
      if (okN === 0) {
        const reasons = Array.from(new Set((Array.isArray(res?.results) ? res.results : [])
          .filter((r) => r?.status === "skipped" && r?.reason)
          .map((r) => SYNC_SKIP_REASON_ZH[r.reason] || r.reason)));
        toast(skipN ? `未排列任何窗口（跳过 ${skipN} 个：${reasons.join("、") || "不可用"}）` : "暂无可排列的运行中窗口", "warn");
      } else {
        const extra = [skipN ? `跳过 ${skipN} 个` : "", warns[0] ? warns[0] : ""].filter(Boolean).join("；");
        toast(`已按「${layName}」排列 ${okN} 个窗口${extra ? `（${extra}）` : ""}`, warns.length ? "warn" : "ok");
      }
    } catch (e) {
      toast(syncApiErrText(e, "窗口排列失败"), "err");
    } finally {
      state.syncLive.busy = false;
      if (state.activeNav === "sync") renderSyncView();
    }
  }

  async function focusSingleWindow(id) {
    if (!cap("windowArrange")) return toast("当前引擎版本不支持窗口聚焦，请升级至 v2.3.0+", "warn");
    try {
      const res = await A.focusWindow(id);
      toast(`已将「${profileNameById(id)}」置于前台${res?.restored ? "（已恢复最小化）" : ""}`);
    } catch (e) {
      toast(syncApiErrText(e, "聚焦窗口失败"), e?.status === 409 ? "warn" : "err");
    }
  }

  function readSyncOptionsFromDom() {
    const sync = ensureSyncExtras();
    const op = sync.options;
    const ck = (id, fb) => { const el = $(id); return el ? Boolean(el.checked) : fb; };
    op.mouseClick = ck("#sync-opt-click", op.mouseClick);
    op.mouseMove = ck("#sync-opt-move", op.mouseMove);
    op.mouseWheel = ck("#sync-opt-wheel", op.mouseWheel);
    op.keyboard = ck("#sync-opt-key", op.keyboard);
    op.navigation = ck("#sync-opt-nav", op.navigation);
    const jms = $("#sync-opt-jitter-ms")?.value;
    if (jms !== undefined) op.jitterDelayMs = clampSyncInt(jms, 0, 500, 35);
    const jpx = $("#sync-opt-jitter-px")?.value;
    if (jpx !== undefined) op.jitterPx = clampSyncInt(jpx, 0, 12, 2);
    const tms = $("#sync-opt-throttle-ms")?.value;
    if (tms !== undefined) op.moveThrottleMs = clampSyncInt(tms, 16, 200, 33);
    return { ...op };
  }

  async function pushHotSyncOptions(patch = {}) {
    if (!cap("windowSync") || !state.syncLive.status?.active) return;
    try {
      const res = await A.updateSyncOptions(patch);
      applySyncStatus(res, false);
    } catch (e) {
      toast(syncApiErrText(e, "更新同步选项失败"), "warn");
    }
  }

  async function handleStartSync() {
    if (!cap("windowSync")) return toast("当前引擎版本不支持跨窗键鼠同步，请升级至 v2.3.0+", "warn");
    if (state.syncLive.busy) return;
    const sync = ensureSyncExtras();
    const options = readSyncOptionsFromDom();
    const sel = new Set(sync.selectedIds || []);
    const runSel = state.profiles.filter((p) => sel.has(p.id) && p.status?.state === "Running");
    const hooksEl = $("#sync-opt-hooks");
    const captureHooks = hooksEl ? Boolean(hooksEl.checked && !hooksEl.disabled) : true;
    let masterId = asLow(sync.masterId);
    const masterProf = state.profiles.find((p) => asLow(p.id) === masterId && p.status?.state === "Running");
    if (!masterProf) {
      const auto = runSel.find((p) => !captureHooks || !p.status?.headless) || runSel[0];
      if (!auto) return toast("请先启动并勾选至少 2 个窗口（1 主控 + 至少 1 从窗）", "warn");
      masterId = auto.id;
      sync.masterId = masterId;
    }
    const chosenMaster = state.profiles.find((p) => asLow(p.id) === masterId);
    if (captureHooks && chosenMaster?.status?.headless) {
      return toast("主控窗口为无头模式：请改选可见桌面窗口，或取消勾选「启用桌面键鼠钩子」", "warn");
    }
    const slaveIds = runSel.map((p) => p.id).filter((id) => asLow(id) !== masterId);
    if (!slaveIds.length) return toast("请至少勾选 1 个运行中的从窗（主控以外）", "warn");

    A.saveExtras();
    state.syncLive.busy = true;
    renderSyncView();
    try {
      const res = await A.startSync({ masterId, slaveIds, captureHooks, options });
      applySyncStatus(res, false);
      const cnt = Array.isArray(res?.slaves) ? res.slaves.length : slaveIds.length;
      const skipCnt = Array.isArray(res?.skippedSlaves) ? res.skippedSlaves.length : 0;
      toast(`已启动跨窗同步：主控「${profileNameById(masterId)}」→ ${cnt} 个从窗${skipCnt ? `（跳过 ${skipCnt} 个未运行）` : ""}`);
    } catch (e) {
      toast(syncApiErrText(e, "启动同步失败"), e?.status === 409 ? "warn" : "err");
    } finally {
      state.syncLive.busy = false;
      renderSyncView();
    }
  }

  async function handlePauseSync() {
    if (!cap("windowSync") || !state.syncLive.status?.active || state.syncLive.busy) return;
    const nextPaused = !state.syncLive.status.paused;
    state.syncLive.busy = true;
    renderSyncFloatBar();
    if (state.activeNav === "sync") renderSyncView();
    try {
      const res = await A.pauseSync(nextPaused);
      applySyncStatus(res, false);
      toast(res?.paused ? "已暂停键鼠同步" : "已恢复键鼠同步");
    } catch (e) {
      toast(syncApiErrText(e, "切换暂停状态失败"), "err");
    } finally {
      state.syncLive.busy = false;
      renderSyncFloatBar();
      if (state.activeNav === "sync") renderSyncView();
    }
  }

  async function handleStopSync() {
    if (!cap("windowSync") || state.syncLive.busy) return;
    state.syncLive.busy = true;
    renderSyncFloatBar();
    if (state.activeNav === "sync") renderSyncView();
    try {
      const res = await A.stopSync();
      const st = res?.status && typeof res.status === "object" ? res.status : { active: false };
      applySyncStatus(st, false);
      toast("已停止跨窗键鼠同步");
    } catch (e) {
      toast(syncApiErrText(e, "停止同步失败"), "err");
    } finally {
      state.syncLive.busy = false;
      renderSyncFloatBar();
      if (state.activeNav === "sync") renderSyncView();
    }
  }

  function resolveBroadcastTargetOpts() {
    const includeMaster = Boolean($("#sync-bcast-inc-master")?.checked ?? true);
    if (state.syncLive.status?.active) {
      return { includeMaster };
    }
    const sync = ensureSyncExtras();
    const sel = new Set(sync.selectedIds || []);
    const masterId = asLow(sync.masterId);
    const ids = state.profiles
      .filter((p) => sel.has(p.id) && p.status?.state === "Running" && (includeMaster || asLow(p.id) !== masterId))
      .map((p) => p.id);
    if (includeMaster && masterId && !ids.includes(masterId)) {
      const mp = state.profiles.find((p) => asLow(p.id) === masterId && p.status?.state === "Running");
      if (mp) ids.unshift(mp.id);
    }
    return { profileIds: ids, includeMaster };
  }

  function isSafeBroadcastUrl(raw) {
    const s = String(raw || "").trim();
    if (!s || /[\x00-\x1f\x7f]/.test(s) || s.startsWith("-")) return false;
    if (UNSAFE_BCAST_SCHEME_RE.test(s)) return false;
    if (/^about:/i.test(s) && s.toLowerCase() !== "about:blank") return false;
    return true;
  }

  function summarizeBroadcastToast(label, res) {
    const list = Array.isArray(res?.results) ? res.results : [];
    const ok = list.filter((r) => r?.ok).length;
    const fail = list.length - ok;
    if (!list.length) toast(`${label}：无目标窗口`, "warn");
    else toast(fail ? `${label}完成：成功 ${ok} / 失败 ${fail}` : `${label}成功（${ok} 个窗口）`, fail ? "warn" : "ok");
  }

  async function handleBroadcastNavigate() {
    if (!cap("windowSync") || state.syncLive.bcastBusy) return;
    const url = asStr($("#sync-bcast-url")?.value).trim();
    if (!url) return toast("请输入要打开的网址", "warn");
    if (!isSafeBroadcastUrl(url)) return toast("仅支持 http://、https:// 或 about:blank 网址", "warn");
    const target = resolveBroadcastTargetOpts();
    if (Array.isArray(target.profileIds) && !target.profileIds.length) {
      return toast("请先勾选至少 1 个运行中的窗口", "warn");
    }
    state.syncLive.bcastBusy = true;
    renderSyncView();
    try {
      const res = await A.broadcastSyncNavigate({ url, ...target });
      summarizeBroadcastToast("广播打开网址", res);
    } catch (e) {
      toast(syncApiErrText(e, "广播打开网址失败"), e?.status === 400 ? "warn" : "err");
    } finally {
      state.syncLive.bcastBusy = false;
      renderSyncView();
    }
  }

  async function handleBroadcastTab(action) {
    if (!cap("windowSync") || state.syncLive.bcastBusy) return;
    const target = resolveBroadcastTargetOpts();
    if (Array.isArray(target.profileIds) && !target.profileIds.length) {
      return toast("请先勾选至少 1 个运行中的窗口", "warn");
    }
    const opts = { action, ...target };
    if (action === "new") {
      const u = asStr($("#sync-bcast-url")?.value).trim();
      if (u) {
        if (!isSafeBroadcastUrl(u)) return toast("新建标签网址无效：仅支持 http://、https:// 或 about:blank", "warn");
        opts.url = u;
      }
    }
    const labels = { new: "新建标签", back: "后退", forward: "前进", reload: "刷新", close: "关闭当前标签" };
    state.syncLive.bcastBusy = true;
    renderSyncView();
    try {
      const res = await A.broadcastSyncTab(opts);
      summarizeBroadcastToast(`广播${labels[action] || action}`, res);
    } catch (e) {
      toast(syncApiErrText(e, "广播标签操作失败"), "err");
    } finally {
      state.syncLive.bcastBusy = false;
      renderSyncView();
    }
  }

  async function handleBroadcastText() {
    if (!cap("windowSync") || state.syncLive.bcastBusy) return;
    const text = asStr($("#sync-bcast-text")?.value);
    if (!text) return toast("请输入要同步输入的文本", "warn");
    const target = resolveBroadcastTargetOpts();
    if (Array.isArray(target.profileIds) && !target.profileIds.length) {
      return toast("请先勾选至少 1 个运行中的窗口", "warn");
    }
    state.syncLive.bcastBusy = true;
    renderSyncView();
    try {
      const res = await A.broadcastSyncText({ text, ...target });
      summarizeBroadcastToast("同步输入文本", res);
    } catch (e) {
      toast(syncApiErrText(e, "同步输入文本失败"), "err");
    } finally {
      state.syncLive.bcastBusy = false;
      renderSyncView();
    }
  }

  const VALID_CDP_SNIPPET_TABS = new Set([
    "playwright-chroma",
    "stealth-sdk",
    "patchright",
    "playwright-junglefox",
    "puppeteer",
    "nodriver",
  ]);
  const CDP_SNIPPET_HINTS = Object.freeze({
    "playwright-chroma": "使用 Playwright 标准 CDP 反向代理接入 Chroma 内核；令牌从环境变量 KAMELEO_API_TOKEN 读取。",
    "stealth-sdk": "零第三方依赖 Python 3.10+ 隐身 SDK（sdk/kameleo_stealth.py）：不调用 Runtime.enable、使用隔离世界与拟人贝塞尔输入（isTrusted=true）。",
    "patchright": "使用 Patchright（免泄露版 Playwright）连接内置 CDP 网关；适合兼容 Playwright API 的高隐身场景。",
    "playwright-junglefox": "通过 kameleo-engine.exe --pw-bridge 管道桥接 Junglefox（必须用 launch_persistent_context + no_viewport=True，默认 --keep-open 断开不关闭窗口）。",
    "puppeteer": "Node.js puppeteer-core 连接内置 WebSocket 反向代理网关，令牌通过 KAMELEO_API_TOKEN 环境变量传入。",
    "nodriver": "nodriver 需直连 loopback TCP 端口或解析 /cdp/{id}/json/version；如需原生 host/port 接入请将窗口 debugTransport 设为 port。",
  });
  const SCRIPT_MAX_CODE_BYTES = 524288; // 512 KiB
  const SCRIPT_LOG_POLL_MS = 600;
  const SCRIPT_MAX_LOG_LINES = 5000;
  const SCRIPT_STARTER_CODE = Object.freeze({
    python: `import os
from kameleo_stealth import KameleoClient

BASE = os.environ.get("KAMELEO_BASE_URL", "http://127.0.0.1:5055")
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")
PID = os.environ["KAMELEO_PROFILE_ID"]

client = KameleoClient(base_url=BASE, api_token=TOKEN)
with client.connect_cdp(PID) as sess:
    sess.navigate("https://example.com")
    print("TITLE:", sess.title())
`,
    node: `const base = process.env.KAMELEO_BASE_URL || "http://127.0.0.1:5055";
const token = process.env.KAMELEO_API_TOKEN || "";
const profileId = process.env.KAMELEO_PROFILE_ID;
const wsUrl = process.env.KAMELEO_CDP_WS_URL;

(async () => {
  console.log("Profile:", profileId, "Protocol:", process.env.KAMELEO_PROTOCOL, "WS:", wsUrl);
  const headers = token ? { "X-Kameleo-Token": token } : {};
  const resp = await fetch(\`\${base}/cdp/\${profileId}/json/version\`, { headers });
  if (!resp.ok) throw new Error(\`HTTP \${resp.status}\`);
  console.log("Version:", await resp.json());
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
`,
  });

  function syncDebugTransportField(storedVal) {
    const sel = $("#f-debug-transport");
    if (!sel) return;
    const defOpt = sel.querySelector('option[value=""]');
    const defIsPort = state.health?.defaultDebugTransport === "port";
    if (defOpt) {
      defOpt.textContent = defIsPort ? "默认（本机回环端口）" : "默认（无端口管道，推荐）";
    }
    const norm = asLow(storedVal);
    sel.value = norm === "pipe" || norm === "port" ? norm : "";
    const hint = $("#f-debug-transport-hint");
    const unsupported = Boolean(state.health) && !cap("debugPipe");
    sel.disabled = unsupported;
    if (hint) {
      hint.textContent = unsupported
        ? "当前引擎版本不支持无端口调试管道（需 v2.4.0+），窗口将使用本机回环端口。"
        : "默认通过匿名管道连接内核，不监听任何本机 TCP 调试端口；如需兼容旧工具直连调试端口可切换为 port。";
    }
  }

  function resolveProfileDebugTransport(p) {
    const raw = asLow(p?.status?.debugTransport);
    if (raw === "pipe" || raw === "port") return raw;
    if (Number(p?.status?.cdpPort) > 0) return "port";
    if (cap("debugPipe") && state.health?.defaultDebugTransport !== "port") return "pipe";
    return "port";
  }

  function isJugglerProfile(p) {
    return p?.status?.automationProtocol === "juggler" || asLow(p?.fingerprint?.browser?.product) === "firefox";
  }

  function validTcpPort(v) {
    const n = Number(v);
    return Number.isInteger(n) && n > 0 && n <= 65535 ? n : 0;
  }

  function knownProfileCdpPort(p) {
    if (!p || p.status?.state !== "Running" || isJugglerProfile(p)) return 0;
    if (resolveProfileDebugTransport(p) !== "port") return 0;
    const direct = validTcpPort(p.status?.cdpPort);
    if (direct > 0) return direct;
    const cached = safeGet(state.cdp.ports, p.id);
    const key = runKeyOf(p);
    if (cached && cached.key === key) return validTcpPort(cached.port);
    return 0;
  }

  function ensureNodriverCdpPort(p) {
    if (!p || p.status?.state !== "Running" || isJugglerProfile(p)) return;
    if (resolveProfileDebugTransport(p) !== "port") return;
    if (validTcpPort(p.status?.cdpPort) > 0) return;
    if (typeof A.getProfile !== "function") return;
    const key = runKeyOf(p);
    const cached = safeGet(state.cdp.ports, p.id);
    if (cached && cached.key === key) return;
    const id = p.id;
    if (state.cdp.portFetching.has(id)) return;
    state.cdp.portFetching.add(id);
    Promise.resolve(A.getProfile(id))
      .then((doc) => {
        const port = validTcpPort(doc?.status?.cdpPort);
        const cur = state.profiles.find((x) => x.id === id && x.status?.state === "Running");
        if (cur && runKeyOf(cur) === key) {
          safeSet(state.cdp.ports, id, { key, port });
          if (port > 0 && state.cdp.snippetTab === "nodriver" && state.cdp.snippetProfileId === id) {
            renderCdpSnippet();
          }
        }
      })
      .catch(() => {
        const cur = state.profiles.find((x) => x.id === id && x.status?.state === "Running");
        if (cur && runKeyOf(cur) === key) {
          safeSet(state.cdp.ports, id, { key, port: 0 });
        }
      })
      .finally(() => {
        state.cdp.portFetching.delete(id);
      });
  }

  function safeSnippetOrigin() {
    const raw = (typeof location !== "undefined" && location.origin) ? String(location.origin) : "http://127.0.0.1:5055";
    return raw.replace(/["\\\r\n]/g, "") || "http://127.0.0.1:5055";
  }

  function safeSnippetId(raw) {
    return asStr(raw).trim().replace(/[^a-zA-Z0-9._-]/g, "");
  }

  function buildJunglefoxBridgeSnippet(origin, wsOrigin, profileId) {
    const pid = safeSnippetId(profileId) || "<PROFILE_ID>";
    return `import os, tempfile
from playwright.sync_api import sync_playwright

BASE = "${origin}"
WS_URL = "${wsOrigin}/playwright/${pid}"
ENGINE_EXE = os.environ.get("KAMELEO_ENGINE_EXE", r".\\kameleo-engine.exe")
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")

# 令牌通过环境变量传入，禁止拼接到 CLI 参数；默认 --keep-open（ctx.close() 不关闭窗口）
env = os.environ.copy()
if TOKEN:
    env["KAMELEO_API_TOKEN"] = TOKEN

with tempfile.TemporaryDirectory(prefix="km-jf-") as tmp_dir:
    with sync_playwright() as p:
        ctx = p.firefox.launch_persistent_context(
            tmp_dir,
            executable_path=ENGINE_EXE,
            args=["--pw-bridge", WS_URL],
            no_viewport=True,
            env=env,
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto("https://example.com")
        print(page.title())
        ctx.close()`;
  }

  function buildCdpSnippet(tab, origin, targetProfile) {
    const wsOrigin = origin.replace(/^http/i, "ws");
    const pid = targetProfile ? safeSnippetId(targetProfile.id) : "";

    if (tab === "stealth-sdk") {
      const targetLine = pid
        ? `profile_id = "${pid}"`
        : `prof = client.create_profile({"name": "StealthBot", "osFamily": "windows"})\nprofile_id = prof["id"]\nclient.start_profile(profile_id)`;
      const stopLine = pid ? "" : `\nclient.stop_profile(profile_id)`;
      return `import os, sys
sys.path.insert(0, os.environ.get("KAMELEO_SDK_DIR", r".\\sdk"))
from kameleo_stealth import KameleoClient

BASE = "${origin}"
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")

# 纯 Python 3.10+ 标准库实现：零 pip 依赖、绝不调用 Runtime.enable
client = KameleoClient(base_url=BASE, api_token=TOKEN)
${targetLine}

with client.connect_cdp(profile_id) as sess:
    sess.navigate("https://example.com")
    # 在隔离世界 (Page.createIsolatedWorld) 中求值，无 UtilityScript 泄露
    info = sess.eval_isolated("({ title: document.title, webdriver: navigator.webdriver })")
    print(info)
    # 拟人贝塞尔鼠标轨迹 + 键盘输入（event.isTrusted === true）
    sess.human_move(420, 310)
    sess.human_click(selector="a")
    sess.human_type("hello kameleo")${stopLine}`;
    }

    if (tab === "patchright") {
      if (pid) {
        return `import os
from patchright.sync_api import sync_playwright

BASE = "${origin}"
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")
PROFILE_ID = "${pid}"

with sync_playwright() as p:
    cdp_hdrs = {"X-Kameleo-Token": TOKEN} if TOKEN else None
    browser = p.chromium.connect_over_cdp(f"{BASE}/cdp/{PROFILE_ID}", headers=cdp_hdrs)
    page = browser.contexts[0].pages[0]
    page.goto("https://example.com")
    print(page.title())
    browser.close()`;
      }
      return `import json, os, urllib.request
from patchright.sync_api import sync_playwright

BASE = "${origin}"
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")

def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Content-Type": "application/json"} if data is not None else {}
    if TOKEN:
        hdrs["X-Kameleo-Token"] = TOKEN
    req = urllib.request.Request(f"{BASE}{path}", data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())

prof = api("POST", "/api/profiles", {"name": "PatchrightBot", "osFamily": "windows"})
api("POST", f"/api/profiles/{prof['id']}/start", {})

with sync_playwright() as p:
    cdp_hdrs = {"X-Kameleo-Token": TOKEN} if TOKEN else None
    browser = p.chromium.connect_over_cdp(f"{BASE}/cdp/{prof['id']}", headers=cdp_hdrs)
    page = browser.contexts[0].pages[0]
    page.goto("https://example.com")
    print(page.title())
    browser.close()

api("POST", f"/api/profiles/{prof['id']}/stop", {})`;
    }

    if (tab === "playwright-junglefox") {
      if (pid) return buildJunglefoxBridgeSnippet(origin, wsOrigin, pid);
      return `import json, os, tempfile, urllib.request
from playwright.sync_api import sync_playwright

BASE = "${origin}"
WS_BASE = "${wsOrigin}"
ENGINE_EXE = os.environ.get("KAMELEO_ENGINE_EXE", r".\\kameleo-engine.exe")
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")

def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Content-Type": "application/json"} if data is not None else {}
    if TOKEN:
        hdrs["X-Kameleo-Token"] = TOKEN
    req = urllib.request.Request(f"{BASE}{path}", data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())

prof = api("POST", "/api/profiles", {
    "name": "JunglefoxBot",
    "osFamily": "windows",
    "browserProduct": "firefox",
})
api("POST", f"/api/profiles/{prof['id']}/start", {})

# 提示：也可直接使用 kameleo_stealth.KameleoClient.connect_firefox_playwright(p, prof["id"])
env = os.environ.copy()
if TOKEN:
    env["KAMELEO_API_TOKEN"] = TOKEN

with tempfile.TemporaryDirectory(prefix="km-jf-") as tmp_dir:
    with sync_playwright() as p:
        ctx = p.firefox.launch_persistent_context(
            tmp_dir,
            executable_path=ENGINE_EXE,
            args=["--pw-bridge", f"{WS_BASE}/playwright/{prof['id']}"],
            no_viewport=True,
            env=env,
        )
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto("https://example.com")
        print(page.title())
        ctx.close()  # 默认 --keep-open：桥接退出但保持窗口运行

api("POST", f"/api/profiles/{prof['id']}/stop", {})`;
    }

    if (tab === "puppeteer") {
      const pidExpr = pid ? `"${pid}"` : `process.env.KAMELEO_PROFILE_ID || "<PROFILE_ID>"`;
      return `import puppeteer from "puppeteer-core";

const BASE = "${origin}";
const WS_BASE = "${wsOrigin}";
const TOKEN = process.env.KAMELEO_API_TOKEN || "";
const PROFILE_ID = ${pidExpr};

const headers = TOKEN ? { "X-Kameleo-Token": TOKEN } : {};
const browser = await puppeteer.connect({
  browserWSEndpoint: \`\${WS_BASE}/cdp/\${PROFILE_ID}\`,
  headers,
  defaultViewport: null,
});

try {
  const pages = await browser.pages();
  const page = pages[0] || (await browser.newPage());
  await page.goto("https://example.com", { waitUntil: "domcontentloaded" });
  console.log("BASE:", BASE, "Title:", await page.title());
} finally {
  await browser.disconnect();
}`;
    }

    if (tab === "nodriver") {
      if (pid) {
        const isJf = isJugglerProfile(targetProfile);
        const transport = resolveProfileDebugTransport(targetProfile);
        const livePort = knownProfileCdpPort(targetProfile);
        let noteLine = '# nodriver 需 loopback host/port（仅本机回环监听的 "port" 模式窗口暴露 status.cdpPort）';
        if (isJf) {
          noteLine = '# 注意：当前所选窗口为 Junglefox (Juggler)，nodriver 仅支持 Chromium CDP；请改用「Playwright (Junglefox 桥接)」';
        } else if (transport === "pipe") {
          noteLine = '# 注意：当前所选窗口运行于无端口 "pipe" 模式（无 cdpPort）；请在窗口编辑器将 browserSettings.debugTransport 设为 "port" 并重启，或改用「隐身 SDK (免泄露)」';
        } else if (livePort > 0) {
          noteLine = `# 当前运行实例 cdpPort = ${livePort}（窗口重启后会重新分配，下方运行时自动从 GET /api/profiles/{PROFILE_ID} 读取）`;
        }
        return `import asyncio, json, os, urllib.request
import nodriver as uc

BASE = "${origin}"
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")
PROFILE_ID = "${pid}"

${noteLine}
def api(path):
    hdrs = {"X-Kameleo-Token": TOKEN} if TOKEN else {}
    req = urllib.request.Request(f"{BASE}{path}", headers=hdrs)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())

async def main():
    prof = api(f"/api/profiles/{PROFILE_ID}")
    cdp_port = (prof.get("status") or {}).get("cdpPort")
    if not cdp_port:
        raise RuntimeError('当前窗口未暴露 cdpPort（可能处于无端口 pipe 模式、为 Junglefox 或非回环监听）；请在窗口编辑器切换 debugTransport="port" 并重启，或改用 kameleo_stealth')
    browser = await uc.start(host="127.0.0.1", port=int(cdp_port))
    tab = await browser.get("https://example.com")
    print(await tab.evaluate("document.title"))

asyncio.run(main())`;
      }
      return `import asyncio, json, os, urllib.request
import nodriver as uc

BASE = "${origin}"
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")

def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Content-Type": "application/json"} if data is not None else {}
    if TOKEN:
        hdrs["X-Kameleo-Token"] = TOKEN
    req = urllib.request.Request(f"{BASE}{path}", data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())

async def main():
    # nodriver 需要回环 TCP 调试端口；若要保持零端口 pipe 模式请改用「隐身 SDK (免泄露)」
    prof = api("POST", "/api/profiles", {
        "name": "NoDriverBot",
        "osFamily": "windows",
        "browserSettings": {"debugTransport": "port"},
    })
    rt = api("POST", f"/api/profiles/{prof['id']}/start", {})
    try:
        browser = await uc.start(host="127.0.0.1", port=int(rt["cdpPort"]))
        tab = await browser.get("https://example.com")
        print(await tab.evaluate("document.title"))
    finally:
        api("POST", f"/api/profiles/{prof['id']}/stop", {})

asyncio.run(main())`;
    }

    // Default: playwright-chroma (MUST contain BASE = "${origin}", X-Kameleo-Token, connect_over_cdp, NO sdk.client)
    if (pid) {
      return `import os
from playwright.sync_api import sync_playwright

BASE = "${origin}"
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")
PROFILE_ID = "${pid}"

with sync_playwright() as p:
    cdp_hdrs = {"X-Kameleo-Token": TOKEN} if TOKEN else None
    browser = p.chromium.connect_over_cdp(f"{BASE}/cdp/{PROFILE_ID}", headers=cdp_hdrs)
    page = browser.contexts[0].pages[0]
    page.goto("https://httpbin.org/headers")
    print(page.content())
    browser.close()`;
    }
    return `import json, os, urllib.request
from playwright.sync_api import sync_playwright

BASE = "${origin}"
TOKEN = os.environ.get("KAMELEO_API_TOKEN", "")

def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if TOKEN:
        hdrs["X-Kameleo-Token"] = TOKEN
    req = urllib.request.Request(f"{BASE}{path}", data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())

prof = api("POST", "/api/profiles", {"name": "AutoBot", "osFamily": "windows"})
rt = api("POST", f"/api/profiles/{prof['id']}/start", {})

with sync_playwright() as p:
    cdp_hdrs = {"X-Kameleo-Token": TOKEN} if TOKEN else None
    browser = p.chromium.connect_over_cdp(f"{BASE}/cdp/{prof['id']}", headers=cdp_hdrs)
    page = browser.contexts[0].pages[0]
    page.goto("https://httpbin.org/headers")
    print(page.content())
    browser.close()

api("POST", f"/api/profiles/{prof['id']}/stop", {})`;
  }

  function renderCdpSnippet() {
    const el = $("#cdp-snippet");
    if (!el) return;
    const tab = VALID_CDP_SNIPPET_TABS.has(state.cdp.snippetTab) ? state.cdp.snippetTab : "playwright-chroma";
    state.cdp.snippetTab = tab;
    const origin = safeSnippetOrigin();
    const selId = state.cdp.snippetProfileId;
    const target = selId
      ? state.profiles.find((p) => p.id === selId && p.status?.state === "Running") || null
      : null;
    if (selId && !target) state.cdp.snippetProfileId = "";
    el.textContent = buildCdpSnippet(tab, origin, target);
    if (tab === "nodriver" && target) ensureNodriverCdpPort(target);
    $$("#cdp-snippet-tabs [data-snippet-tab]").forEach((btn) => {
      const on = btn.dataset.snippetTab === tab;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    const hint = $("#cdp-snippet-hint");
    if (hint) hint.textContent = CDP_SNIPPET_HINTS[tab] || "";
  }

  function switchCdpSubTab(tab) {
    const next = tab === "scripts" ? "scripts" : "gateway";
    state.cdp.subTab = next;
    $$("#cdp-subtabs [data-cdp-tab]").forEach((btn) => {
      const on = btn.dataset.cdpTab === next;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    const gw = $("#cdp-pane-gateway");
    const sr = $("#cdp-pane-scripts");
    if (gw) {
      gw.classList.toggle("active", next === "gateway");
      gw.classList.toggle("hidden", next !== "gateway");
    }
    if (sr) {
      sr.classList.toggle("active", next === "scripts");
      sr.classList.toggle("hidden", next !== "scripts");
    }
    if (next === "scripts") {
      renderScriptRunnerView();
      if (scriptRunnerMode() === "enabled") {
        if (!state.scripts.loaded && !state.scripts.loading) {
          loadScriptRunnerData(false);
        } else if (state.scripts.activeRun?.state === "running") {
          startScriptLogPoll();
        }
      }
    } else {
      stopScriptLogPoll();
    }
  }

  function renderCdpView() {
    const sub = state.cdp.subTab === "scripts" ? "scripts" : "gateway";
    $$("#cdp-subtabs [data-cdp-tab]").forEach((btn) => {
      const on = btn.dataset.cdpTab === sub;
      btn.classList.toggle("active", on);
      btn.setAttribute("aria-selected", on ? "true" : "false");
    });
    const gw = $("#cdp-pane-gateway");
    const sr = $("#cdp-pane-scripts");
    if (gw) {
      gw.classList.toggle("active", sub === "gateway");
      gw.classList.toggle("hidden", sub !== "gateway");
    }
    if (sr) {
      sr.classList.toggle("active", sub === "scripts");
      sr.classList.toggle("hidden", sub !== "scripts");
    }

    const run = state.profiles.filter((p) => p.status?.state === "Running");
    const sel = $("#cdp-snippet-profile");
    if (sel) {
      const opts = [["", "创建新窗口示例"]].concat(run.map((p) => {
        const proto = asStr(p.status?.automationProtocol, "cdp");
        return [asStr(p.id), `${asStr(p.name, "Profile")} (${proto})`];
      }));
      const sig = JSON.stringify(opts);
      if (sel.dataset.sig !== sig) {
        sel.innerHTML = opts.map(([id, lbl]) => `<option value="${esc(id)}">${esc(lbl)}</option>`).join("");
        sel.dataset.sig = sig;
      }
      if (state.cdp.snippetProfileId && !run.some((p) => p.id === state.cdp.snippetProfileId)) {
        state.cdp.snippetProfileId = "";
      }
      sel.value = state.cdp.snippetProfileId || "";
    }
    const runIds = new Set(run.map((p) => p.id));
    for (const cid of Object.keys(state.cdp.ports)) {
      if (!runIds.has(cid)) safeDel(state.cdp.ports, cid);
    }

    const defChip = $("#cdp-default-transport-chip");
    if (defChip) {
      if (!state.health) {
        defChip.className = "chip muted";
        defChip.textContent = "默认通道检测中";
      } else if (cap("debugPipe") && state.health.defaultDebugTransport !== "port") {
        defChip.className = "chip ok";
        defChip.textContent = "默认 PIPE 无端口";
      } else {
        defChip.className = "chip muted";
        defChip.textContent = "默认 PORT 回环端口";
      }
    }
    const sumChip = $("#cdp-live-summary");
    if (sumChip) {
      sumChip.className = run.length ? "chip upd-chip-brand" : "chip muted";
      sumChip.textContent = `${run.length} 个运行中`;
    }

    renderCdpSnippet();

    const listEl = $("#cdp-live-list");
    if (listEl) {
      listEl.innerHTML = run.length ? run.map((p) => {
        const proto = asStr(p.status?.automationProtocol, "cdp");
        const transport = resolveProfileDebugTransport(p);
        const isPipe = transport === "pipe";
        const tBadge = isPipe
          ? `<span class="chip ok" data-transport="pipe">PIPE 无端口</span>`
          : `<span class="chip" data-transport="port">PORT</span>`;
        const ws = asStr(p.status?.proxyWsEndpoint);
        return `
      <div class="cdp-live-row">
        <div class="cdp-live-info">
          <div class="cdp-live-top">
            <strong class="truncate">${esc(asStr(p.name, "Profile"))}</strong>
            ${tBadge}
            <span class="chip" data-protocol="${esc(proto)}">${esc(proto)}</span>
          </div>
          <div class="card-mono">${esc(ws)}</div>
        </div>
        <div class="cdp-live-acts">
          <button type="button" class="btn xs" data-copy-val="${esc(ws)}">复制 WS</button>
          <button type="button" class="btn xs primary" data-show-auto="${esc(p.id)}">详情 / 代码</button>
        </div>
      </div>`;
      }).join("") : `<div class="card-desc">暂无运行中窗口，请先在「窗口管理」打开至少一个窗口。</div>`;
    }

    renderScriptRunnerView();
  }

  // --------------------------------------------------------------------------
  // Built-in Local Script Runner (v2.4.0+, health.scriptRunner / scriptRunnerEnabled)
  // --------------------------------------------------------------------------
  function scriptRunnerMode() {
    if (!state.health) return "loading";
    if (!cap("scriptRunner")) return "unsupported";
    if (!cap("scriptRunnerEnabled") || state.scripts.remoteBlocked) return "disabled_remote";
    return "enabled";
  }

  function utf8ByteLen(str) {
    const s = typeof str === "string" ? str : String(str ?? "");
    if (typeof TextEncoder === "function") return new TextEncoder().encode(s).length;
    return unescape(encodeURIComponent(s)).length;
  }

  function fmtScriptBytes(bytes) {
    const n = Math.max(0, Number(bytes) || 0);
    if (n < 1024) return `${n} B`;
    return `${(n / 1024).toFixed(1)} KiB`;
  }

  function scriptApiErrText(e, fallback) {
    const code = asStr(e?.data?.code);
    if (code === "script_runner_disabled_remote" || (e?.status === 403 && /remote/i.test(asStr(e?.message)))) {
      state.scripts.remoteBlocked = true;
      stopScriptLogPoll();
      renderScriptRunnerView();
      return "远端非回环监听模式下脚本运行器默认禁用，请使用 --allow-remote-scripts 或 KAMELEO_ALLOW_REMOTE_SCRIPTS=1 启用。";
    }
    if (code === "runtime_unavailable") {
      return asStr(e?.message) || "未检测到可用的 Python / Node.js 运行环境，请安装或设置 KAMELEO_PYTHON / KAMELEO_NODE。";
    }
    if (code === "too_many_runs" || e?.status === 429) {
      return "同时运行的脚本任务已达上限（最多 8 个），请等待完成或先停止旧任务。";
    }
    if (code === "scripts_limit_reached") {
      return "已保存脚本数量已达上限（最多 500 个），请先删除不需要的脚本。";
    }
    if (e?.status === 409) {
      return asStr(e?.message) || "部分目标窗口未处于运行状态，请刷新后重试。";
    }
    return asStr(e?.message, fallback) || fallback;
  }

  function scriptTargetStateBadge(raw) {
    const s = asLow(raw);
    if (s === "running") return { label: "运行中", cls: "chip upd-chip-brand", key: "running" };
    if (s === "succeeded" || s === "ok" || s === "completed") return { label: "成功", cls: "chip ok", key: "ok" };
    if (s === "failed" || s === "error") return { label: "失败", cls: "chip upd-chip-err", key: "failed" };
    if (s === "timed_out" || s === "timedout" || s === "timeout") return { label: "超时", cls: "chip upd-chip-warn", key: "timeout" };
    if (s === "cancelled" || s === "canceled") return { label: "已取消", cls: "chip muted", key: "cancelled" };
    return { label: "排队中", cls: "chip muted", key: "queued" };
  }

  function scriptRunStateBadge(raw) {
    const s = asLow(raw);
    if (s === "running") return { label: "运行中", cls: "chip upd-chip-brand" };
    if (s === "completed" || s === "succeeded" || s === "ok") return { label: "已完成", cls: "chip ok" };
    if (s === "failed" || s === "error") return { label: "失败", cls: "chip upd-chip-err" };
    if (s === "timed_out" || s === "timedout" || s === "timeout") return { label: "超时", cls: "chip upd-chip-warn" };
    if (s === "cancelled" || s === "canceled") return { label: "已取消", cls: "chip muted" };
    return { label: "空闲", cls: "chip muted" };
  }

  function fmtRunTime(ts) {
    const s = asStr(ts).trim();
    if (!s) return "";
    const d = new Date(s);
    if (!Number.isFinite(d.getTime())) return s.slice(11, 19) || s;
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function fmtDurationMs(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n < 0) return "";
    if (n < 1000) return `${Math.round(n)}ms`;
    return `${(n / 1000).toFixed(1)}s`;
  }

  function updateScriptCodeSize() {
    const el = $("#sr-code-size");
    const ta = $("#sr-code");
    if (!el || !ta) return;
    const bytes = utf8ByteLen(ta.value);
    el.textContent = `${fmtScriptBytes(bytes)} / 512 KiB`;
    el.classList.toggle("is-over", bytes > SCRIPT_MAX_CODE_BYTES);
  }

  function setScriptDirty(on) {
    state.scripts.dirty = Boolean(on);
    const chip = $("#sr-dirty-chip");
    if (chip) chip.classList.toggle("hidden", !state.scripts.dirty);
  }

  function loadScriptIntoEditor(doc, { dirty = false } = {}) {
    const d = doc && typeof doc === "object" ? doc : null;
    state.scripts.selectedId = d ? asStr(d.id) : "";
    const nameEl = $("#sr-name");
    const langEl = $("#sr-lang");
    const toEl = $("#sr-timeout");
    const concEl = $("#sr-concurrency");
    const descEl = $("#sr-desc");
    const codeEl = $("#sr-code");
    const titleEl = $("#sr-editor-title");
    const delBtn = $("#btn-sr-delete");
    if (nameEl) nameEl.value = d ? asStr(d.name) : "";
    if (langEl) langEl.value = d && asLow(d.language) === "node" ? "node" : "python";
    if (toEl) toEl.value = String(d && Number(d.timeoutSecs) >= 1 ? Math.round(Number(d.timeoutSecs)) : 300);
    if (concEl) concEl.value = String(d && Number(d.concurrency) >= 1 ? Math.round(Number(d.concurrency)) : 1);
    if (descEl) descEl.value = d ? asStr(d.description) : "";
    if (codeEl) codeEl.value = d ? asStr(d.code) : SCRIPT_STARTER_CODE.python;
    if (titleEl) titleEl.textContent = d ? `编辑脚本 · ${asStr(d.name, "未命名")}` : "新建脚本";
    if (delBtn) delBtn.disabled = !state.scripts.selectedId || state.scripts.deleting;
    setScriptDirty(dirty);
    updateScriptCodeSize();
    renderScriptList();
  }

  function resetScriptEditorNew(lang = "python") {
    const cleanLang = lang === "node" ? "node" : "python";
    loadScriptIntoEditor({
      id: "",
      name: "",
      language: cleanLang,
      description: "",
      timeoutSecs: 300,
      concurrency: 1,
      code: SCRIPT_STARTER_CODE[cleanLang],
    }, { dirty: false });
  }

  function renderScriptRuntimes() {
    const pyEl = $("#sr-rt-python");
    const ndEl = $("#sr-rt-node");
    const sdkEl = $("#sr-rt-sdk");
    const btn = $("#btn-sr-refresh-rt");
    if (btn) {
      btn.disabled = state.scripts.runtimesLoading || scriptRunnerMode() !== "enabled";
      btn.textContent = state.scripts.runtimesLoading ? "检测中…" : "刷新环境";
    }
    const rt = state.scripts.runtimes;
    if (!rt) {
      if (pyEl) { pyEl.className = "chip muted"; pyEl.textContent = state.scripts.runtimesLoading ? "Python 检测中…" : "Python 未检测"; pyEl.title = ""; }
      if (ndEl) { ndEl.className = "chip muted"; ndEl.textContent = state.scripts.runtimesLoading ? "Node.js 检测中…" : "Node.js 未检测"; ndEl.title = ""; }
      if (sdkEl) { sdkEl.className = "chip muted"; sdkEl.textContent = "隐身 SDK 未检测"; sdkEl.title = ""; }
      return;
    }
    if (pyEl) {
      const py = rt.python || {};
      if (py.available) {
        pyEl.className = "chip ok";
        const pyVer = asStr(py.version || py.command || "就绪").trim().replace(/^python(?:\.exe)?(?:\s+|$)/i, "");
        pyEl.textContent = `Python ${pyVer || "就绪"}`;
        pyEl.title = asStr(py.path || py.command);
      } else {
        pyEl.className = "chip upd-chip-warn";
        pyEl.textContent = "Python 未检测到";
        pyEl.title = "请安装 Python 3.10+ 或设置 KAMELEO_PYTHON";
      }
    }
    if (ndEl) {
      const nd = rt.node || {};
      if (nd.available) {
        ndEl.className = "chip ok";
        const ndVer = asStr(nd.version || nd.command || "就绪").trim().replace(/^node(?:\.js|\.exe)?(?:\s+|$)/i, "");
        ndEl.textContent = `Node.js ${ndVer || "就绪"}`;
        ndEl.title = asStr(nd.path || nd.command);
      } else {
        ndEl.className = "chip muted";
        ndEl.textContent = "Node.js 未检测到";
        ndEl.title = "如需运行 JS 脚本请安装 Node.js 或设置 KAMELEO_NODE";
      }
    }
    if (sdkEl) {
      if (rt.sdkAvailable) {
        sdkEl.className = "chip ok";
        sdkEl.textContent = "隐身 SDK 已就绪";
        sdkEl.title = asStr(rt.sdkDir);
      } else {
        sdkEl.className = "chip muted";
        sdkEl.textContent = "隐身 SDK 未找到";
        sdkEl.title = "缺少 sdk/kameleo_stealth.py";
      }
    }
  }

  function renderScriptTemplates() {
    const sel = $("#sr-template-select");
    if (!sel) return;
    const tpls = Array.isArray(state.scripts.templates) ? state.scripts.templates : [];
    const items = [["", tpls.length ? `从内置模板创建 (${tpls.length})…` : "暂无内置模板"]]
      .concat(tpls.map((t) => [asStr(t.id), `${asStr(t.name)} [${asStr(t.language, "python")}]`]));
    const sig = JSON.stringify(items);
    if (sel.dataset.sig !== sig) {
      const prev = sel.value;
      sel.innerHTML = items.map(([id, lbl]) => `<option value="${esc(id)}">${esc(lbl)}</option>`).join("");
      sel.value = tpls.some((t) => t.id === prev) ? prev : "";
      sel.dataset.sig = sig;
    }
    const cloneBtn = $("#btn-sr-clone-tpl");
    if (cloneBtn) cloneBtn.disabled = scriptRunnerMode() !== "enabled" || !tpls.length || state.scripts.saving;
  }

  function renderScriptList() {
    const listEl = $("#sr-list");
    const cntEl = $("#sr-count");
    const items = Array.isArray(state.scripts.items) ? state.scripts.items : [];
    if (cntEl) cntEl.textContent = String(items.length);
    if (!listEl) return;
    if (!items.length) {
      listEl.innerHTML = `<div class="page-empty-sm">${state.scripts.loading ? "加载脚本列表中…" : "暂无已保存脚本，可点击「+ 新建脚本」或从内置模板克隆。"}</div>`;
      return;
    }
    listEl.innerHTML = items.map((s) => {
      const sid = asStr(s.id);
      const active = sid === state.scripts.selectedId;
      const lang = asLow(s.language) === "node" ? "node" : "py";
      const desc = asStr(s.description).trim();
      const meta = `${Number(s.timeoutSecs) || 300}s · 并发 ${Number(s.concurrency) || 1}`;
      return `<button type="button" class="sr-item${active ? " is-active" : ""}" data-sr-select="${esc(sid)}">
        <div class="sr-item-top">
          <span class="sr-item-name truncate">${esc(asStr(s.name, "未命名脚本"))}</span>
          <span class="sr-item-lang">${esc(lang)}</span>
        </div>
        ${desc ? `<div class="sr-item-desc">${esc(desc)}</div>` : ""}
        <div class="sr-item-meta">${esc(meta)}</div>
      </button>`;
    }).join("");
  }

  function renderScriptTargets() {
    const box = $("#sr-targets");
    const cntEl = $("#sr-target-cnt");
    const running = state.profiles.filter((p) => p.status?.state === "Running");
    const runIds = new Set(running.map((p) => p.id));
    for (const id of Array.from(state.scripts.selectedTargets)) {
      if (!runIds.has(id)) state.scripts.selectedTargets.delete(id);
    }
    if (cntEl) cntEl.textContent = `${state.scripts.selectedTargets.size} / ${running.length}`;
    if (box) {
      if (!running.length) {
        box.innerHTML = `<div class="card-desc">暂无运行中窗口，请先在「窗口管理」打开至少一个窗口。</div>`;
      } else {
        box.innerHTML = running.map((p) => {
          const checked = state.scripts.selectedTargets.has(p.id);
          const proto = asStr(p.status?.automationProtocol, "cdp");
          const transport = resolveProfileDebugTransport(p);
          return `<label class="sr-target-pill${checked ? " is-checked" : ""}">
            <input type="checkbox" data-sr-target="${esc(p.id)}"${checked ? " checked" : ""} />
            <span class="sr-tp-name truncate">${esc(asStr(p.name, "Profile"))}</span>
            <span class="sr-tp-tag">${esc(proto)}/${esc(transport)}</span>
          </label>`;
        }).join("");
      }
    }
    const modeOk = scriptRunnerMode() === "enabled";
    const isActiveRun = state.scripts.activeRun?.state === "running";
    const runBtn = $("#btn-sr-run");
    const stopBtn = $("#btn-sr-stop");
    if (runBtn) {
      runBtn.disabled = !modeOk || state.scripts.starting || !running.length;
      runBtn.textContent = state.scripts.starting ? "启动中…" : "运行脚本";
    }
    if (stopBtn) {
      stopBtn.disabled = !modeOk || !isActiveRun || state.scripts.stopping;
      stopBtn.textContent = state.scripts.stopping ? "停止中…" : "停止运行";
    }
  }

  function renderScriptRuns() {
    const box = $("#sr-runs");
    const runs = Array.isArray(state.scripts.runs) ? state.scripts.runs : [];
    const chip = $("#sr-active-chip");
    if (chip) {
      if (state.scripts.activeRun) {
        const b = scriptRunStateBadge(state.scripts.activeRun.state);
        chip.className = b.cls;
        chip.textContent = b.label;
      } else {
        chip.className = "chip muted";
        chip.textContent = "空闲";
      }
    }
    if (!box) return;
    if (!runs.length) {
      box.innerHTML = `<div class="card-desc">暂无运行记录。</div>`;
      return;
    }
    box.innerHTML = runs.map((r) => {
      const rid = asStr(r.id);
      const active = rid === state.scripts.activeRunId;
      const b = scriptRunStateBadge(r.state);
      const c = r.counts || {};
      const okCnt = Number(c.succeeded ?? c.ok ?? 0) || 0;
      const totCnt = Number(c.total ?? (Array.isArray(r.targets) ? r.targets.length : 0)) || 0;
      const failCnt = (Number(c.failed) || 0) + (Number(c.timedOut) || 0);
      const summary = `${okCnt}/${totCnt}${failCnt ? ` · 异常 ${failCnt}` : ""}`;
      return `<button type="button" class="sr-run-row${active ? " is-active" : ""}" data-sr-run="${esc(rid)}">
        <span class="sr-run-row-left">
          <span class="${b.cls}">${esc(b.label)}</span>
          <strong class="truncate">${esc(asStr(r.scriptName, "脚本"))}</strong>
        </span>
        <span class="sr-run-row-right">
          <span>${esc(summary)}</span>
          <span>${esc(fmtRunTime(r.startedAt))}</span>
        </span>
      </button>`;
    }).join("");
  }

  function renderScriptRunTargets() {
    const box = $("#sr-run-targets");
    const filterSel = $("#sr-log-filter");
    const run = state.scripts.activeRun;
    const targets = Array.isArray(run?.targets) ? run.targets : [];
    if (box) {
      if (!targets.length) {
        box.classList.add("hidden");
        box.innerHTML = "";
      } else {
        box.classList.remove("hidden");
        box.innerHTML = targets.map((t) => {
          const b = scriptTargetStateBadge(t.state);
          const dur = fmtDurationMs(t.durationMs);
          const exitStr = (t.exitCode !== null && t.exitCode !== undefined) ? `rc=${Number(t.exitCode)}` : "";
          const meta = [exitStr, dur].filter(Boolean).join(" ");
          const tip = asStr(t.error).trim();
          return `<span class="sr-rt-pill" data-target-state="${esc(b.key)}"${tip ? ` title="${esc(tip)}"` : ""}>
            <span class="sr-rtp-name truncate">${esc(asStr(t.profileName || t.profileId))}</span>
            <span class="${b.cls}">${esc(b.label)}</span>
            ${meta ? `<span class="sr-rtp-dur">${esc(meta)}</span>` : ""}
          </span>`;
        }).join("");
      }
    }
    if (filterSel) {
      const opts = [["", "全部窗口"]].concat(targets.map((t) => [asStr(t.profileId), asStr(t.profileName || t.profileId)]));
      const sig = JSON.stringify(opts);
      if (filterSel.dataset.sig !== sig) {
        filterSel.innerHTML = opts.map(([id, lbl]) => `<option value="${esc(id)}">${esc(lbl)}</option>`).join("");
        filterSel.dataset.sig = sig;
      }
      if (state.scripts.logFilterProfileId && !targets.some((t) => t.profileId === state.scripts.logFilterProfileId)) {
        state.scripts.logFilterProfileId = "";
      }
      filterSel.value = state.scripts.logFilterProfileId || "";
    }
  }

  function renderScriptLogs() {
    const out = $("#sr-log-output");
    const truncEl = $("#sr-log-truncated");
    if (truncEl) truncEl.classList.toggle("hidden", !state.scripts.truncated);
    if (!out) return;
    const run = state.scripts.activeRun;
    const nameMap = Object.create(null);
    if (Array.isArray(run?.targets)) {
      run.targets.forEach((t) => {
        if (t?.profileId) nameMap[t.profileId] = asStr(t.profileName || t.profileId.slice(0, 8));
      });
    }
    const flt = state.scripts.logFilterProfileId;
    const rows = state.scripts.logEntries.filter((e) => {
      if (Number(e.seq) <= state.scripts.clearedBeforeSeq) return false;
      if (flt && e.profileId !== flt) return false;
      return true;
    });
    if (!rows.length) {
      out.textContent = state.scripts.clearedBeforeSeq > 0
        ? "视图已清空（新日志将继续追加）。"
        : (run ? (run.state === "running" ? "脚本运行中，等待日志输出…" : "本次运行暂无日志输出。") : "暂无日志输出。");
      return;
    }
    // Strictly plain text via textContent — zero XSS even for arbitrary stdout/stderr payloads.
    out.textContent = rows.map((e) => {
      const ts = fmtRunTime(e.ts);
      const pLbl = e.profileId ? (nameMap[e.profileId] || asStr(e.profileId).slice(0, 8)) : "runner";
      const st = asStr(e.stream, "stdout");
      const rawText = asStr(e.text).replace(/\r?\n$/, "");
      return `${ts ? `[${ts}] ` : ""}[${pLbl}] [${st}] ${rawText}`;
    }).join("\n");
    if (state.scripts.autoScroll) {
      out.scrollTop = out.scrollHeight;
    }
  }

  function renderScriptRunnerView() {
    const mode = scriptRunnerMode();
    const note = $("#sr-degraded-note");
    const wb = $("#sr-workbench");
    if (note) {
      if (mode === "unsupported") {
        note.classList.remove("hidden");
        note.textContent = "当前引擎版本不支持内置脚本运行器，请升级至 v2.4.0+。";
      } else if (mode === "disabled_remote") {
        note.classList.remove("hidden");
        note.textContent = "当前引擎处于非回环远端监听模式，内置脚本运行器默认禁用。如需启用，请使用 --allow-remote-scripts 启动引擎或设置环境变量 KAMELEO_ALLOW_REMOTE_SCRIPTS=1。";
      } else {
        note.classList.add("hidden");
        note.textContent = "";
      }
    }
    const enabled = mode === "enabled";
    if (wb) {
      wb.classList.toggle("is-disabled", !enabled);
      wb.setAttribute("aria-disabled", enabled ? "false" : "true");
    }
    const saveBtn = $("#btn-sr-save");
    const dupBtn = $("#btn-sr-dup");
    const delBtn = $("#btn-sr-delete");
    if (saveBtn) {
      saveBtn.disabled = !enabled || state.scripts.saving;
      saveBtn.textContent = state.scripts.saving ? "保存中…" : "保存";
    }
    if (dupBtn) dupBtn.disabled = !enabled || state.scripts.saving;
    if (delBtn) delBtn.disabled = !enabled || !state.scripts.selectedId || state.scripts.deleting;
    renderScriptRuntimes();
    renderScriptTemplates();
    renderScriptList();
    renderScriptTargets();
    renderScriptRuns();
    renderScriptRunTargets();
    renderScriptLogs();
    updateScriptCodeSize();
  }

  function stopScriptLogPoll() {
    if (state.scripts.pollTimer) {
      clearInterval(state.scripts.pollTimer);
      state.scripts.pollTimer = 0;
    }
  }

  function canPollScriptLogs() {
    return (
      scriptRunnerMode() === "enabled" &&
      state.activeNav === "cdp" &&
      state.cdp.subTab === "scripts" &&
      !document.hidden &&
      Boolean(state.scripts.activeRunId) &&
      state.scripts.activeRun?.state === "running"
    );
  }

  function startScriptLogPoll() {
    if (!canPollScriptLogs()) {
      stopScriptLogPoll();
      return;
    }
    if (state.scripts.pollTimer) return;
    state.scripts.pollTimer = setInterval(() => {
      if (!canPollScriptLogs()) {
        stopScriptLogPoll();
        return;
      }
      pollScriptRunLogs(false);
    }, SCRIPT_LOG_POLL_MS);
  }

  function upsertScriptRunSummary(summary) {
    if (!summary || typeof summary !== "object" || !summary.id) return;
    const idx = state.scripts.runs.findIndex((r) => r.id === summary.id);
    if (idx >= 0) state.scripts.runs[idx] = summary;
    else state.scripts.runs.unshift(summary);
    if (state.scripts.runs.length > 58) state.scripts.runs.length = 58;
  }

  async function pollScriptRunLogs(forceOnce = false) {
    if (scriptRunnerMode() !== "enabled") {
      stopScriptLogPoll();
      return;
    }
    const runId = state.scripts.activeRunId;
    if (!runId) {
      stopScriptLogPoll();
      return;
    }
    if (state.scripts.pollInFlight && !forceOnce) return;
    const reqSeq = ++state.scripts.runLogSeq;
    state.scripts.pollInFlight = true;
    state.scripts.pollRunId = runId;
    try {
      const res = await A.getScriptRun(runId, state.scripts.nextSeq, { timeoutMs: 8000 });
      if (state.scripts.activeRunId !== runId || reqSeq < state.scripts.runLogSeq) return;
      if (res?.run && typeof res.run === "object") {
        state.scripts.activeRun = res.run;
        upsertScriptRunSummary(res.run);
      }
      if (res?.truncated === true) state.scripts.truncated = true;
      const incoming = Array.isArray(res?.logs) ? res.logs : [];
      if (incoming.length) {
        let lastSeq = state.scripts.logEntries.length
          ? (Number(state.scripts.logEntries[state.scripts.logEntries.length - 1].seq) || 0)
          : 0;
        for (const entry of incoming) {
          if (!entry || typeof entry !== "object") continue;
          const es = Number(entry.seq) || 0;
          if (es > 0 && es <= lastSeq) continue;
          state.scripts.logEntries.push(entry);
          if (es > lastSeq) lastSeq = es;
        }
        if (state.scripts.logEntries.length > SCRIPT_MAX_LOG_LINES) {
          state.scripts.logEntries.splice(0, state.scripts.logEntries.length - SCRIPT_MAX_LOG_LINES);
          state.scripts.truncated = true;
        }
        if (lastSeq > state.scripts.nextSeq) state.scripts.nextSeq = lastSeq;
      }
      const nextFromSrv = Number(res?.nextSeq);
      if (Number.isFinite(nextFromSrv) && nextFromSrv > state.scripts.nextSeq) {
        state.scripts.nextSeq = Math.floor(nextFromSrv);
      }
      renderScriptTargets();
      renderScriptRuns();
      renderScriptRunTargets();
      renderScriptLogs();
      if (state.scripts.activeRun?.state !== "running") {
        stopScriptLogPoll();
      } else {
        startScriptLogPoll();
      }
    } catch (e) {
      if (e?.data?.code === "script_runner_disabled_remote" || e?.status === 404) {
        if (e?.data?.code === "script_runner_disabled_remote") state.scripts.remoteBlocked = true;
        stopScriptLogPoll();
        renderScriptRunnerView();
      }
    } finally {
      if (state.scripts.pollRunId === runId) state.scripts.pollInFlight = false;
    }
  }

  async function selectScriptRun(runId) {
    const clean = asStr(runId).trim();
    if (!clean) return;
    stopScriptLogPoll();
    state.scripts.activeRunId = clean;
    state.scripts.activeRun = state.scripts.runs.find((r) => r.id === clean) || null;
    state.scripts.logEntries = [];
    state.scripts.nextSeq = 0;
    state.scripts.truncated = false;
    state.scripts.clearedBeforeSeq = 0;
    state.scripts.logFilterProfileId = "";
    renderScriptRuns();
    renderScriptRunTargets();
    renderScriptLogs();
    await pollScriptRunLogs(true);
  }

  async function refreshScriptRuntimes(silent = false) {
    if (scriptRunnerMode() !== "enabled" || state.scripts.runtimesLoading) return;
    state.scripts.runtimesLoading = true;
    renderScriptRuntimes();
    try {
      const rt = await A.getScriptRuntimes({ timeoutMs: 8000 });
      state.scripts.runtimes = rt && typeof rt === "object" ? rt : null;
      if (rt && rt.enabled === false) state.scripts.remoteBlocked = true;
      if (!silent) toast("已刷新本机 Python / Node.js 运行环境");
    } catch (e) {
      if (!silent) toast(scriptApiErrText(e, "检测运行环境失败"), "err");
    } finally {
      state.scripts.runtimesLoading = false;
      renderScriptRunnerView();
    }
  }

  async function refreshScriptRuns(silent = false) {
    if (scriptRunnerMode() !== "enabled") return;
    try {
      const res = await A.listScriptRuns({ timeoutMs: 8000 });
      state.scripts.runs = Array.isArray(res?.runs) ? res.runs : [];
      if (state.scripts.activeRunId) {
        const hit = state.scripts.runs.find((r) => r.id === state.scripts.activeRunId);
        if (hit) state.scripts.activeRun = hit;
      } else if (state.scripts.runs.length) {
        await selectScriptRun(state.scripts.runs[0].id);
        return;
      }
      renderScriptTargets();
      renderScriptRuns();
      renderScriptRunTargets();
      if (!silent) toast("已刷新运行记录");
    } catch (e) {
      if (!silent) toast(scriptApiErrText(e, "获取运行记录失败"), "err");
    }
  }

  async function loadScriptRunnerData(force = false) {
    if (scriptRunnerMode() !== "enabled") {
      renderScriptRunnerView();
      return;
    }
    if (state.scripts.loading && !force) return;
    const seq = ++state.scripts.loadSeq;
    state.scripts.loading = true;
    state.scripts.runtimesLoading = true;
    renderScriptRunnerView();
    try {
      const [rtRes, tplRes, listRes, runsRes] = await Promise.all([
        A.getScriptRuntimes({ timeoutMs: 8000 }),
        A.getScriptTemplates(),
        A.listScripts(),
        A.listScriptRuns({ timeoutMs: 8000 }),
      ]);
      if (seq !== state.scripts.loadSeq) return;
      state.scripts.runtimes = rtRes && typeof rtRes === "object" ? rtRes : null;
      if (rtRes && rtRes.enabled === false) state.scripts.remoteBlocked = true;
      state.scripts.templates = Array.isArray(tplRes?.templates) ? tplRes.templates : [];
      state.scripts.items = Array.isArray(listRes?.scripts) ? listRes.scripts : [];
      state.scripts.runs = Array.isArray(runsRes?.runs) ? runsRes.runs : [];
      state.scripts.loaded = true;
      if (!state.scripts.dirty) {
        const cur = state.scripts.selectedId
          ? state.scripts.items.find((s) => s.id === state.scripts.selectedId)
          : null;
        if (cur) loadScriptIntoEditor(cur, { dirty: false });
        else if (state.scripts.items.length) loadScriptIntoEditor(state.scripts.items[0], { dirty: false });
        else resetScriptEditorNew("python");
      }
      if (!state.scripts.activeRunId && state.scripts.runs.length) {
        await selectScriptRun(state.scripts.runs[0].id);
      } else if (state.scripts.activeRun?.state === "running") {
        startScriptLogPoll();
      }
    } catch (e) {
      if (seq !== state.scripts.loadSeq) return;
      toast(scriptApiErrText(e, "加载脚本运行器数据失败"), "err");
    } finally {
      if (seq === state.scripts.loadSeq) {
        state.scripts.loading = false;
        state.scripts.runtimesLoading = false;
        renderScriptRunnerView();
      }
    }
  }

  function reconcileScriptRunnerFromHealth() {
    if (cap("scriptRunner") && cap("scriptRunnerEnabled")) {
      state.scripts.remoteBlocked = false;
    } else {
      stopScriptLogPoll();
      if (!cap("scriptRunner")) {
        state.scripts.loaded = false;
      }
    }
    if (state.activeNav === "cdp" && state.cdp.subTab === "scripts") {
      renderScriptRunnerView();
      if (scriptRunnerMode() === "enabled" && !state.scripts.loaded && !state.scripts.loading) {
        loadScriptRunnerData(false);
      }
    }
  }

  function readScriptEditorForm() {
    const name = asStr($("#sr-name")?.value).trim();
    const language = asLow($("#sr-lang")?.value, "python") === "node" ? "node" : "python";
    const description = asStr($("#sr-desc")?.value);
    const code = asStr($("#sr-code")?.value);
    const toRaw = Number($("#sr-timeout")?.value);
    const concRaw = Number($("#sr-concurrency")?.value);
    if (!name) return { ok: false, error: "请输入脚本名称" };
    if (name.length > 120) return { ok: false, error: "脚本名称不能超过 120 个字符" };
    if (/[\x00-\x1f\x7f]/.test(name)) return { ok: false, error: "脚本名称不能包含控制字符" };
    if (description.length > 1000) return { ok: false, error: "描述不能超过 1000 个字符" };
    if (code.includes("\0")) return { ok: false, error: "脚本代码不能包含 NUL (\\0) 字符" };
    const codeBytes = utf8ByteLen(code);
    if (codeBytes > SCRIPT_MAX_CODE_BYTES) return { ok: false, error: `脚本代码超过 512 KiB 上限（当前 ${fmtScriptBytes(codeBytes)}）` };
    if (!Number.isFinite(toRaw) || toRaw < 1 || toRaw > 3600) return { ok: false, error: "超时秒数需在 1–3600 之间" };
    if (!Number.isFinite(concRaw) || concRaw < 1 || concRaw > 16) return { ok: false, error: "并发数需在 1–16 之间" };
    return {
      ok: true,
      doc: {
        name,
        language,
        description,
        code,
        timeoutSecs: Math.round(toRaw),
        concurrency: Math.round(concRaw),
      },
    };
  }

  async function handleSaveScript(silent = false) {
    if (scriptRunnerMode() !== "enabled" || state.scripts.saving) return null;
    const parsed = readScriptEditorForm();
    if (!parsed.ok) {
      toast(parsed.error, "warn");
      return null;
    }
    state.scripts.saving = true;
    renderScriptRunnerView();
    try {
      const existingId = state.scripts.selectedId;
      const saved = existingId
        ? await A.updateScript(existingId, parsed.doc)
        : await A.createScript(parsed.doc);
      if (saved && saved.id) {
        const idx = state.scripts.items.findIndex((s) => s.id === saved.id);
        if (idx >= 0) state.scripts.items.splice(idx, 1);
        state.scripts.items.unshift(saved);
        loadScriptIntoEditor(saved, { dirty: false });
      }
      if (!silent) toast(existingId ? `已保存脚本「${parsed.doc.name}」` : `已创建脚本「${parsed.doc.name}」`);
      return saved;
    } catch (e) {
      toast(scriptApiErrText(e, "保存脚本失败"), "err");
      return null;
    } finally {
      state.scripts.saving = false;
      renderScriptRunnerView();
    }
  }

  async function handleCloneTemplate() {
    if (scriptRunnerMode() !== "enabled" || state.scripts.saving) return;
    const tplId = asStr($("#sr-template-select")?.value).trim();
    if (!tplId) return toast("请先选择一个内置脚本模板", "warn");
    const tpl = state.scripts.templates.find((t) => t.id === tplId);
    if (!tpl) return toast("未找到所选模板", "warn");
    state.scripts.saving = true;
    renderScriptRunnerView();
    try {
      const created = await A.createScript({
        name: asStr(tpl.name, tpl.id),
        language: asLow(tpl.language, "python") === "node" ? "node" : "python",
        description: asStr(tpl.description),
        code: asStr(tpl.code),
        timeoutSecs: Number(tpl.timeoutSecs) || 300,
        concurrency: Number(tpl.concurrency) || 1,
      });
      if (created && created.id) {
        state.scripts.items.unshift(created);
        loadScriptIntoEditor(created, { dirty: false });
      }
      const sel = $("#sr-template-select");
      if (sel) sel.value = "";
      toast(`已从模板克隆脚本「${asStr(tpl.name, tpl.id)}」`);
    } catch (e) {
      toast(scriptApiErrText(e, "克隆模板失败"), "err");
    } finally {
      state.scripts.saving = false;
      renderScriptRunnerView();
    }
  }

  async function handleDuplicateScript() {
    if (scriptRunnerMode() !== "enabled" || state.scripts.saving) return;
    const parsed = readScriptEditorForm();
    if (!parsed.ok) return toast(parsed.error, "warn");
    const baseName = parsed.doc.name.slice(0, 112);
    state.scripts.saving = true;
    renderScriptRunnerView();
    try {
      const created = await A.createScript({ ...parsed.doc, name: `${baseName} (副本)` });
      if (created && created.id) {
        state.scripts.items.unshift(created);
        loadScriptIntoEditor(created, { dirty: false });
      }
      toast(`已复制脚本「${asStr(created?.name || baseName)}」`);
    } catch (e) {
      toast(scriptApiErrText(e, "复制脚本失败"), "err");
    } finally {
      state.scripts.saving = false;
      renderScriptRunnerView();
    }
  }

  async function handleDeleteScript() {
    const id = state.scripts.selectedId;
    if (!id || scriptRunnerMode() !== "enabled" || state.scripts.deleting) return;
    const cur = state.scripts.items.find((s) => s.id === id);
    const label = asStr(cur?.name, id);
    const r = await confirmDialog({
      title: "删除脚本",
      message: `确认永久删除脚本「${label}」？此操作不可撤销。`,
      okText: "删除",
      danger: true,
      enterConfirms: false,
    });
    if (!r.ok) return;
    state.scripts.deleting = true;
    renderScriptRunnerView();
    try {
      await A.deleteScript(id);
      state.scripts.items = state.scripts.items.filter((s) => s.id !== id);
      if (state.scripts.items.length) loadScriptIntoEditor(state.scripts.items[0], { dirty: false });
      else resetScriptEditorNew("python");
      toast(`已删除脚本「${label}」`);
    } catch (e) {
      toast(scriptApiErrText(e, "删除脚本失败"), "err");
    } finally {
      state.scripts.deleting = false;
      renderScriptRunnerView();
    }
  }

  async function handleRunScript() {
    if (scriptRunnerMode() !== "enabled" || state.scripts.starting) return;
    const runIds = state.profiles
      .filter((p) => p.status?.state === "Running" && state.scripts.selectedTargets.has(p.id))
      .map((p) => p.id);
    if (!runIds.length) return toast("请先勾选至少一个运行中的窗口", "warn");
    let scriptId = state.scripts.selectedId;
    if (!scriptId || state.scripts.dirty) {
      const saved = await handleSaveScript(true);
      if (!saved || !saved.id) return;
      scriptId = saved.id;
    }
    const timeoutSecs = Math.max(1, Math.min(3600, Math.round(Number($("#sr-timeout")?.value) || 300)));
    const concurrency = Math.max(1, Math.min(16, Math.round(Number($("#sr-concurrency")?.value) || 1)));
    state.scripts.starting = true;
    renderScriptTargets();
    try {
      const res = await A.runScript(scriptId, { profileIds: runIds, concurrency, timeoutSecs });
      const summary = (res && res.run && typeof res.run === "object") ? res.run : res;
      if (summary && summary.id) {
        stopScriptLogPoll();
        upsertScriptRunSummary(summary);
        state.scripts.activeRunId = summary.id;
        state.scripts.activeRun = summary;
        state.scripts.logEntries = [];
        state.scripts.nextSeq = 0;
        state.scripts.truncated = false;
        state.scripts.clearedBeforeSeq = 0;
        state.scripts.logFilterProfileId = "";
        renderScriptTargets();
        renderScriptRuns();
        renderScriptRunTargets();
        renderScriptLogs();
        if (summary.state === "running") {
          startScriptLogPoll();
          pollScriptRunLogs(true);
        } else {
          pollScriptRunLogs(true);
        }
      }
      toast(`已启动脚本任务（${runIds.length} 个窗口）`);
    } catch (e) {
      toast(scriptApiErrText(e, "运行脚本失败"), "err");
    } finally {
      state.scripts.starting = false;
      renderScriptTargets();
    }
  }

  async function handleStopScriptRun() {
    const runId = state.scripts.activeRunId;
    if (!runId || scriptRunnerMode() !== "enabled" || state.scripts.stopping) return;
    state.scripts.stopping = true;
    renderScriptTargets();
    try {
      const res = await A.stopScriptRun(runId);
      const summary = res?.run && typeof res.run === "object" ? res.run : null;
      if (summary) {
        state.scripts.activeRun = summary;
        upsertScriptRunSummary(summary);
      }
      toast("已发送停止信号，正在终止脚本进程树", "warn");
      await pollScriptRunLogs(true);
    } catch (e) {
      toast(scriptApiErrText(e, "停止脚本失败"), "err");
    } finally {
      state.scripts.stopping = false;
      renderScriptTargets();
      renderScriptRuns();
      renderScriptRunTargets();
    }
  }

  let lastFps = [];
  async function renderFingerprintsView() {
    try {
      const res = await A.searchFingerprints({ osFamily: $("#fp-os").value, browserProduct: $("#fp-browser").value, q: $("#fp-query").value.trim() });
      lastFps = res.fingerprints || [];
      $("#fp-grid").innerHTML = lastFps.map((fp, i) => `
        <div class="s-card">
          <div class="card-head"><strong class="card-title">${safeGet(OS_SVG, asLow(fp.os?.family), "")}<span class="truncate">${esc(osName(fp.os?.family))} · ${esc(browserName(fp.browser?.product))} ${esc(asStr(fp.browser?.major))}</span></strong><span class="chip">${esc(asStr(fp.screen?.width))}×${esc(asStr(fp.screen?.height))}</span></div>
          <div class="card-mono" style="min-height:36px">${esc(asStr(fp.webglMeta?.renderer, "-"))}</div>
          <div class="card-desc">${esc(asStr(fp.hardwareConcurrency))} 核 · ${fp.deviceMemory ? `${esc(asStr(fp.deviceMemory))}GB · ` : ""}${esc(String(fp.fonts?.length || 0))} 字体</div>
          <button class="btn sm soft" data-use-fp="${i}" data-fp-idx="${i}">用此指纹创建窗口</button>
        </div>`).join("") || `<div class="empty-state page-empty">未找到匹配的指纹模板</div>`;
    } catch (e) {
      toast("指纹检索失败: " + e.message, "err");
    }
  }

  function normKernelPath(p) {
    return asStr(p).trim().replace(/\\/g, "/").replace(/^\/\/\?\//, "").replace(/\/+/g, "/").toLowerCase();
  }

  function kernelIdFromPath(normPath) {
    if (!normPath) return "";
    const parts = normPath.split("/").filter(Boolean);
    if (parts.length >= 3 && parts[parts.length - 2] === "browser") return parts[parts.length - 3];
    const ki = parts.lastIndexOf("kernels");
    if (ki >= 0 && ki + 1 < parts.length) return parts[ki + 1];
    return "";
  }

  function renderKernelsView() {
    const canDelete = cap("updater");
    const engCounts = Object.create(null);
    const inUseIds = new Set();
    const inUsePaths = new Set();
    if (canDelete) {
      state.kernels.forEach((k) => {
        const eng = asLow(k?.engine) === "junglefox" ? "junglefox" : "chroma";
        engCounts[eng] = (engCounts[eng] || 0) + 1;
      });
      state.profiles.forEach((p) => {
        const st = asLow(p?.status?.state);
        if (st === "running" || st === "starting" || st === "stopping") {
          const usedId = asLow(p.status.kernelId);
          if (usedId) inUseIds.add(usedId);
          const kp = normKernelPath(p.status.kernelPath);
          if (kp) {
            inUsePaths.add(kp);
            const derived = kernelIdFromPath(kp);
            if (derived) inUseIds.add(derived);
          }
        }
      });
    }
    $("#kernels-grid").innerHTML = state.kernels.map((k) => {
      const jf = asLow(k.engine) === "junglefox";
      const eng = jf ? "junglefox" : "chroma";
      const label = jf ? "Junglefox" : "Chroma";
      const kid = asStr(k.id).trim();
      const kExeNorm = normKernelPath(k.exePath);
      let footHtml = "";
      if (canDelete && kid) {
        const isSole = (engCounts[eng] || 0) <= 1;
        const isInUse = inUseIds.has(kid.toLowerCase()) || (Boolean(kExeNorm) && inUsePaths.has(kExeNorm));
        const isBusy = state.deletingKernelIds.has(kid);
        const disabled = isSole || isInUse || isBusy;
        const tip = isBusy ? "正在删除内核…"
          : isSole ? "至少保留一个同类型内核"
          : isInUse ? "有运行中窗口正在使用此内核"
          : "删除此旧内核目录以释放磁盘空间";
        footHtml = `
          <div class="card-actions kern-actions">
            <span class="kern-id mono truncate" title="${esc(kid)}">${esc(kid)}</span>
            <button type="button" class="btn xs danger" data-del-kernel="${esc(kid)}"${disabled ? " disabled" : ""} title="${esc(tip)}" aria-label="删除内核 ${esc(kid)}">${isBusy ? "删除中…" : "删除"}</button>
          </div>`;
      }
      return `
        <div class="s-card">
          <div class="card-head">
            <strong class="card-title">${browserSvg(jf ? "firefox" : "chrome")}<span class="truncate">${label} ${esc(asStr(k.majorVersion))}</span></strong>
            <span class="chip ok">${esc(asStr(k.sizeMb, "0"))} MB</span>
          </div>
          <div class="card-desc">完整版本：${esc(asStr(k.fullVersion, "-"))} · 引擎：${jf ? "Firefox (Juggler)" : "Chromium (CDP)"}</div>
          <div class="card-mono kern-path">${esc(asStr(k.exePath)).replace(/([\\/])/g, "$1<wbr>")}</div>${footHtml}
        </div>`;
    }).join("") || `<div class="empty-state page-empty">未扫描到 Chroma / Junglefox 内核，请确认程序同级 kernels/ 目录完整或导入 .7z 安装包。</div>`;
  }

  async function loadCookiesPageFor(id) {
    const seq = ++state.cookiePageReqSeq;
    const ta = $("#ck-page-json");
    const st = $("#ck-page-status");
    const saveBtn = $("#btn-ck-page-save");
    const clearBtn = $("#btn-ck-page-clear");
    state.cookiePageLoadedId = "";
    if (!id) {
      if (ta) ta.value = "";
      if (st) st.textContent = "暂无窗口";
      if (saveBtn) saveBtn.disabled = false;
      if (clearBtn) clearBtn.disabled = false;
      return;
    }
    if (ta) ta.value = "";
    if (st) st.textContent = "加载中...";
    if (saveBtn) saveBtn.disabled = true;
    if (clearBtn) clearBtn.disabled = true;
    try {
      const r = await A.getCookies(id);
      if (seq !== state.cookiePageReqSeq || $("#ck-page-select")?.value !== id) return;
      const list = Array.isArray(r.cookies) ? r.cookies : [];
      if (ta) ta.value = JSON.stringify(list, null, 2);
      if (st) st.textContent = `共 ${list.length} 条`;
      state.cookiePageLoadedId = id;
    } catch (e) {
      if (seq !== state.cookiePageReqSeq || $("#ck-page-select")?.value !== id) return;
      if (ta) ta.value = "[]";
      if (st) st.textContent = "提示: " + e.message;
    } finally {
      if (seq === state.cookiePageReqSeq) {
        if (saveBtn) saveBtn.disabled = false;
        if (clearBtn) clearBtn.disabled = false;
      }
    }
  }

  function renderCookiesView() {
    const sel = $("#ck-page-select");
    if (!sel) return;
    const ckItems = state.profiles.map((p) => [asStr(p.id), `${asStr(p.name, "Profile")} (${p.status?.state === "Running" ? "运行中" : "已停止"})`]);
    const ckSig = JSON.stringify(ckItems);
    if (sel.dataset.sig !== ckSig) {
      const prev = sel.value;
      sel.innerHTML = ckItems.map(([id, label]) => `<option value="${esc(id)}">${esc(label)}</option>`).join("");
      if (prev && state.profiles.some((p) => p.id === prev)) {
        sel.value = prev;
      } else if (state.cookiePageLoadedId && state.cookiePageLoadedId !== sel.value) {
        $("#ck-page-json").value = "";
        $("#ck-page-status").textContent = "";
        state.cookiePageLoadedId = "";
        if (state.activeNav === "cookies" && sel.value) loadCookiesPageFor(sel.value);
      }
      sel.dataset.sig = ckSig;
    }
  }

  async function openCookiesModal(id) {
    const seq = ++state.cookieModalReqSeq;
    const p = state.profiles.find((x) => x.id === id);
    state.cookieProfileId = id;
    $("#ck-profile-name").textContent = p ? asStr(p.name, id) : id;
    $("#ck-json").value = "";
    $("#ck-status").textContent = "加载中...";
    $("#btn-ck-save").disabled = true;
    $("#btn-ck-clear").disabled = true;
    openMask("#modal-cookies");
    try {
      const res = await A.getCookies(id);
      if (seq !== state.cookieModalReqSeq || state.cookieProfileId !== id || !$("#modal-cookies").classList.contains("open")) return;
      const list = Array.isArray(res.cookies) ? res.cookies : [];
      $("#ck-json").value = JSON.stringify(list, null, 2);
      $("#ck-status").textContent = `共读取 ${list.length} 条 Cookie`;
    } catch (e) {
      if (seq !== state.cookieModalReqSeq || state.cookieProfileId !== id) return;
      $("#ck-json").value = "[]";
      $("#ck-status").textContent = "提示: " + e.message;
    } finally {
      if (seq === state.cookieModalReqSeq) {
        $("#btn-ck-save").disabled = false;
        $("#btn-ck-clear").disabled = false;
      }
    }
  }

  function showAutoModal(id) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p || p.status?.state !== "Running") return toast("请先打开该窗口，再查看自动化接入点", "warn");
    const isJuggler = p.status?.automationProtocol === "juggler" || asLow(p.fingerprint?.browser?.product) === "firefox";
    const proto = isJuggler ? "juggler" : "cdp";
    const transport = resolveProfileDebugTransport(p);
    const origin = safeSnippetOrigin();
    const wsOrigin = origin.replace(/^http/i, "ws");
    const safeId = safeSnippetId(p.id);
    const nameEl = $("#auto-profile-name");
    const protoEl = $("#auto-proto-chip");
    const transEl = $("#auto-transport-chip");
    const lblEl = $("#auto-pw-label");
    if (nameEl) nameEl.textContent = asStr(p.name, safeId);
    if (protoEl) protoEl.textContent = proto;
    if (transEl) {
      transEl.className = transport === "pipe" ? "chip ok" : "chip";
      transEl.textContent = transport === "pipe" ? "PIPE 无端口" : "PORT";
    }
    if (lblEl) {
      lblEl.textContent = isJuggler ? "Python Playwright (--pw-bridge 桥接) 示例" : "Python Playwright (CDP) 示例";
    }
    $("#auto-http").value = isJuggler
      ? "(Junglefox 使用 Juggler 协议 / --pw-bridge 管道桥接)"
      : `${origin}/cdp/${safeId}`;
    $("#auto-ws").value = asStr(p.status.proxyWsEndpoint) || `${wsOrigin}/${isJuggler ? "playwright" : "cdp"}/${safeId}`;
    $("#auto-pw").value = isJuggler
      ? buildJunglefoxBridgeSnippet(origin, wsOrigin, safeId)
      : `import os\nfrom playwright.sync_api import sync_playwright\n\nBASE = "${origin}"\nTOKEN = os.environ.get("KAMELEO_API_TOKEN", "")\n\nwith sync_playwright() as p:\n    hdrs = {"X-Kameleo-Token": TOKEN} if TOKEN else None\n    browser = p.chromium.connect_over_cdp(f"{BASE}/cdp/${safeId}", headers=hdrs)\n    page = browser.contexts[0].pages[0]\n    page.goto("https://example.com")\n    print(page.title())\n    browser.close()`;
    openMask("#modal-auto");
  }

  function renderHealthKvList() {
    const kvEl = $("#health-kv-list");
    if (!kvEl) return;
    const h = state.health || {};
    // [label, value, status, mono]: status "ok" / "bad" colours only real health states (c.db,
    // QUIC, installed kernels, Stage 2 capabilities); plain facts stay --text-1. mono = address / path.
    const chromaCnt = Number(h.chromaKernelCount ?? h.kernelCount ?? 0) || 0;
    const jfCnt = Number(h.junglefoxKernelCount || 0) || 0;
    const pipeVal = h.debugPipe === true
      ? `已启用 (默认 ${h.defaultDebugTransport === "port" ? "PORT 回环端口" : "PIPE 无端口"})`
      : (h.defaultDebugTransport === "port" ? "PORT 回环端口" : "未支持 (需 v2.4.0+)");
    const bridgeVal = h.pwBridge === true ? "已支持 (--pw-bridge 管道桥接)" : "未支持 (需 v2.4.0+)";
    const srVal = h.scriptRunner === true
      ? (h.scriptRunnerEnabled === true ? "已启用 (本机隔离执行)" : "远程监听已禁用 (--allow-remote-scripts)")
      : "未支持 (需 v2.4.0+)";
    const rows = [
      ["引擎名称", `${h.name || "Kameleo Rust"}${h.version ? ` v${h.version}` : ""}`, "", false],
      ["本地服务监听", h.host && h.port ? `${h.host}:${h.port}` : (location.host || "—"), "", true],
      ["本地 API 防护", "零 CORS + Origin/Host 严格校验 + 256-bit 会话 Token", "", false],
      ["SQLite 持久化", h.sqliteWal ? "WAL 高并发模式 (内联静态)" : "标准模式", "", false],
      ["c.db 画布与硬件库", h.hasCdb ? "已就绪 (777 硬件 / AES-256-CBC)" : "未检测到 c.db", h.hasCdb ? "ok" : "bad", false],
      ["代理与隧道引擎", h.pureRustSsh ? "100% Pure Rust (SOCKS5 TCP+UDP / QUIC / HTTP+TLS / russh)" : "兼容模式", "", false],
      ["HTTP/3 QUIC over SOCKS5 UDP", h.quicSocks5Udp ? "已支持 (Chroma 158+ 自动协商)" : "未启用", h.quicSocks5Udp ? "ok" : "", false],
      ["调试管道 (debugPipe)", pipeVal, h.debugPipe === true ? "ok" : "", false],
      ["Junglefox 桥接 (pwBridge)", bridgeVal, h.pwBridge === true ? "ok" : "", false],
      ["脚本运行器 (scriptRunner)", srVal, h.scriptRunner === true && h.scriptRunnerEnabled === true ? "ok" : "", false],
      ["内核解压引擎", h.pureRust7z ? "100% Pure Rust (sevenz-rust)" : "7z.exe", "", false],
      ["内核运行模式", h.embeddedBundle ? "单文件内嵌自释放 (Zstd Overlay)" : "本地独立目录", "", false],
      ["当前内核目录", asStr(h.kernelsDir, "-"), "", Boolean(h.kernelsDir)],
      ["已安装 Chroma 内核", `${chromaCnt} 个${h.activeChromaVersion ? ` (v${h.activeChromaVersion})` : ""}`, chromaCnt > 0 ? "ok" : "bad", false],
      ["已安装 Junglefox 内核", `${jfCnt} 个${h.activeJunglefoxVersion ? ` (v${h.activeJunglefoxVersion})` : ""}`, jfCnt > 0 ? "ok" : "", false],
      ["运行中窗口实例", `${h.runningCount || 0} / ∞`, "", false],
    ];
    kvEl.innerHTML = rows.map(([k, v, st, mono]) => `<div class="kv-row"><span>${esc(k)}</span><strong${st ? ` class="${st}"` : ""}>${mono ? `<span class="mono">${esc(v)}</span>` : esc(v)}</strong></div>`).join("");
  }

  function openSettingsModal(tab = "appearance") {
    const ex = A.getExtras();
    applyTheme(ex.theme || "light");
    $("#set-confirm-del").checked = Boolean(ex.skipRecycleConfirm);
    $("#set-show-notes").checked = Boolean(ex.showNotes);
    renderHealthKvList();
    $$("#settings-tabs .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.stab === tab));
    $$("#modal-health .fpane").forEach((p) => p.classList.toggle("active", p.dataset.spane === tab));
    openMask("#modal-health");
    syncRefreshRouteCard(true);
    syncUpdaterCard(true);
    // The flags are otherwise as fresh as the last list refresh (up to 5 s): an engine swapped since
    // shows / hides / degrades the 刷新代理 IP & 在线更新 cards by its own answer.
    A.getHealth().then((fresh) => {
      if (fresh && typeof fresh === "object" && !Array.isArray(fresh)) state.health = fresh;
      if ($("#modal-health")?.classList.contains("open")) {
        renderHealthKvList();
        syncRefreshRouteCard();
        syncUpdaterCard(false);
      }
      reconcileScriptRunnerFromHealth();
    }).catch(() => {});
  }

  // 系统设置 › 刷新代理 IP (engines with proxyRefreshSystemProxy, 2.1.4+; hidden for an older one):
  // the route every refresh asks for (extras.refreshRoute, adapter refreshProxy) and the system
  // proxy 跟随系统代理 would use right now, read each time the settings open and on 重新检测. The
  // engine reads it fresh (Clash / v2rayN switch it at any time), so the line is never cached
  // across openings. Its address is engine text (textContent, plainHostPort); pac / bypass are
  // never shown.
  const SYS_PROXY_LOADING = "正在检测系统代理…";
  const SYS_PROXY_FAILED = "无法读取系统代理状态";
  const SYS_PROXY_UNUSABLE = "系统代理没有可用的 HTTP 代理条目（例如只配置了 SOCKS），刷新时将直连";
  // The system proxy as one sentence, "" for an odd answer. PAC wins over 未开启 even when the
  // manual switch is off (Clash's PAC mode): the engine then answers system_proxy_unsupported, not
  // no_system_proxy.
  // A v2.1.5 engine also names the proxy a refresh of an http and of an https link would take
  // (schemes): the per-protocol registry form (http=…;https=…) can cover one of them only, or give
  // two, so the line says which links go through it (server alone names only one: the https one,
  // else the http one). Each value is shown only as a plain host:port (plainHostPort); null is none
  // (that scheme goes direct). A value that cannot be shown is a proxy the refresh would still take:
  // the line then says nothing built on the schemes (as for a server that cannot be shown: "").
  // An engine without schemes keeps the server line.
  function sysProxyText(sp) {
    if (!sp || typeof sp !== "object" || Array.isArray(sp) || typeof sp.enabled !== "boolean") return "";
    if (sp.enabled && sp.supported === true) {
      const env = sp.source === "env" ? "（来自环境变量 KAMELEO_SYSTEM_PROXY）" : "";
      const sc = sp.schemes;
      if (sc && typeof sc === "object" && !Array.isArray(sc)) {
        const http = plainHostPort(sc.http);
        const https = plainHostPort(sc.https);
        if ((sc.http != null && !http) || (sc.https != null && !https)) return "";
        if (http && https) return http === https ? `当前系统代理：${http}${env}` : `当前系统代理：http 链接 ${http}，https 链接 ${https}`;
        if (http) return `当前系统代理：${http}（仅 http 链接；https 链接将直连）`;
        if (https) return `当前系统代理：${https}（仅 https 链接；http 链接将直连）`;
        return SYS_PROXY_UNUSABLE;
      }
      const server = plainHostPort(sp.server);
      if (!server) return "";
      return `当前系统代理：${server}${env}`;
    }
    if (sp.pac === true) return "系统代理使用 PAC 自动配置，暂不支持，刷新时将直连";
    if (sp.enabled) return SYS_PROXY_UNUSABLE;
    return "未开启系统代理，刷新时直连";
  }
  function renderSysProxyLine() {
    const el = $("#set-sys-proxy-status");
    if (!el) return;
    const sys = state.sysProxy.loading ? "" : sysProxyText(state.sysProxy.data);
    // 直连 chosen: the line still tells what the system has, and that a usable proxy is not used
    // (the other sentences already end in 直连: no second 直连 after them).
    const unused = A.getExtras().refreshRoute === "direct" && sys.startsWith("当前系统代理：");
    const text = state.sysProxy.loading ? SYS_PROXY_LOADING
      : sys ? `${sys}${unused ? "（已选直连，不使用）" : ""}` : SYS_PROXY_FAILED;
    // Only a change is written: the line is a live region and the 5 s poll re-syncs the card.
    if (el.textContent !== text) el.textContent = text;
  }
  async function loadSysProxyStatus() {
    const seq = ++state.sysProxySeq;
    state.sysProxy = { loading: true, data: null };
    renderSysProxyLine();
    let data = null;
    try { data = await A.getSystemProxy(); } catch {}
    // The settings closed (or reopened) or 重新检测 ran meanwhile: a newer read owns the line.
    if (seq !== state.sysProxySeq || !$("#modal-health")?.classList.contains("open")) return;
    state.sysProxy = { loading: false, data };
    renderSysProxyLine();
  }
  // The card follows the engine's flag (a reconnect to an older / newer build hides / shows it) and
  // the stored choice; `load`: read the status line again (it is also read when the card appears).
  function syncRefreshRouteCard(load = false) {
    const card = $("#set-refresh-route-card");
    if (!card) return;
    const on = cap("proxyRefreshSystemProxy");
    const shown = !card.classList.contains("hidden");
    card.classList.toggle("hidden", !on);
    if (!on) { state.sysProxySeq++; return; } // a read in flight is about the engine that left
    const route = A.getExtras().refreshRoute === "direct" ? "direct" : "auto";
    $$("#set-refresh-route [data-refresh-route]").forEach((b) => {
      const sel = b.dataset.refreshRoute === route;
      b.classList.toggle("active", sel);
      b.setAttribute("aria-pressed", String(sel));
    });
    if (load || !shown) loadSysProxyStatus();
    else renderSysProxyLine();
  }

  // ---- 系统设置 › 在线更新 (Modular Online Updater, engine 2.2.0+, health.updater) ----
  const UPDATER_COMPONENTS = Object.freeze([
    Object.freeze({ key: "app", label: "Kameleo 桌面程序", code: "app", canRollback: true }),
    Object.freeze({ key: "engine", label: "独立无头引擎", code: "engine", canRollback: true }),
    Object.freeze({ key: "cdb", label: "c.db 指纹硬件库", code: "cdb", canRollback: true }),
    Object.freeze({ key: "chroma", label: "Chroma 内核", code: "chroma", canRollback: false }),
    Object.freeze({ key: "junglefox", label: "Junglefox 内核", code: "junglefox", canRollback: false }),
  ]);
  const UPDATER_COMP_MAP = Object.freeze(
    UPDATER_COMPONENTS.reduce((acc, item) => { acc[item.key] = item; return acc; }, Object.create(null))
  );
  const UPDATER_STATUS_ZH = Object.freeze(Object.assign(Object.create(null), {
    up_to_date: Object.freeze({ text: "已是最新", cls: "ok" }),
    update_available: Object.freeze({ text: "有新版本", cls: "upd-chip-brand" }),
    not_installed: Object.freeze({ text: "未安装", cls: "muted" }),
    requires_newer_app: Object.freeze({ text: "需先升级主程序", cls: "upd-chip-warn" }),
    not_in_manifest: Object.freeze({ text: "源中未提供", cls: "muted" }),
  }));
  const UPDATER_PHASE_ZH = Object.freeze(Object.assign(Object.create(null), {
    starting: "准备中",
    checking: "校验清单",
    downloading: "下载中",
    verifying: "校验 SHA-256",
    extracting: "解压中",
    applying: "替换中",
    done: "完成",
    cancelled: "已取消",
    failed: "失败",
  }));
  const UPDATER_ACTIVE_PHASES = new Set(["starting", "checking", "downloading", "verifying", "extracting", "applying"]);
  const UPDATER_CHANNEL_ZH = Object.freeze(Object.assign(Object.create(null), {
    stable: "稳定版",
    beta: "测试版",
    nightly: "每日构建",
    canary: "预览版",
  }));
  const UPDATER_ERR_ZH = Object.freeze(Object.assign(Object.create(null), {
    not_configured: "尚未配置更新源 URL，请先填写并保存",
    manifest_url_empty: "尚未配置更新源 URL，请先填写并保存",
    missing_manifest_url: "尚未配置更新源 URL，请先填写并保存",
    invalid_url: "更新源 URL 格式无效（需为 https:// 或启用允许明文后的 http://，且不能包含用户名或密码）",
    invalid_body: "请求参数格式无效",
    invalid_route: "下载路线参数无效",
    invalid_pubkey: "Ed25519 公钥格式无效（需为 64 位十六进制或 32 字节 Base64）",
    invalid_public_key: "Ed25519 公钥格式无效（需为 64 位十六进制或 32 字节 Base64）",
    invalid_component: "未知的更新组件",
    invalid_sha256: "SHA-256 校验值格式无效",
    sha256_mismatch: "文件 SHA-256 校验失败，已自动中止并丢弃下载内容",
    checksum_mismatch: "文件 SHA-256 校验失败，已自动中止并丢弃下载内容",
    hash_mismatch: "文件 SHA-256 校验失败，已自动中止并丢弃下载内容",
    expected_sha256_mismatch: "远端清单中的文件校验值已变更，请重新点击「检查更新」后再试",
    manifest_changed: "远端清单已更新，请重新点击「检查更新」后再试",
    size_mismatch: "下载文件大小与清单声明不一致，已自动中止",
    size_exceeded: "文件体积超出安全上限，已自动中止",
    payload_too_large: "文件体积超出安全上限，已自动中止",
    manifest_too_large: "更新清单超过 1 MiB 上限，已拒绝读取",
    http_not_allowed: "未勾选「允许 HTTP 明文源」，已拒绝非 HTTPS 连接",
    https_downgrade: "检测到 HTTPS 降级为 HTTP 的不安全重定向，已拦截",
    redirect_downgrade: "检测到 HTTPS 降级为 HTTP 的不安全重定向，已拦截",
    redirect_blocked: "更新链接的重定向不安全或被拦截",
    too_many_redirects: "更新链接重定向次数过多，已中止",
    sig_missing: "未找到 manifest.json.sig 签名文件",
    signature_missing: "未找到 manifest.json.sig 签名文件",
    sig_fetch_failed: "无法下载 manifest.json.sig 签名文件",
    sig_invalid: "Ed25519 签名校验未通过，清单可能已被篡改或公钥不匹配",
    signature_invalid: "Ed25519 签名校验未通过，清单可能已被篡改或公钥不匹配",
    signature_mismatch: "Ed25519 签名校验未通过，清单可能已被篡改或公钥不匹配",
    bad_signature: "Ed25519 签名校验未通过，清单可能已被篡改或公钥不匹配",
    sig_parse_error: "manifest.json.sig 签名格式无效",
    manifest_invalid: "更新清单 manifest.json 格式无效",
    invalid_manifest: "更新清单 manifest.json 格式无效",
    parse_error: "更新清单 JSON 解析失败",
    unsupported_schema: "更新清单 schema 版本不受支持",
    unauthorized: "更新源认证失败（401/403），请检查访问令牌",
    forbidden: "更新源拒绝访问（403），请检查访问令牌权限",
    auth_failed: "更新源认证失败，请检查访问令牌",
    not_found: "更新源中未找到请求的清单或组件文件（404）",
    component_not_found: "更新清单中未包含该组件",
    not_in_manifest: "更新清单中未包含该组件",
    fetch_failed: "无法从更新源获取数据，请检查网络、地址或下载路线",
    http_error: "更新源返回 HTTP 错误",
    download_failed: "下载组件文件失败，请稍后重试",
    network_error: "网络连接失败，请检查网络或下载路线",
    connect: "无法连接更新源，请检查网络、地址或下载路线",
    proxy_connect: "经系统代理连接更新源失败（代理拒绝、需要认证或无法访问目标）",
    timeout: "连接更新源超时，请稍后重试",
    update_busy: "已有更新任务正在进行中，请等待完成或先取消",
    busy: "已有更新任务正在进行中，请等待完成或先取消",
    profiles_running: "仍有浏览器窗口正在运行，请先关闭全部窗口后再操作",
    requires_newer_app: "该内核需要更高版本的 Kameleo 主程序，请先升级主程序",
    not_writable: "目标目录不可写，请检查文件夹权限",
    permission_denied: "目标目录权限不足，无法写入更新文件",
    extract_failed: "归档解压失败，现有文件未受影响",
    archive_invalid: "归档文件损坏或格式不受支持",
    zip_slip: "检测到不安全的归档路径，已拦截",
    unsafe_archive: "归档安全校验未通过，已拦截",
    validation_failed: "下载文件完整性校验未通过，未替换现有文件",
    invalid_binary: "下载文件不是有效的 Windows 可执行文件",
    invalid_pe: "下载文件不是有效的 Windows 可执行文件",
    invalid_cdb: "下载文件不是有效的 c.db 指纹硬件库",
    rollback_unavailable: "未找到该组件的可回退备份文件",
    no_backup: "未找到该组件的可回退备份文件",
    backup_not_found: "未找到该组件的可回退备份文件",
    rollback_failed: "回退失败，请检查文件是否被占用",
    apply_failed: "替换文件失败，请检查文件是否被占用",
    io_error: "读写更新文件时发生磁盘错误",
    cancelled: "更新任务已取消",
    restart_unavailable: "当前环境不支持自动重启，请手动重新打开程序",
    restart_failed: "触发重启失败，请手动重新打开程序",
    kernel_in_use: "该内核正被运行中的窗口使用，请先关闭相关窗口后再删除",
    last_kernel: "至少保留一个同类型内核，无法删除最后一个",
    invalid_kernel_id: "内核目录标识无效，已拒绝删除",
    untrusted_path: "内核目录路径不受信任，已拒绝删除",
    kernel_untrusted: "内核目录为符号链接或不受信任路径，已拒绝删除",
    kernel_not_found: "未找到该内核目录（可能已被删除）",
    kernel_delete_failed: "删除内核目录失败，请确认无进程占用且目录可写",
    blocked_address: "更新地址指向被拦截的网络地址",
    dns: "无法解析更新源域名（DNS 查询失败），请检查网络或下载路线",
    http_status: "更新源返回 HTTP 错误",
    invalid_query: "请求查询参数无效",
    invalid_token: "访问令牌格式无效（不能包含换行或控制字符）",
    token_decrypt_failed: "无法解密已保存的访问令牌，请重新输入并保存",
    token_io: "保存或读取访问令牌文件失败，请检查数据目录权限",
    config_io: "读写在线更新配置文件失败，请检查数据目录权限",
    internal_error: "引擎内部错误，请稍后重试",
    internal: "引擎内部错误，请稍后重试",
  }));

  const UPDATER_POLL_MS = 500;

  function fmtUpdaterMb(bytes, allowZero = false) {
    if (bytes === null || bytes === undefined || bytes === "") return "—";
    const v = Number(bytes);
    if (!Number.isFinite(v) || v < 0) return "—";
    if (v === 0) return allowZero ? "0 MB" : "—";
    const mb = v / 1048576;
    if (mb < 0.01) return "< 0.01 MB";
    if (mb < 1) return `${mb.toFixed(2)} MB`;
    if (mb >= 100) return `${Math.round(mb)} MB`;
    return `${mb.toFixed(1).replace(/\.0$/, "")} MB`;
  }

  function scrubUpdaterSecret(text, secretHint = "") {
    let s = asStr(text);
    if (secretHint && secretHint.length >= 4 && s.includes(secretHint)) {
      s = s.split(secretHint).join("[已隐藏]");
    }
    return s.replace(/Bearer\s+\S+/gi, "Bearer [已隐藏]");
  }

  function updaterErrorText(code, rawError, status = 0, secretHint = "") {
    const c = asLow(code);
    if (c === "http_status") {
      const m = /\bHTTP\s+(\d{3})\b/i.exec(asStr(rawError));
      const up = m ? Number(m[1]) : 0;
      if (up === 401) return "更新源认证失败（HTTP 401），请检查访问令牌";
      if (up === 403) return "更新源拒绝访问（HTTP 403），请检查访问令牌权限";
      if (up === 404) return "更新源中未找到请求的清单或组件文件（HTTP 404）";
      if (up === 429) return "更新源请求过于频繁（HTTP 429），请稍后重试";
      if (up >= 500 && up <= 599) return `更新源服务器异常（HTTP ${up}），请稍后重试`;
      if (up >= 100 && up <= 599) return `更新源返回 HTTP ${up} 错误`;
      return UPDATER_ERR_ZH.http_status;
    }
    if (c) {
      const mapped = safeGet(UPDATER_ERR_ZH, c, "");
      if (mapped) return mapped;
    }
    if (status === 401) return UPDATER_ERR_ZH.unauthorized;
    if (status === 403) return UPDATER_ERR_ZH.forbidden;
    if (status === 404) return UPDATER_ERR_ZH.not_found;
    if (status === 409) return "当前状态冲突（可能有更新任务进行中或仍有运行中窗口）";
    const cleaned = scrubUpdaterSecret(htmlToText(asStr(rawError)), secretHint)
      .split(/\r?\n/)[0]
      .replace(/\s+/g, " ")
      .trim();
    if (!cleaned) return status >= 500 ? "更新服务暂不可用，请稍后重试" : "操作失败，请稍后重试";
    return cleaned.length > 140 ? `${cleaned.slice(0, 140)}…` : cleaned;
  }

  function updaterRouteText(obj) {
    if (!obj || typeof obj !== "object" || typeof obj.route !== "string") return "";
    if (obj.route === "system_proxy") {
      const px = plainHostPort(obj.proxy);
      return px ? `经系统代理 ${px}` : "经系统代理";
    }
    if (obj.route === "direct") {
      if (typeof obj.routeNote === "string" && obj.routeNote) {
        return safeGet(ROUTE_NOTE_ZH, obj.routeNote, "直连");
      }
      return "直连";
    }
    return "";
  }

  function updaterChannelLabel(ch) {
    const raw = asStr(ch).trim();
    if (!raw) return "";
    return safeGet(UPDATER_CHANNEL_ZH, raw.toLowerCase(), raw);
  }

  function isUpdaterHttpUrl(raw) {
    return /^http:\/\//i.test(asStr(raw).trim());
  }

  function updaterCompLabel(key) {
    const meta = safeGet(UPDATER_COMP_MAP, asLow(key), null);
    return meta ? meta.label : asStr(key, "未知组件");
  }

  function getUpdaterRunningProfiles() {
    const st = state.updater.status;
    const healthCount = Number(state.health?.runningCount);
    const hasHealth = state.loaded && Number.isFinite(healthCount) && healthCount >= 0;
    const stCount = Number(st?.runningProfiles);
    const hasSt = st && typeof st.runningProfiles === "number" && Number.isFinite(stCount) && stCount >= 0;
    if (hasSt && (!hasHealth || state.updater.statusAt >= state.lastRefreshAt)) return stCount;
    if (hasHealth) return healthCount;
    const ckCount = Number(state.updater.check?.runningProfiles);
    return Number.isFinite(ckCount) && ckCount >= 0 ? ckCount : 0;
  }

  function getUpdaterRollbackMap() {
    const out = { app: false, engine: false, cdb: false };
    const ck = state.updater.check?.rollback;
    const st = state.updater.status?.rollback;
    const hasSt = Boolean(st && typeof st === "object");
    const hasCk = Boolean(ck && typeof ck === "object");
    const src = hasSt && (!hasCk || state.updater.statusAt >= state.updater.checkAt)
      ? st
      : (hasCk ? ck : null);
    if (src) {
      out.app = src.app === true;
      out.engine = src.engine === true;
      out.cdb = src.cdb === true;
    }
    return out;
  }

  function computeHasAvailableUpdates(checkObj) {
    const comps = checkObj && typeof checkObj.components === "object" ? checkObj.components : null;
    if (!comps) return false;
    return UPDATER_COMPONENTS.some((m) => comps[m.key]?.status === "update_available");
  }

  function renderUpdaterNavDot() {
    const dot = $("#nav-update-dot");
    if (!dot) return;
    const on = cap("updater") && (state.updater.hasAvailable || state.updater.status?.pendingRestart === true);
    dot.classList.toggle("hidden", !on);
    const navBtn = $("#btn-nav-settings");
    if (navBtn) {
      if (state.updater.status?.pendingRestart === true) navBtn.title = "系统设置（有更新待重启生效）";
      else if (state.updater.hasAvailable) navBtn.title = "系统设置（发现可用更新）";
      else navBtn.removeAttribute("title");
    }
  }

  function renderUpdaterHttpWarn() {
    const box = $("#upd-http-warn");
    if (!box) return;
    if (!cap("updater")) { box.classList.add("hidden"); return; }
    const allowHttp = Boolean($("#upd-allow-http")?.checked);
    const url = asStr($("#upd-manifest-url")?.value);
    box.classList.toggle("hidden", !(allowHttp || isUpdaterHttpUrl(url)));
  }

  function renderUpdaterTokenHint() {
    const hint = $("#upd-token-hint");
    const clearBtn = $("#btn-upd-clear-token");
    if (!hint || !clearBtn) return;
    const cfg = state.updater.config;
    const hasToken = cfg?.hasToken === true;
    const src = asLow(cfg?.tokenSource);
    const supported = cap("updater");
    if (!supported) {
      hint.textContent = "未配置访问令牌（仅私有更新源需要）";
      clearBtn.classList.add("hidden");
      clearBtn.disabled = true;
      return;
    }
    if (hasToken && src === "env") {
      hint.textContent = "已配置（来自环境变量 KAMELEO_UPDATER_TOKEN，留空保持不变）";
      clearBtn.classList.remove("hidden");
      clearBtn.disabled = true;
      clearBtn.title = "当前令牌来自环境变量 KAMELEO_UPDATER_TOKEN，无法在界面中清除";
    } else if (hasToken) {
      hint.textContent = "已加密保存（留空保持不变）";
      clearBtn.classList.remove("hidden");
      clearBtn.disabled = state.updater.clearingToken || state.updater.saving || state.updater.restarting;
      clearBtn.title = "清除已加密保存的访问令牌";
    } else {
      hint.textContent = "未配置访问令牌（仅私有更新源需要）";
      clearBtn.classList.add("hidden");
      clearBtn.disabled = true;
      clearBtn.removeAttribute("title");
    }
  }

  function renderUpdaterSigBadge() {
    const badge = $("#upd-sig-badge");
    if (!badge) return;
    const ck = state.updater.check;
    if (!cap("updater") || !ck || typeof ck !== "object") {
      badge.classList.add("hidden");
      badge.textContent = "";
      badge.className = "chip muted hidden";
      return;
    }
    if (ck.signatureStatus === "verified") {
      badge.className = "chip ok";
      badge.textContent = "已通过 Ed25519 验签";
    } else {
      badge.className = "chip upd-chip-warn";
      badge.textContent = "仅 SHA-256 校验（未配置公钥）";
    }
  }

  function renderUpdaterRestartBanner() {
    const banner = $("#upd-restart-banner");
    if (!banner) return;
    const st = state.updater.status;
    const show = cap("updater") && st?.pendingRestart === true;
    banner.classList.toggle("hidden", !show);
    if (!show) return;
    const list = Array.isArray(st.pendingRestartComponents)
      ? st.pendingRestartComponents.map((k) => updaterCompLabel(k)).filter(Boolean)
      : [];
    const titleEl = $("#upd-restart-title");
    if (titleEl) {
      titleEl.textContent = list.length
        ? `${list.join("、")} 已更新就绪，重启后生效`
        : "主程序 / 引擎已更新就绪，重启后生效";
    }
    const running = getUpdaterRunningProfiles();
    const active = st.active === true;
    const subEl = $("#upd-restart-sub");
    const btn = $("#btn-upd-restart");
    if (state.updater.restarting) {
      if (subEl) {
        subEl.textContent = "正在重启服务，恢复后将自动刷新页面…";
        subEl.classList.remove("hidden");
      }
      if (btn) { btn.disabled = true; btn.textContent = "正在重启…"; btn.title = "正在重启服务"; }
    } else if (active) {
      if (subEl) {
        subEl.textContent = "请等待当前更新任务结束后再重启。";
        subEl.classList.remove("hidden");
      }
      if (btn) { btn.disabled = true; btn.textContent = "立即重启"; btn.title = "有更新任务正在进行中"; }
    } else if (running > 0) {
      if (subEl) {
        subEl.textContent = `当前有 ${running} 个运行中的窗口，请先关闭全部窗口后再重启。`;
        subEl.classList.remove("hidden");
      }
      if (btn) { btn.disabled = true; btn.textContent = "立即重启"; btn.title = "请先关闭运行中的窗口"; }
    } else {
      if (subEl) { subEl.textContent = ""; subEl.classList.add("hidden"); }
      if (btn) { btn.disabled = false; btn.textContent = "立即重启"; btn.title = "重启以启用新版本"; }
    }
  }

  function renderUpdaterProgress() {
    const box = $("#upd-progress-box");
    if (!box) return;
    const st = state.updater.status;
    const job = st && st.job && typeof st.job === "object" ? st.job : null;
    const isActive = Boolean(st?.active === true || (job && UPDATER_ACTIVE_PHASES.has(asLow(job.phase))));
    if (!cap("updater") || !job || !isActive) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    const phaseKey = asLow(job.phase, "starting");
    const phaseText = safeGet(UPDATER_PHASE_ZH, phaseKey, "处理中");
    const compEl = $("#upd-prog-comp");
    const phaseEl = $("#upd-prog-phase");
    const fillEl = $("#upd-prog-fill");
    const barEl = $("#upd-prog-bar");
    const bytesEl = $("#upd-prog-bytes");
    const pctEl = $("#upd-prog-pct");
    const routeEl = $("#upd-prog-route");
    const cancelBtn = $("#btn-upd-cancel");

    const verHint = asStr(job.latestVersion || job.latestId).trim();
    if (compEl) compEl.textContent = verHint ? `${updaterCompLabel(job.component)} (${verHint})` : updaterCompLabel(job.component);
    if (phaseEl) {
      phaseEl.textContent = phaseText;
      phaseEl.className = "chip upd-chip-brand";
    }
    const dl = Math.max(0, Number(job.downloadedBytes) || 0);
    const total = Math.max(0, Number(job.totalBytes) || 0);
    const rawPct = Number.isFinite(Number(job.percent))
      ? Number(job.percent)
      : (total > 0 ? (dl * 100) / total : 0);
    const pct = Math.max(0, Math.min(100, Math.round(rawPct)));
    if (fillEl) fillEl.style.width = `${pct}%`;
    if (barEl) barEl.setAttribute("aria-valuenow", String(pct));
    if (bytesEl) bytesEl.textContent = total > 0 ? `${fmtUpdaterMb(dl, true)} / ${fmtUpdaterMb(total, true)}` : `${fmtUpdaterMb(dl, true)} / —`;
    if (pctEl) pctEl.textContent = `${pct}%`;
    const rText = updaterRouteText(job);
    if (routeEl) {
      if (rText) { routeEl.textContent = `下载路线：${rText}`; routeEl.classList.remove("hidden"); }
      else { routeEl.textContent = ""; routeEl.classList.add("hidden"); }
    }
    if (cancelBtn) cancelBtn.disabled = phaseKey === "applying";
  }

  function renderUpdaterSummary() {
    const el = $("#upd-summary");
    if (!el) return;
    const ck = state.updater.check;
    if (!cap("updater") || !ck || typeof ck !== "object") {
      el.classList.add("hidden");
      el.innerHTML = "";
      return;
    }
    const parts = [];
    const chLabel = updaterChannelLabel(ck.channel);
    if (chLabel) parts.push(`<span class="chip">${esc(chLabel)}</span>`);
    if (ck.publishedAt) parts.push(`<span>发布时间：${esc(fmtTime(ck.publishedAt))}</span>`);
    if (ck.checkedAt) parts.push(`<span>检查于：${esc(fmtTime(ck.checkedAt))}</span>`);
    const rt = updaterRouteText(ck);
    if (rt) parts.push(`<span>路线：${esc(rt)}</span>`);
    const notes = asStr(ck.notes).trim();
    const notesHtml = notes ? `<div class="upd-summary-notes">${esc(notes)}</div>` : "";
    el.innerHTML = `<div class="upd-summary-meta">${parts.join("")}</div>${notesHtml}`;
    el.classList.remove("hidden");
  }

  function renderUpdaterComponents() {
    const wrap = $("#upd-comp-wrap");
    const listEl = $("#upd-comp-list");
    const stripEl = $("#upd-rollback-strip");
    const idleEl = $("#upd-idle-hint");
    if (!wrap || !listEl || !stripEl || !idleEl) return;

    if (!cap("updater")) {
      wrap.classList.add("hidden");
      listEl.innerHTML = "";
      stripEl.classList.add("hidden");
      stripEl.innerHTML = "";
      idleEl.classList.add("hidden");
      return;
    }

    const ck = state.updater.check;
    const rollback = getUpdaterRollbackMap();
    const running = getUpdaterRunningProfiles();
    const jobActive = Boolean(state.updater.status?.active === true);
    const busyAny = jobActive || Boolean(state.updater.applyingComp) || Boolean(state.updater.rollingBackComp) || state.updater.restarting;

    if (!ck || typeof ck !== "object") {
      wrap.classList.add("hidden");
      listEl.innerHTML = "";
      const rbKeys = ["app", "engine", "cdb"].filter((k) => rollback[k]);
      if (rbKeys.length) {
        const rbDis = busyAny || running > 0;
        const rbTip = running > 0 ? "请先关闭运行中的窗口后再回退" : busyAny ? "有更新任务正在进行中" : "回退至上一版本备份";
        stripEl.innerHTML = `<span>检测到可回退备份：</span>` + rbKeys.map((k) => (
          `<button type="button" class="btn xs" data-upd-rollback="${esc(k)}"${rbDis ? " disabled" : ""} title="${esc(rbTip)}">回退 ${esc(updaterCompLabel(k))}</button>`
        )).join("");
        stripEl.classList.remove("hidden");
      } else {
        stripEl.classList.add("hidden");
        stripEl.innerHTML = "";
      }
      const hasUrl = Boolean(asStr(state.updater.config?.manifestUrl).trim());
      idleEl.textContent = hasUrl
        ? "点击「检查更新」获取各组件最新版本与 SHA-256 校验信息。"
        : "默认未配置更新源，保持完全离线；自动检查仅在已配置更新源时生效。";
      idleEl.classList.remove("hidden");
      return;
    }

    stripEl.classList.add("hidden");
    stripEl.innerHTML = "";
    idleEl.classList.add("hidden");

    const comps = ck.components && typeof ck.components === "object" ? ck.components : Object.create(null);
    listEl.innerHTML = UPDATER_COMPONENTS.map((meta) => {
      const c = comps[meta.key] && typeof comps[meta.key] === "object"
        ? comps[meta.key]
        : { component: meta.key, status: "not_in_manifest", writable: true };
      const stKey = asLow(c.status, "not_in_manifest");
      const stInfo = safeGet(UPDATER_STATUS_ZH, stKey, UPDATER_STATUS_ZH.not_in_manifest);

      const curVer = asStr(c.currentVersion).trim();
      const curId = asStr(c.currentId).trim();
      const curDisp = curVer || curId || (stKey === "not_installed" ? "未安装" : "—");
      const curTitle = curId && curVer && curId !== curVer ? `${curVer} (${curId})` : curDisp;

      const latVer = asStr(c.latestVersion).trim();
      const latId = asStr(c.latestId).trim();
      const latDisp = latVer || latId || "—";
      const latTitle = latId && latVer && latId !== latVer ? `${latVer} (${latId})` : latDisp;

      const noteStr = asStr(c.notes).trim();
      const sizeStr = fmtUpdaterMb(c.size);

      const actions = [];
      if (stKey === "update_available" || stKey === "not_installed" || stKey === "requires_newer_app") {
        const isInstall = stKey === "not_installed";
        const isThisApplying = state.updater.applyingComp === meta.key;
        let btnLabel = isThisApplying ? "提交中…" : (isInstall ? "下载安装" : "更新");
        let disabled = false;
        let tip = isInstall ? `下载并安装 ${meta.label}` : `更新 ${meta.label}`;
        if (stKey === "requires_newer_app") {
          disabled = true;
          const minApp = asStr(c.minAppVersion).trim();
          tip = minApp ? `需先将主程序升级至 v${minApp} 或更高版本` : "需先升级主程序";
        } else if (c.writable === false) {
          disabled = true;
          tip = "目标目录不可写，请检查文件夹权限";
        } else if (busyAny) {
          disabled = true;
          tip = "当前有更新任务正在进行中";
        } else if (c.requiresIdleProfiles === true && running > 0) {
          disabled = true;
          tip = `请先关闭 ${running} 个运行中的窗口后再更新`;
        }
        const sha = asStr(c.latestSha256).trim().toLowerCase();
        const btnCls = stKey === "update_available" ? "btn xs primary" : "btn xs soft";
        actions.push(
          `<button type="button" class="${btnCls}" data-upd-apply="${esc(meta.key)}" data-upd-sha="${esc(sha)}"${disabled ? " disabled" : ""} title="${esc(tip)}">${esc(btnLabel)}</button>`
        );
      }
      if (meta.canRollback && rollback[meta.key] === true) {
        const isThisRb = state.updater.rollingBackComp === meta.key;
        let rbDis = false;
        let rbTip = `将 ${meta.label} 回退至上一版本备份`;
        if (busyAny) {
          rbDis = true;
          rbTip = "当前有更新任务正在进行中";
        } else if (running > 0) {
          rbDis = true;
          rbTip = `请先关闭 ${running} 个运行中的窗口后再回退`;
        }
        actions.push(
          `<button type="button" class="btn xs" data-upd-rollback="${esc(meta.key)}"${rbDis ? " disabled" : ""} title="${esc(rbTip)}">${isThisRb ? "回退中…" : "回退"}</button>`
        );
      }
      const actHtml = actions.length ? actions.join("") : `<span class="field-help">—</span>`;

      const verLines = stKey === "not_in_manifest"
        ? `<span class="upd-ver-line" title="${esc(curTitle)}">${esc(curDisp)}</span>`
        : `<span class="upd-ver-line" title="当前：${esc(curTitle)}">当前 ${esc(curDisp)}</span><span class="upd-ver-line${stKey === "update_available" ? " upd-ver-new" : ""}" title="最新：${esc(latTitle)}">最新 ${esc(latDisp)}</span>`;

      return `
        <div class="upd-comp-row" data-upd-row="${esc(meta.key)}">
          <div class="upd-comp-name">
            <div class="upd-comp-title">
              <span class="truncate">${esc(meta.label)}</span>
              <span class="upd-comp-code">(${esc(meta.code)})</span>
            </div>
            ${noteStr ? `<div class="upd-comp-note" title="${esc(noteStr)}">${esc(noteStr)}</div>` : ""}
          </div>
          <div class="upd-comp-ver">${verLines}</div>
          <div class="upd-col-size">${esc(sizeStr)}</div>
          <div class="upd-comp-status"><span class="chip ${esc(stInfo.cls)}">${esc(stInfo.text)}</span></div>
          <div class="upd-col-act">${actHtml}</div>
        </div>`;
    }).join("");
    wrap.classList.remove("hidden");
  }

  function renderUpdaterRouteButtons() {
    const route = state.updater.selectedRoute === "direct" ? "direct" : "auto";
    const dis = !cap("updater") || state.updater.saving || state.updater.restarting;
    $$("#upd-route [data-upd-route]").forEach((b) => {
      const sel = b.dataset.updRoute === route;
      b.classList.toggle("active", sel);
      b.setAttribute("aria-pressed", String(sel));
      b.disabled = dis;
    });
  }

  function renderUpdaterCard() {
    const card = $("#set-updater-card");
    if (!card) return;
    const supported = cap("updater");
    $("#upd-degraded-msg")?.classList.toggle("hidden", supported);
    const wrap = $("#upd-controls-wrap");
    if (wrap) wrap.classList.toggle("is-disabled", !supported);

    const disableInputs = !supported || state.updater.saving || state.updater.restarting;
    ["#upd-manifest-url", "#upd-token", "#upd-pubkey", "#upd-allow-http", "#upd-auto-check"].forEach((sel) => {
      const el = $(sel);
      if (el) el.disabled = disableInputs;
    });
    renderUpdaterRouteButtons();

    const saveBtn = $("#btn-upd-save");
    if (saveBtn) {
      saveBtn.disabled = !supported || state.updater.saving || state.updater.restarting;
      saveBtn.textContent = state.updater.saving ? "保存中…" : "保存配置";
    }
    const checkBtn = $("#btn-upd-check");
    if (checkBtn) {
      const jobActive = Boolean(state.updater.status?.active === true);
      checkBtn.disabled = !supported || state.updater.checking || state.updater.saving || jobActive || state.updater.restarting;
      checkBtn.textContent = state.updater.checking ? "检查中…" : "检查更新";
    }

    const errBox = $("#upd-err-box");
    const errText = $("#upd-err-text");
    if (errBox && errText) {
      const showErr = supported && Boolean(state.updater.error);
      errBox.classList.toggle("hidden", !showErr);
      if (showErr) errText.textContent = state.updater.error;
      else errText.textContent = "";
    }

    const routeInfo = $("#upd-route-info");
    if (routeInfo) {
      if (!supported) {
        routeInfo.textContent = "";
      } else if (state.updater.check) {
        const rt = updaterRouteText(state.updater.check);
        routeInfo.textContent = rt ? `上次检查路线：${rt}` : "";
      } else if (state.updater.lastErrRoute) {
        routeInfo.textContent = `上次请求路线：${state.updater.lastErrRoute}`;
      } else {
        routeInfo.textContent = "";
      }
    }

    renderUpdaterTokenHint();
    renderUpdaterHttpWarn();
    renderUpdaterSigBadge();
    renderUpdaterRestartBanner();
    renderUpdaterProgress();
    renderUpdaterSummary();
    renderUpdaterComponents();
    renderUpdaterNavDot();
  }

  function applyUpdaterConfigToForm(cfg) {
    if (!cfg || typeof cfg !== "object") return;
    const urlEl = $("#upd-manifest-url");
    const pubEl = $("#upd-pubkey");
    const httpEl = $("#upd-allow-http");
    const autoEl = $("#upd-auto-check");
    if (urlEl) urlEl.value = asStr(cfg.manifestUrl);
    if (pubEl) pubEl.value = asStr(cfg.publicKey);
    if (httpEl) httpEl.checked = cfg.allowHttp === true;
    if (autoEl) autoEl.checked = cfg.autoCheck === true;
    state.updater.selectedRoute = cfg.route === "direct" ? "direct" : "auto";
    state.updater.configDirty = false;
  }

  function stopUpdaterPoll() {
    if (state.updater.pollTimer) {
      clearTimeout(state.updater.pollTimer);
      state.updater.pollTimer = 0;
    }
  }

  function stopUpdaterRestartPoll() {
    if (state.updater.restartTimer) {
      clearTimeout(state.updater.restartTimer);
      state.updater.restartTimer = 0;
    }
  }

  function scheduleUpdaterPoll(delayMs = UPDATER_POLL_MS) {
    stopUpdaterPoll();
    if (!cap("updater")) return;
    state.updater.pollTimer = setTimeout(() => {
      state.updater.pollTimer = 0;
      pollUpdaterStatusOnce();
    }, delayMs);
  }

  async function handleUpdaterJobTerminal(job) {
    if (!job || typeof job !== "object") return;
    const jid = asStr(job.jobId || `${job.component}:${job.finishedAt || job.startedAt}`);
    if (jid && state.updater.lastDoneJobId === jid) return;
    if (jid) state.updater.lastDoneJobId = jid;
    const phase = asLow(job.phase);
    const label = updaterCompLabel(job.component);
    if (phase === "done") {
      state.updater.error = "";
      const ver = asStr(job.latestVersion || job.latestId).trim();
      const verSuffix = ver ? ` (${ver})` : "";
      const restartSuffix = job.restartRequired ? "，重启后生效" : "";
      toast(`${label}${verSuffix} 已更新完成${restartSuffix}`);
      await refreshAll(true, false).catch(() => {});
      renderKernelsView();
      if (asStr(state.updater.config?.manifestUrl).trim()) {
        runUpdateCheck({ silent: true, autoSaveDirty: false }).catch(() => {});
      } else {
        renderUpdaterCard();
      }
    } else if (phase === "cancelled") {
      toast(`已取消 ${label} 更新`, "warn");
      renderUpdaterCard();
    } else if (phase === "failed") {
      const msg = updaterErrorText(job.errorCode, job.error, 0, "");
      state.updater.error = msg;
      state.updater.lastErrRoute = updaterRouteText(job);
      toast(`${label} 更新失败：${msg}`, "err");
      renderUpdaterCard();
    }
  }

  async function pollUpdaterStatusOnce() {
    if (state.updater.pollInFlight || !cap("updater")) return;
    state.updater.pollInFlight = true;
    try {
      const prevActive = Boolean(state.updater.status?.active === true);
      const st = await A.getUpdateStatus();
      if (st && typeof st === "object") {
        state.updater.status = st;
        state.updater.statusAt = Date.now();
        renderUpdaterCard();
        if (st.active === true) {
          scheduleUpdaterPoll(UPDATER_POLL_MS);
        } else {
          stopUpdaterPoll();
          if (prevActive && st.job && !UPDATER_ACTIVE_PHASES.has(asLow(st.job.phase))) {
            await handleUpdaterJobTerminal(st.job);
          }
        }
      }
    } catch {
      // Transient poll blip while an active job runs: retry slightly slower unless engine says no updater.
      if (cap("updater") && state.updater.status?.active === true) {
        scheduleUpdaterPoll(1200);
      } else {
        stopUpdaterPoll();
      }
    } finally {
      state.updater.pollInFlight = false;
    }
  }

  async function loadUpdaterState(forceForm = false) {
    if (!cap("updater")) return;
    const seq = ++state.updater.configSeq;
    const [cfgRes, stRes] = await Promise.allSettled([A.getUpdateConfig(), A.getUpdateStatus()]);
    if (seq !== state.updater.configSeq || !cap("updater")) return;
    if (cfgRes.status === "fulfilled" && cfgRes.value && typeof cfgRes.value === "object") {
      state.updater.config = cfgRes.value;
      if (forceForm || !state.updater.configDirty) applyUpdaterConfigToForm(cfgRes.value);
    }
    if (stRes.status === "fulfilled" && stRes.value && typeof stRes.value === "object") {
      const st = stRes.value;
      state.updater.status = st;
      state.updater.statusAt = Date.now();
      if (st.active === true) scheduleUpdaterPoll(UPDATER_POLL_MS);
      else {
        stopUpdaterPoll();
        // Record any already-finished historical job ID so opening settings doesn't replay old toasts.
        if (st.job?.jobId && !UPDATER_ACTIVE_PHASES.has(asLow(st.job.phase))) {
          state.updater.lastDoneJobId = asStr(st.job.jobId);
        }
      }
    }
    renderUpdaterCard();
  }

  function syncUpdaterCard(load = false) {
    const supported = cap("updater");
    const becameSupported = supported && !state.updater.wasSupported;
    state.updater.wasSupported = supported;
    if (!supported) {
      state.updater.configSeq++;
      stopUpdaterPoll();
      renderUpdaterCard();
      return;
    }
    renderUpdaterCard();
    if (load || becameSupported) {
      loadUpdaterState(load && !state.updater.configDirty).catch(() => {});
    }
  }

  async function saveUpdaterConfigFromForm({ silentOk = false } = {}) {
    if (!cap("updater") || state.updater.saving) return false;
    const manifestUrl = asStr($("#upd-manifest-url")?.value).trim();
    const publicKey = asStr($("#upd-pubkey")?.value).trim();
    const tokEl = $("#upd-token");
    let tokenRaw = tokEl ? asStr(tokEl.value) : "";
    const allowHttp = Boolean($("#upd-allow-http")?.checked);
    const autoCheck = Boolean($("#upd-auto-check")?.checked);
    const route = state.updater.selectedRoute === "direct" ? "direct" : "auto";

    const patch = { manifestUrl, route, publicKey, allowHttp, autoCheck };
    let tokenTrimmed = tokenRaw.trim();
    if (tokenTrimmed.length > 0) patch.token = tokenTrimmed;

    state.updater.saving = true;
    state.updater.error = "";
    renderUpdaterCard();
    try {
      const saved = await A.saveUpdateConfig(patch);
      if (tokEl) { tokEl.value = ""; tokEl.type = "password"; }
      if (saved && typeof saved === "object") {
        state.updater.config = saved;
        applyUpdaterConfigToForm(saved);
      } else {
        state.updater.configDirty = false;
      }
      if (!manifestUrl) {
        state.updater.check = null;
        state.updater.hasAvailable = false;
        state.updater.lastErrRoute = "";
      }
      if (!silentOk) {
        toast(manifestUrl ? "在线更新配置已保存" : "已保存配置（更新源已清空，保持完全离线）");
      }
      return true;
    } catch (e) {
      const msg = updaterErrorText(e?.data?.code, e?.message, Number(e?.status) || 0, tokenTrimmed || tokenRaw);
      state.updater.error = msg;
      toast("保存配置失败：" + msg, "err");
      return false;
    } finally {
      if (Object.prototype.hasOwnProperty.call(patch, "token")) patch.token = "";
      tokenTrimmed = "";
      tokenRaw = "";
      state.updater.saving = false;
      renderUpdaterCard();
    }
  }

  async function clearUpdaterToken() {
    if (!cap("updater") || state.updater.clearingToken) return;
    const { ok } = await confirmDialog({
      title: "清除访问令牌",
      message: "确认清除已加密保存的 Bearer 访问令牌？清除后访问私有更新源需重新输入。",
      okText: "清除令牌",
      cancelText: "取消",
      danger: true,
      enterConfirms: false,
    });
    if (!ok) return;
    state.updater.clearingToken = true;
    renderUpdaterCard();
    try {
      const saved = await A.saveUpdateConfig({ token: "" });
      const tokEl = $("#upd-token");
      if (tokEl) { tokEl.value = ""; tokEl.type = "password"; }
      if (saved && typeof saved === "object") {
        if (state.updater.configDirty && state.updater.config) {
          state.updater.config = { ...state.updater.config, hasToken: saved.hasToken === true, tokenSource: asStr(saved.tokenSource, "none") };
        } else {
          state.updater.config = saved;
          applyUpdaterConfigToForm(saved);
        }
      }
      toast("已清除访问令牌");
    } catch (e) {
      const msg = updaterErrorText(e?.data?.code, e?.message, Number(e?.status) || 0, "");
      state.updater.error = msg;
      toast("清除令牌失败：" + msg, "err");
    } finally {
      state.updater.clearingToken = false;
      renderUpdaterCard();
    }
  }

  async function runUpdateCheck({ silent = false, autoSaveDirty = true } = {}) {
    if (!cap("updater") || state.updater.checking) return null;
    const hasPendingToken = Boolean(asStr($("#upd-token")?.value).trim());
    if (autoSaveDirty && (state.updater.configDirty || hasPendingToken)) {
      const savedOk = await saveUpdaterConfigFromForm({ silentOk: true });
      if (!savedOk) return null;
    }
    const configuredUrl = asStr(state.updater.config?.manifestUrl).trim();
    if (!configuredUrl) {
      if (!silent) {
        const msg = UPDATER_ERR_ZH.not_configured;
        state.updater.error = msg;
        renderUpdaterCard();
        toast(msg, "warn");
      }
      return null;
    }
    state.updater.checking = true;
    if (!silent) state.updater.error = "";
    renderUpdaterCard();
    try {
      const opts = state.updater.config?.route ? { route: state.updater.config.route } : {};
      const res = await A.checkUpdates(opts);
      state.updater.check = res;
      state.updater.checkAt = Date.now();
      state.updater.error = "";
      state.updater.lastErrRoute = "";
      state.updater.hasAvailable = computeHasAvailableUpdates(res);
      if (!silent) {
        const comps = res && typeof res.components === "object" ? res.components : {};
        const availCnt = UPDATER_COMPONENTS.filter((m) => comps[m.key]?.status === "update_available").length;
        toast(availCnt > 0 ? `检查完成：发现 ${availCnt} 个组件有新版本` : "检查完成，当前组件均已是最新");
      }
      return res;
    } catch (e) {
      if (!silent) {
        const msg = updaterErrorText(e?.data?.code, e?.message, Number(e?.status) || 0, "");
        state.updater.error = msg;
        state.updater.lastErrRoute = updaterRouteText(e?.data);
        toast("检查更新失败：" + msg, "err");
      }
      return null;
    } finally {
      state.updater.checking = false;
      renderUpdaterCard();
    }
  }

  async function runApplyUpdate(comp, fallbackSha = "") {
    if (!cap("updater") || state.updater.applyingComp || state.updater.status?.active) return;
    const key = asLow(comp);
    if (!safeGet(UPDATER_COMP_MAP, key, null)) return;
    const checkComp = state.updater.check?.components?.[key];
    const sha = asStr(checkComp?.latestSha256 || fallbackSha).trim().toLowerCase();
    state.updater.applyingComp = key;
    state.updater.error = "";
    renderUpdaterCard();
    try {
      const route = state.updater.selectedRoute === "direct" ? "direct" : "auto";
      const res = await A.applyUpdate(key, sha || undefined, { route });
      const jid = asStr(res?.jobId);
      state.updater.status = {
        ...(state.updater.status && typeof state.updater.status === "object" ? state.updater.status : {}),
        active: true,
        job: {
          jobId: jid,
          component: key,
          phase: asStr(res?.phase, "starting"),
          downloadedBytes: 0,
          totalBytes: Number(checkComp?.size) || 0,
          percent: 0,
          latestVersion: checkComp?.latestVersion || null,
          latestId: checkComp?.latestId || null,
          latestSha256: sha || null,
          restartRequired: Boolean(checkComp?.requiresRestart),
        },
      };
      state.updater.statusAt = Date.now();
      renderUpdaterCard();
      scheduleUpdaterPoll(250);
    } catch (e) {
      const msg = updaterErrorText(e?.data?.code, e?.message, Number(e?.status) || 0, "");
      state.updater.error = msg;
      toast(`启动 ${updaterCompLabel(key)} 更新失败：${msg}`, "err");
    } finally {
      state.updater.applyingComp = "";
      renderUpdaterCard();
    }
  }

  async function runCancelUpdate() {
    if (!cap("updater")) return;
    const jid = asStr(state.updater.status?.job?.jobId).trim();
    try {
      await A.cancelUpdate(jid || undefined);
      pollUpdaterStatusOnce();
    } catch (e) {
      const msg = updaterErrorText(e?.data?.code, e?.message, Number(e?.status) || 0, "");
      toast("取消失败：" + msg, "err");
    }
  }

  async function runRollbackUpdate(comp) {
    if (!cap("updater") || state.updater.rollingBackComp || state.updater.status?.active) return;
    const key = asLow(comp);
    const meta = safeGet(UPDATER_COMP_MAP, key, null);
    if (!meta || !meta.canRollback) return;
    const { ok } = await confirmDialog({
      title: "确认回退组件",
      message: `确认将「${meta.label}」回退到上一版本备份？${key === "cdb" ? "回退将立即生效。" : "回退完成后需重启程序生效。"}`,
      okText: "确认回退",
      cancelText: "取消",
      danger: true,
      enterConfirms: false,
    });
    if (!ok) return;
    state.updater.rollingBackComp = key;
    state.updater.error = "";
    renderUpdaterCard();
    try {
      const res = await A.rollbackUpdate(key);
      const needRestart = res?.restartRequired === true;
      toast(`已回退 ${meta.label}${needRestart ? "，请重启程序生效" : ""}`);
      await loadUpdaterState(false).catch(() => {});
      await refreshAll(true, false).catch(() => {});
      if (asStr(state.updater.config?.manifestUrl).trim() && state.updater.check) {
        runUpdateCheck({ silent: true, autoSaveDirty: false }).catch(() => {});
      }
    } catch (e) {
      const msg = updaterErrorText(e?.data?.code, e?.message, Number(e?.status) || 0, "");
      state.updater.error = msg;
      toast(`回退 ${meta.label} 失败：${msg}`, "err");
    } finally {
      state.updater.rollingBackComp = "";
      renderUpdaterCard();
    }
  }

  async function runRestartForUpdate() {
    if (!cap("updater") || state.updater.restarting) return;
    const running = getUpdaterRunningProfiles();
    if (running > 0) {
      toast(`当前有 ${running} 个运行中的窗口，请先关闭全部窗口后再重启`, "warn");
      return;
    }
    const { ok } = await confirmDialog({
      title: "立即重启 Kameleo",
      message: "即将重启本地服务 / 主程序以应用已安装的更新，重启期间页面将短暂断开并在恢复后自动刷新。",
      okText: "立即重启",
      cancelText: "取消",
      danger: false,
      enterConfirms: false,
    });
    if (!ok) return;
    state.updater.restarting = true;
    state.updater.error = "";
    stopUpdaterPoll();
    renderUpdaterCard();
    try {
      await A.restartForUpdate();
      toast("正在重启，等待服务恢复后自动刷新页面…");
      const startedAt = Date.now();
      const deadline = startedAt + 60000;
      let sawDown = false;
      const pollBack = async () => {
        if (!state.updater.restarting) return;
        if (Date.now() > deadline) {
          state.updater.restarting = false;
          state.updater.error = "等待服务重启超时，请手动刷新页面或重新打开 Kameleo。";
          renderUpdaterCard();
          toast("等待重启超时，请手动刷新页面", "warn");
          return;
        }
        try {
          await A.getHealth();
          // Reload once the restarted instance responds (prefer after brief drop or 2.5s elapsed).
          if (sawDown || Date.now() - startedAt >= 2500) {
            window.location.reload();
            return;
          }
        } catch (err) {
          // A newly restarted engine rotates its random API token when KAMELEO_API_TOKEN is unset:
          // HTTP 401 proves the restarted instance is live and ready for a fresh page load.
          if (Number(err?.status) === 401) {
            window.location.reload();
            return;
          }
          sawDown = true;
        }
        state.updater.restartTimer = setTimeout(pollBack, 1000);
      };
      state.updater.restartTimer = setTimeout(pollBack, 1200);
    } catch (e) {
      state.updater.restarting = false;
      const msg = updaterErrorText(e?.data?.code, e?.message, Number(e?.status) || 0, "");
      state.updater.error = msg;
      toast("重启失败：" + msg, "err");
      renderUpdaterCard();
    }
  }

  async function maybeAutoCheckUpdates() {
    if (state.updater.autoChecked || !cap("updater")) return;
    state.updater.autoChecked = true;
    try {
      const [cfgRes, stRes] = await Promise.allSettled([A.getUpdateConfig(), A.getUpdateStatus()]);
      if (!cap("updater")) return;
      const cfg = cfgRes.status === "fulfilled" && cfgRes.value && typeof cfgRes.value === "object" ? cfgRes.value : null;
      if (cfg) state.updater.config = cfg;
      if (stRes.status === "fulfilled" && stRes.value && typeof stRes.value === "object") {
        state.updater.status = stRes.value;
        state.updater.statusAt = Date.now();
        if (stRes.value.active === true) scheduleUpdaterPoll(UPDATER_POLL_MS);
        else if (stRes.value.job?.jobId && !UPDATER_ACTIVE_PHASES.has(asLow(stRes.value.job.phase))) {
          state.updater.lastDoneJobId = asStr(stRes.value.job.jobId);
        }
      }
      renderUpdaterNavDot();
      if (cfg && cfg.autoCheck === true && asStr(cfg.manifestUrl).trim() !== "") {
        const res = await A.checkUpdates({});
        if (res && typeof res === "object") {
          state.updater.check = res;
          state.updater.checkAt = Date.now();
          state.updater.hasAvailable = computeHasAvailableUpdates(res);
          renderUpdaterNavDot();
          if ($("#modal-health")?.classList.contains("open")) renderUpdaterCard();
        }
      }
    } catch {
      // Strictly silent on boot: never prompt errors when offline or feed unreachable.
    }
  }

  async function deleteInstalledKernel(kid) {
    const cleanId = asStr(kid).trim();
    if (!cleanId || !cap("updater") || state.deletingKernelIds.has(cleanId)) return;
    const item = state.kernels.find((k) => asStr(k?.id).trim() === cleanId);
    const verDesc = item ? `${asLow(item.engine) === "junglefox" ? "Junglefox" : "Chroma"} ${asStr(item.fullVersion || item.majorVersion)} (${cleanId})` : cleanId;
    const { ok } = await confirmDialog({
      title: "删除旧内核",
      message: `确认永久删除内核目录「${verDesc}」？此操作不可撤销。`,
      okText: "确认删除",
      cancelText: "取消",
      danger: true,
      enterConfirms: false,
    });
    if (!ok) return;
    state.deletingKernelIds.add(cleanId);
    renderKernelsView();
    try {
      const res = await A.deleteKernel(cleanId, false);
      const freed = Number(res?.freedBytes);
      const freedText = Number.isFinite(freed) && freed > 0 ? `，已释放 ${fmtUpdaterMb(freed)}` : "";
      toast(`已删除内核 ${cleanId}${freedText}`);
      await refreshAll(true, false).catch(() => {});
    } catch (e) {
      const msg = updaterErrorText(e?.data?.code, e?.message, Number(e?.status) || 0, "");
      toast("删除内核失败：" + msg, "err");
    } finally {
      state.deletingKernelIds.delete(cleanId);
      renderKernelsView();
    }
  }

  function openCommandPalette() {
    closeAllMenus();
    $("#cmd-input").value = ""; state.cmdIndex = 0;
    renderCommandResults("");
    openMask("#modal-cmd");
    setTimeout(() => $("#cmd-input").focus(), 20);
  }

  // Command palette icons (16px, the 1.85-stroke set; static strings).
  const CMD_IC = Object.freeze({
    quick: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>`,
    create: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M12 9v6M9 12h6"/></svg>`,
    proxy: `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><path d="M.64 6.43A11 11 0 0 1 9.15 3.66M13.5 5.07A11 11 0 0 1 15.36 6.43M3.58 9.7A6.6 6.6 0 0 1 6.86 8.1M11.81 9.21A6.6 6.6 0 0 1 13.06 10.36M7 13.2l4.4-9.06"/></svg>`,
    health: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>`,
    theme: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor" stroke="none"/></svg>`,
  });

  // Escaped text with the first case-insensitive occurrence of lq wrapped in <mark> (built from
  // escaped parts; plain escaped text when there is no match or lower-casing changes the length).
  function hlText(text, lq) {
    const s = asStr(text);
    if (!lq) return esc(s);
    const low = s.toLowerCase();
    const i = low.length === s.length ? low.indexOf(lq) : -1;
    if (i < 0) return esc(s);
    return `${esc(s.slice(0, i))}<mark>${esc(s.slice(i, i + lq.length))}</mark>${esc(s.slice(i + lq.length))}`;
  }

  // A short window of text around the match (for notes / long values shown as the "hit" line).
  function hlSnippet(text, lq, room = 24) {
    const s = asStr(text).replace(/\s+/g, " ");
    const i = s.toLowerCase().indexOf(lq);
    // The window always contains the whole match (a query longer than `room` widens it), so the
    // highlight never drops out of the cut.
    const span = Math.max(room, lq.length + 8);
    if (i < 0 || s.length <= span) return hlText(s, lq);
    const from = Math.max(0, Math.min(i - Math.floor((span - lq.length) / 2), s.length - span));
    const cut = s.slice(from, from + span);
    return `${from > 0 ? "…" : ""}${hlText(cut, lq)}${from + span < s.length ? "…" : ""}`;
  }

  function renderCommandResults(q) {
    const lq = q.trim().toLowerCase();
    const cmds = [
      { icon: "quick", label: "快速创建窗口", kbd: "Ctrl+Shift+N", keys: "quick create", run: () => quickCreateWindow() },
      { icon: "create", label: "创建浏览器窗口", kbd: "Ctrl+N", keys: "new create 标准创建", run: () => openEditor(null) },
      { icon: "proxy", label: "测试全部代理 IP", kbd: "", keys: "测活 proxy test", run: () => testAllProxies() },
      { icon: "health", label: "引擎状态体检", kbd: "", keys: "diagnostics health 设置", run: () => openSettingsModal("engine") },
      { icon: "theme", label: "切换主题（浅色 / 护眼 / 深色）", kbd: "", keys: "theme light dim dark", run: () => $("#btn-theme-toggle").click() },
    ].filter((c) => !lq || `${c.label} ${c.kbd} ${c.keys}`.toLowerCase().includes(lq))
      .map((c) => ({ group: "快捷命令", run: c.run, html: `<span class="cmd-ic">${CMD_IC[c.icon]}</span><span class="cmd-label"><span class="cmd-name">${hlText(c.label, lq)}</span></span>${c.kbd ? `<span class="kbd">${esc(c.kbd)}</span>` : ""}` }));

    // Windows: found by name, 编号 (KM-x), project, id, tags, note or proxy host. The name / code /
    // project show the match in place; a hit elsewhere adds one "标签 / 备注 / 代理 / ID" line.
    const codes = buildStableProfileCodeMap(state.profiles);
    const wins = [];
    for (const p of state.profiles) {
      const name = asStr(p.name, "Profile");
      const code = `KM-${codes.get(p.id) || "?"}`;
      const folder = asStr(p.folder, "Default");
      let hit = "";
      if (lq && ![name, code, folder].some((s) => s.toLowerCase().includes(lq))) {
        const tag = safeTagsList(p).find((t) => t.toLowerCase().includes(lq));
        const host = asStr(p.proxy?.host);
        if (tag) hit = `标签：${hlText(tag, lq)}`;
        else if (asStr(p.notes).toLowerCase().includes(lq)) hit = `备注：${hlSnippet(p.notes, lq)}`;
        else if (host.toLowerCase().includes(lq)) hit = `代理：${hlText(host, lq)}`;
        // A 1-2 character query matches almost every hex id: ids need 3+ characters.
        else if (lq.length >= 3 && asStr(p.id).toLowerCase().includes(lq)) hit = `ID：${hlSnippet(p.id, lq, 20)}`;
        else continue;
      }
      const running = p.status?.state === "Running";
      // Enter (or a click) goes to the window's row; opening / closing it is the explicit second
      // action (Ctrl+Enter / Ctrl+click), and closing a running window asks first.
      wins.push({
        group: "窗口（回车定位 · Ctrl+回车 打开 / 关闭）",
        run: () => locateWindow(p.id),
        alt: () => (running ? stopProfConfirmed(p.id) : startProf(p.id)),
        html: `<span class="cmd-ic"><span class="cmd-dot${running ? " run" : ""}" role="img" aria-label="${running ? "运行中" : "未打开"}"></span></span>`
          + `<span class="cmd-label"><span class="cmd-name">${hlText(name, lq)}</span>${hit ? `<span class="cmd-hit">${hit}</span>` : ""}</span>`
          + `<span class="cmd-meta"><span class="cmd-code">${hlText(code, lq)}</span> · ${hlText(folder, lq)}</span>`
          + `<span class="kbd cmd-alt" aria-hidden="true">Ctrl+↵ ${running ? "关闭" : "打开"}</span>`,
      });
    }
    const all = [...cmds, ...wins].slice(0, 12);
    state.cmdItems = all;
    if (state.cmdIndex >= all.length) state.cmdIndex = 0;
    let lg = "";
    $("#cmd-results").innerHTML = all.map((it, idx) => {
      const hdr = it.group !== lg ? `<div class="cmd-group-lbl">${esc(it.group)}</div>` : "";
      lg = it.group;
      return `${hdr}<button type="button" class="cmd-item ${idx === state.cmdIndex ? "selected" : ""}" data-cmd-idx="${idx}">${it.html}</button>`;
    }).join("") || `<div class="cmd-empty">无匹配结果</div>`;
    $("#cmd-results .cmd-item.selected")?.scrollIntoView?.({ block: "nearest" });
  }

  function switchNav(nav) {
    if (nav !== state.activeNav) cancelPendingEditorOpen(); // the editor must not pop up over the new page
    if (nav !== "cdp") stopScriptLogPoll();
    state.activeNav = nav;
    $$(".nav-item[data-nav]").forEach((b) => b.classList.toggle("active", b.dataset.nav === nav));
    $$(".page-view").forEach((v) => v.classList.toggle("active", v.id === "pv-" + nav));
    if (nav === "fingerprints") renderFingerprintsView();
    else if (nav === "kernels") renderKernelsView();
    else if (nav === "accounts") renderAccountsView();
    else if (nav === "extensions") renderExtensionsView();
    else if (nav === "sync") {
      renderSyncView();
      if (cap("windowArrange") && !state.syncLive.monitorsLoaded && !state.syncLive.monitorsLoading) loadSyncMonitors(true);
      if (cap("windowSync") && (state.health?.syncActive || !state.syncLive.status)) refreshSyncStatus(true);
    }
    else if (nav === "projects") renderProjectsView();
    else if (nav === "proxies") renderProxiesView();
    else if (nav === "cdp") {
      renderCdpView();
      if (state.cdp.subTab === "scripts" && scriptRunnerMode() === "enabled") {
        if (!state.scripts.loaded && !state.scripts.loading) loadScriptRunnerData(false);
        else if (state.scripts.activeRun?.state === "running") startScriptLogPoll();
      }
    }
    else if (nav === "cookies") {
      renderCookiesView();
      const selId = $("#ck-page-select")?.value;
      if (selId && state.cookiePageLoadedId !== selId) loadCookiesPageFor(selId);
    }
  }

  // 原版迁移: confirm first (source + whether it was detected; the engine reports no count before an
  // import), then one run at a time with a busy spinner on both triggers. The result toast stays.
  function setLegacyBusy(on) {
    $$(".legacy-btn").forEach((b) => {
      if (on) b.setAttribute("aria-busy", "true"); else b.removeAttribute("aria-busy");
    });
  }
  async function importLegacyWorkspace() {
    if (state.legacyBusy) return;
    const detected = Boolean(state.health?.hasLegacyWorkspace);
    const r = await confirmDialog({
      title: "从原版 Kameleo 导入",
      message: (detected
        ? "来源：原版 Kameleo Workspace（profile.bin，已检测到）。\n将把其中的环境导入为本地窗口，导入后可在窗口列表中查看。"
        : "来源：原版 Kameleo Workspace（profile.bin）。\n当前未检测到原版工作区，导入可能没有可用的环境。仍要继续吗？")
        + "\n导入时会移除启动参数、扩展和自定义偏好。",
      okText: "开始导入",
      danger: false,
    });
    if (!r.ok || state.legacyBusy) return;
    state.legacyBusy = true;
    setLegacyBusy(true);
    try {
      const res = await A.importLegacy();
      state.legacyImported = true; // the header hint dot goes away once the migration ran
      const n = Number(res?.count) || 0;
      toast(n ? `已从原版 Workspace 导入 ${n} 个环境（已移除启动参数、扩展和自定义偏好）` : "原版 Workspace 中没有可导入的环境");
      renderShellStatus();
      await refreshAll(true);
    } catch (e) {
      toast("导入失败: " + e.message, "err");
    } finally {
      state.legacyBusy = false;
      setLegacyBusy(false);
    }
  }

  // 1-second 2FA TOTP countdown updater (paused whenever neither Accounts view nor Inspector is visible)
  setInterval(async () => {
    const inspOpen = Boolean($("#drawer-inspector")?.classList.contains("open"));
    const acctVisible = state.activeNav === "accounts";
    if (!inspOpen && !acctVisible) return;
    const cards = [];
    if (acctVisible) cards.push(...$$("#pv-accounts [data-totp-acct]"));
    if (inspOpen) cards.push(...$$("#drawer-inspector [data-totp-acct]"));
    if (!cards.length) return;
    const circ = 2 * Math.PI * 13;
    // The cards carry the account id only: the 2FA secret never sits in the DOM (looked up here).
    for (const card of cards) {
      const secret = asStr(inspAccount(card.dataset.totpAcct, card.closest("#drawer-inspector") ? state.inspId : null)?.secret2fa);
      if (!secret || !card.isConnected) continue;
      const t = await A.computeTotp(secret);
      if (!card.isConnected) continue;
      const period = t.period || 30;
      const codeDisp = t.valid ? `${t.code.slice(0, Math.ceil(t.code.length / 2))} ${t.code.slice(Math.ceil(t.code.length / 2))}` : t.code;
      const ce = $(".totp-code", card), re = $(".totp-rem", card), fg = $(".totp-ring-fg", card);
      if (ce) ce.textContent = codeDisp;
      if (re) re.textContent = `${t.remaining}s`;
      if (fg) fg.setAttribute("stroke-dashoffset", (circ * (1 - t.remaining / period)).toFixed(1));
    }
  }, 1000);

  // Batch actions (floating batch bar, and the context menu on a multi-selection). Reports the real
  // success / failure counts.
  // Batch open / close: windows already in the target state, or opening / closing right now, are
  // skipped (not counted as failures); the toast counts only what this run did.
  async function runLaunchBatch(ids, starting, label) {
    let ok = 0, fail = 0, skipped = 0;
    // The windows' start warnings: one toast once the batch is through (collectStartWarnings).
    await collectStartWarnings(ids, async () => {
      for (const id of ids) {
        const p = state.profiles.find((x) => x.id === id);
        const running = p?.status?.state === "Running";
        if (!p || state.busyIds.has(id) || running === starting) { skipped++; continue; }
        if (await (starting ? startProf(id) : stopProf(id))) ok++; else fail++;
      }
    });
    if (ids.length > 1) {
      const skipTxt = skipped ? `，跳过 ${skipped} 个（${starting ? "已打开或正在打开" : "未打开或正在关闭"}）` : "";
      if (fail) toast(`${label}完成：成功 ${ok} 个，失败 ${fail} 个${skipTxt}`, "warn");
      else if (ok) toast(`已${label} ${ok} 个窗口${skipTxt}`);
      else toast(`没有需要${starting ? "打开" : "关闭"}的窗口${skipTxt}`, "warn");
    }
    return { ok, fail, skipped };
  }

  async function runBatchAction(act, ids) {
    if (act === "start") {
      await runLaunchBatch(ids, true, "批量打开");
    } else if (act === "stop") {
      await runLaunchBatch(ids, false, "批量关闭");
    } else if (act === "proxy") openPickPoolProxyModal(ids);
    else if (act === "tag" || act === "folder" || act === "note") {
      // Organisational edits reach running windows too: each window gets only the changed field
      // ({tags} / {folder} / {notes}, A.patchProfileQuick), which the engine accepts while it runs.
      if (act === "tag") {
        openActionModal(`批量打标签 (${ids.length} 个窗口)`, `<div class="field"><label>输入标签（逗号分隔）</label><input id="ma-btags" class="input" placeholder="美区主力, 重点" /></div>`, async () => {
          const add = $("#ma-btags").value.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
          if (!add.length) return toast("请输入至少一个标签", "warn");
          // added to the window's current tags on the engine (never a stale list from the table)
          const r = await runBatchPatch(ids, () => (full) => ({ tags: Array.from(new Set([...tagsOfProfile(full), ...add])) }), { meta: true });
          closeMask("#modal-action");
          batchEditToast(r.ok, r.fail, r.locked, r.firstErr, `已为 ${r.ok} 个窗口打标签`, "批量打标签失败");
          await refreshAll(true);
        });
      } else if (act === "folder") {
        openActionModal(`批量移到项目 (${ids.length} 个窗口)`, `<div class="field"><label>目标项目</label><input id="ma-bfolder" class="input" list="folder-datalist" value="${esc(commonFolderOf(ids))}" /></div>`, async () => {
          const f = $("#ma-bfolder").value.trim() || defaultFolderName();
          const r = await runBatchPatch(ids, () => ({ folder: f }), { meta: true });
          closeMask("#modal-action");
          batchEditToast(r.ok, r.fail, r.locked, r.firstErr, `已移动 ${r.ok} 个窗口至「${f}」`, "批量移动失败");
          await refreshAll(true);
        });
      } else {
        openActionModal(`批量设置备注 (${ids.length} 个窗口)`, `<div class="field"><label>备注内容</label><textarea id="ma-bnote" class="input" rows="3"></textarea></div>`, async () => {
          const n = $("#ma-bnote").value;
          const r = await runBatchPatch(ids, () => ({ notes: n }), { meta: true });
          closeMask("#modal-action");
          batchEditToast(r.ok, r.fail, r.locked, r.firstErr, `已为 ${r.ok} 个窗口设置备注`, "批量备注失败");
          await refreshAll(true);
        });
      }
    } else if (act === "sync") {
      const ex = A.getExtras();
      ex.sync = ex.sync || { selectedIds: [] };
      ex.sync.selectedIds = Array.from(new Set([...ex.sync.selectedIds, ...ids]));
      A.saveExtras(); switchNav("sync"); toast(`已将 ${ids.length} 窗加入多窗编排`);
    } else if (act === "arrange") {
      await arrangeSelectedWindows(ids);
    } else if (act === "delete") await deleteProfiles(ids);
    else if (act === "restore") await restoreRecycleItems(ids);
    else if (act === "purge") await purgeRecycleItems(ids);
  }

  // Restore from the recycle bin: one id through restoreFromRecycle, several through the engine's
  // batch call. Each item that failed stays in the bin; the toast says how many and why.
  // Rows the engine is working on show it (their 恢复窗口 button turns into 恢复中… / 删除中…) and
  // ignore further clicks until the result is in.
  function markRecycleBusy(ids, kind) {
    ids.forEach((id) => { if (kind) state.recycleBusyIds.set(id, kind); else state.recycleBusyIds.delete(id); });
    if (state.activeTab === "recycle") renderWindowsTable();
  }

  async function restoreRecycleItems(idsIn, opts = {}) {
    const ids = idsIn.filter((id) => !state.recycleBusyIds.has(id));
    if (!ids.length) return;
    markRecycleBusy(ids, "restore");
    try {
      await restoreRecycleItemsNow(ids, opts);
    } finally {
      markRecycleBusy(ids, null);
    }
  }

  async function restoreRecycleItemsNow(ids, opts) {
    let results;
    if (ids.length === 1) {
      try {
        await A.restoreFromRecycle(ids[0]);
        results = [{ id: ids[0], ok: true }];
      } catch (e) {
        results = [{ id: ids[0], ok: false, status: e.status || 0, error: e.message || String(e) }];
      }
    } else {
      try {
        results = (await A.restoreManyFromRecycle(ids)).results || [];
      } catch (e) {
        results = ids.map((id) => ({ id, ok: false, status: e.status || 0, error: e.message || String(e) }));
      }
    }
    const okIds = new Set(results.filter((r) => r.ok).map((r) => asLow(r.id)));
    ids.forEach((id) => { if (okIds.has(asLow(id))) state.selected.delete(id); });
    const sum = recycleSummary("restore", results);
    toast(sum.text, sum.level);
    if (opts.refresh !== false) await refreshAll(true);
  }

  // Permanent delete from the bin, after a danger confirm that Enter never accepts.
  async function purgeRecycleItems(idsIn) {
    const ids = idsIn.filter((id) => !state.recycleBusyIds.has(id));
    if (!ids.length) return;
    const rows = ids.map((x) => state.recycleBin.find((r) => r.id === x)).filter(Boolean);
    const r = await confirmDialog({
      title: "彻底删除",
      message: `确认彻底删除${confirmNameList(rows.map((x) => x.name), ids.length)}？\n窗口的配置、Cookie、缓存和扩展数据将被永久删除，无法恢复。`,
      okText: "彻底删除",
      danger: true,
      enterConfirms: false,
    });
    if (!r.ok) return;
    const todo = ids.filter((id) => !state.recycleBusyIds.has(id));
    if (!todo.length) return;
    markRecycleBusy(todo, "purge");
    const results = [];
    try {
      for (const id of todo) {
        try {
          const res = await A.purgeFromRecycle(id);
          results.push({ id, ok: true, cleanupPending: Boolean(res?.cleanupPending) });
          state.selected.delete(id);
        } catch (e) {
          results.push({ id, ok: false, status: e.status || 0, error: e.message || String(e) });
        }
      }
    } finally {
      markRecycleBusy(todo, null);
    }
    forgetPurgedWindows(results.filter((x) => x.ok).map((x) => x.id));
    const sum = recycleSummary("purge", results);
    toast(sum.text, sum.level);
    await refreshAll(true);
  }

  // A window purged for good (彻底删除 / 清空回收站): nothing the UI kept for it outlives it. Its
  // proxy meta goes (the rotation URL, which may carry a provider API key: saveExtras then drops
  // that vault entry), with its favourite, colour mark, cached exit geo and multi-window membership.
  // `save` false: the caller saves (the load-time prune of windows removed outside this UI).
  function forgetPurgedWindows(idsIn, save = true) {
    const ids = new Set((idsIn || []).map((x) => asLow(x)).filter(Boolean));
    if (!ids.size) return;
    const ex = A.getExtras();
    ids.forEach((id) => {
      safeDel(ex.proxyMeta, id);
      safeDel(ex.windowColors, id);
      safeDel(ex.proxyGeoCache, id);
      safeDel(state.proxyLatency, id);
    });
    if (Array.isArray(ex.favorites)) ex.favorites = ex.favorites.filter((x) => !ids.has(asLow(x)));
    if (ex.sync && typeof ex.sync === "object") {
      if (Array.isArray(ex.sync.selectedIds)) ex.sync.selectedIds = ex.sync.selectedIds.filter((x) => !ids.has(asLow(x)));
      if (ids.has(asLow(ex.sync.masterId))) ex.sync.masterId = "";
    }
    if (save) A.saveExtras();
  }

  // Up to 3 names, each in its own 「」 and shortened, then 等 N 个窗口 outside them.
  function confirmNameList(namesIn, total) {
    const short = (s) => { const t = asStr(s, "Profile") || "Profile"; return t.length > 18 ? `${t.slice(0, 17)}…` : t; };
    const names = namesIn.slice(0, 3).map((n) => `「${short(n)}」`).join("、");
    if (!names) return `${total} 个窗口`;
    return total > 3 ? `${names} 等 ${total} 个窗口` : names;
  }

  // --------------------------------------------------------------------------
  // Event Bindings (100% Delegated)
  // --------------------------------------------------------------------------
  function bindEvents() {
    // Input modality, tracked here rather than read from :focus-visible (Chrome keeps a keyboard
    // ring on script focus after an earlier key, even when the latest action was a mouse press):
    // pointerHeld is true between a pointer press and its release; lastInputWasKey is the kind of
    // the latest press (a modifier key alone does not count).
    // html.kbd-modality mirrors lastInputWasKey for CSS (select.input shows the brand border only
    // for keyboard focus: Chrome matches :focus-visible on a mouse-clicked <select> too).
    const setKeyModality = (v) => {
      if (lastInputWasKey === v) return;
      lastInputWasKey = v;
      document.documentElement.classList.toggle("kbd-modality", v);
    };
    document.addEventListener("pointerdown", () => { pointerHeld = true; setKeyModality(false); }, true);
    // A touch tap moves focus on its compatibility mousedown, which comes after pointerup: that
    // press counts as held too, until its mouseup.
    document.addEventListener("mousedown", () => { pointerHeld = true; }, true);
    const releasePointer = () => { pointerHeld = false; };
    document.addEventListener("pointerup", releasePointer, true);
    document.addEventListener("mouseup", releasePointer, true);
    document.addEventListener("pointercancel", releasePointer, true);
    window.addEventListener("blur", releasePointer);
    document.addEventListener("keydown", (e) => {
      if (!["Shift", "Control", "Alt", "Meta", "CapsLock"].includes(e.key)) setKeyModality(true);
    }, true);
    // One double-click = one action. A click on an item that closes its layer (menu, popover,
    // command palette, dialog) or re-renders itself away (a launch button, a pager number ...) leaves
    // the 2nd press of a double-click to whatever is underneath now (a closed layer stops taking the
    // pointer at once, T16): a row's 打开窗口, a toolbar button. Like Roxy / PrimeVue the rest of that
    // gesture is swallowed: presses with detail >= 2 at the same spot shortly after such a click
    // (mousedown too, so focus does not jump to the row underneath). Single clicks (detail 1, or 0
    // from the keyboard) are never touched.
    // The 1st click is remembered here; whether it closed its layer / removed its target is judged
    // when the 2nd press arrives, i.e. after every (synchronous) handler of the 1st click has run.
    const CLICK_GUARD_MS = 600;
    let firstClick = null; // { at, x, y, t, layer }
    const isGuarded = (e) => {
      const f = firstClick;
      if (!f || !(e.detail >= 2) || performance.now() - f.at > CLICK_GUARD_MS) return false;
      if (Math.abs(e.clientX - f.x) > 8 || Math.abs(e.clientY - f.y) > 8) return false;
      return Boolean((f.layer && !f.layer.classList.contains("open")) || (f.t instanceof Node && !f.t.isConnected));
    };
    const swallowGuarded = (e) => { if (isGuarded(e)) { e.preventDefault(); e.stopPropagation(); } };
    document.addEventListener("mousedown", swallowGuarded, true);
    document.addEventListener("dblclick", swallowGuarded, true);
    document.addEventListener("click", (e) => {
      if (isGuarded(e)) { e.preventDefault(); e.stopPropagation(); return; }
      if (e.detail !== 1) return; // keyboard / programmatic activation (0), or a later press of a gesture
      const t = e.target;
      firstClick = {
        at: performance.now(), x: e.clientX, y: e.clientY, t,
        layer: t?.closest?.(".rx-menu.open, .popover.open, .drawer-mask.open") || null,
      };
    }, true);
    // The command palette ran a command on Enter: a 2nd Enter right after it (a double press, key
    // repeat) must not act on whatever got the focus back (e.g. reopen the palette from its button).
    document.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && performance.now() - state.cmdRanAt < 500) { e.preventDefault(); e.stopPropagation(); }
    }, true);
    // Popovers (#pop-ws, #pop-columns, #pop-note, #pop-tag, #pop-launch-err) close on an outside
    // click that still reaches its target (T6); an edited quick note is saved on the way out.
    // A gesture that started inside a menu / popover (e.g. selecting text in the quick note and
    // releasing over the table: Chrome sends that click to the common ancestor) is never an outside
    // click (PrimeVue checks the press target too).
    let pressInOverlay = false;
    document.addEventListener("pointerdown", (e) => { pressInOverlay = Boolean(e.target?.closest?.(".rx-menu, .popover")); }, true);
    // Where a click lands is judged before its own handlers run: one that re-renders its popover
    // (a quick-tag toggle by Space / Enter) detaches its target, which would then look outside.
    const overlayClicks = new WeakSet();
    document.addEventListener("click", (e) => { if (e.target?.closest?.(".rx-menu, .popover")) overlayClicks.add(e); }, true);
    document.addEventListener("click", (e) => {
      const fromInside = pressInOverlay;
      pressInOverlay = false;
      if (fromInside && e.detail >= 1) return;
      if (overlayClicks.has(e)) return;
      if (!e.target.closest(".rx-menu, .popover, .sp-trigger, label[for='f-lang-picker-btn'], label[for='f-tz-picker-btn'], #btn-ws-switcher, #btn-col-settings, #btn-tabs-settings, [data-act='ctx'], [data-act='proxy-menu'], [data-act='acct-menu'], [data-act='quick-note'], [data-act='quick-tag'], [data-act='launch-err']")) {
        dismissMenusOutside();
      }
    });
    // Popover keyboard: ↑/↓ move between its controls (not inside a text field), Tab past the last
    // (Shift+Tab before the first) closes it and hands focus back to its trigger, and focus moving
    // to anything outside (but its own trigger, whose click toggles it) dismisses it like an outside
    // click. A null relatedTarget (a re-rendered list, a click on blank space, the window losing
    // focus) is not a dismissal: the outside-click handler above covers real clicks.
    $$(".popover").forEach((pop) => {
      pop.addEventListener("keydown", (e) => {
        if (e.isComposing || e.ctrlKey || e.metaKey || e.altKey || !pop.classList.contains("open")) return;
        const items = focusablesIn(pop);
        if (e.key === "Tab") {
          const atEdge = e.shiftKey ? (e.target === pop || e.target === items[0]) : (!items.length || e.target === items[items.length - 1]);
          if (atEdge) { e.preventDefault(); e.stopPropagation(); closeAllMenus(); }
          return;
        }
        if ((e.key === "ArrowDown" || e.key === "ArrowUp") && items.length
          && !e.target.closest("textarea, select, input:not([type=checkbox]):not([type=radio])")) {
          e.preventDefault();
          const i = items.indexOf(e.target);
          const dir = e.key === "ArrowDown" ? 1 : -1;
          const next = i < 0 ? items[dir > 0 ? 0 : items.length - 1] : items[(i + dir + items.length) % items.length];
          next.focus({ preventScroll: true });
          next.scrollIntoView?.({ block: "nearest" });
        }
      });
      // After a pointer press moved focus out: once the press's click has run (whatever its handler
      // did, stopPropagation included), close the popover if it is still open and focus is neither
      // in it nor on its trigger / opener (a click that re-opened it for another row leaves focus on
      // that new trigger or inside it).
      let pendingPressCheck = false;
      const closeIfFocusLeft = () => {
        pendingPressCheck = false;
        if (!pop.classList.contains("open")) return;
        const act = document.activeElement;
        if (act && act !== document.body && pop.contains(act)) return;
        if (act && [state.popTrigger, state.menuReturnFocus].some((t) => t && t.contains?.(act))) return;
        closeAllMenus();
      };
      pop.addEventListener("focusout", (e) => {
        const to = e.relatedTarget;
        if (!to || !pop.classList.contains("open") || pop.contains(to)) return;
        // Its trigger (or the control that opened it, e.g. #btn-tabs-settings) toggles it on click.
        if ([state.popTrigger, state.menuReturnFocus].some((t) => t && t.contains?.(to))) return;
        // A pointer press moves focus on its mousedown (for touch, the compatibility mousedown after
        // pointerup), before its click: closing (and saving a dirty quick note, whose refresh
        // re-renders the list) here would detach the pressed row button before it gets its click.
        // So the dismissal is deferred until after that click instead: a one-shot capture listener
        // on window (it runs even when the target's own handler stops propagation, e.g. the 备注
        // header eye) queues the check behind the click's handlers.
        if (pointerHeld) {
          if (pendingPressCheck) return;
          pendingPressCheck = true;
          window.addEventListener("click", () => { setTimeout(closeIfFocusLeft, 0); }, { capture: true, once: true });
          return;
        }
        closeAllMenus();
      });
    });
    // Menus (.rx-menu) raise a transparent shield: an outside press or right-click only closes the
    // menu (it never reaches the row or button underneath), the wheel closes it too.
    const shield = $("#menu-shield");
    shield.addEventListener("pointerdown", (e) => { e.preventDefault(); closeAllMenus(); });
    shield.addEventListener("contextmenu", (e) => { e.preventDefault(); e.stopPropagation(); closeAllMenus(); });
    shield.addEventListener("wheel", () => closeAllMenus(), { passive: true });
    window.addEventListener("resize", () => { if ($(".rx-menu.open, .popover.open")) closeAllMenus(); });
    // Scrolling the list closes menus / popovers, but not a layout clamp: when the content gets
    // shorter while the list is scrolled to its end (the batch bar's 72px bottom room going away
    // because opening a menu on an unselected row cleared the selection, a poll removing a row ...)
    // the browser pulls scrollTop back to the new maximum and fires a scroll nobody made. Such a
    // scroll only ever moves up and lands exactly on the new end; a user scroll up leaves the end.
    const listScroll = $("#pv-windows .table-scroll");
    let listScrollTop = listScroll ? listScroll.scrollTop : 0;
    listScroll?.addEventListener("scroll", () => {
      const top = listScroll.scrollTop;
      const prev = listScrollTop;
      listScrollTop = top;
      const atEnd = top >= listScroll.scrollHeight - listScroll.clientHeight - 1;
      if (top < prev && atEnd) return; // layout clamp, not a user scroll
      if ($(".rx-menu.open, .popover.open")) dismissMenusOutside();
    }, { passive: true });
    document.addEventListener("keydown", handleMenuKeydown, true);
    // Hover inside a menu: the hovered item becomes the keyboard cursor (no double highlight). With
    // no submenu open, a .ctx-row opens its submenu at once (P0-7a). While one is open, hovering
    // another parent-level item switches (or closes) it only once the pointer settles there
    // (menu-aim, see SWITCH_REST_MS), so a path into the submenu across the rows below keeps it.
    const MENU_ITEM_SEL = ".ctx-top-btn, .ctx-item, .ctx-color-dot";
    $$(".rx-menu").forEach((menu) => {
      let intentItem = null; // the parent-level item a pending switch would open (or close for)
      let intentAt = 0; // when that switch started waiting
      let pressItem = null; // the item the current mouse press began on
      let pressBlocked = false; // that press came too soon after a hover switch it did not wait for
      // Where (and since when) the pointer has stayed within SWITCH_JITTER_PX.
      let restRef = null;
      let lastPos = null; // the latest pointer position
      // The open row: whether the pointer settled on it (a rest / click switched to it, or it rested
      // there SWITCH_SETTLE_MS) rather than merely passing over it (opened at once on the way to
      // another row), and where the pointer left it. Only a row the pointer settled on is protected
      // by the aim: passing over a row on the way to another one never holds that one back.
      let openRef = null;
      let openSettled = false;
      let overOpen = false;
      let lastOver = null;
      let aimFrom = null; // where the pointer left the open row it had settled on (the aim's apex)
      // The last hover switch between submenus: { sub, t, x, y, unseen }. unseen: the pointer moved
      // on within SWITCH_REACT_MS of it (see SUB_CONFIRM_REST_MS). Cleared once it no longer matters.
      let switched = null;
      const noteOpened = (chosen) => {
        openRef = $(".ctx-row.sub-open", menu);
        openSettled = chosen;
        overOpen = Boolean(openRef);
        lastOver = lastPos;
        aimFrom = null;
        if (restRef && openRef) restRef.row = openRef; // a rest that began just before it opened counts
      };
      // The pointer rested SUB_CONFIRM_REST_MS inside the submenu of an unseen switch: it has been
      // seen, its clicks count again.
      const confirmSwitched = (now) => {
        if (switched?.unseen && restRef && restRef.inSub === switched.sub && now - restRef.t >= SUB_CONFIRM_REST_MS) switched = null;
      };
      const track = (e) => {
        const now = performance.now();
        const openRow = $(".ctx-row.sub-open", menu);
        if (openRow !== openRef) {
          openRef = openRow; openSettled = false; overOpen = false; lastOver = null; aimFrom = null;
        }
        if (switched && !(openRow && switched.sub.parentElement === openRow)) switched = null;
        confirmSwitched(now);
        // The pointer rested on the open row (or its submenu) until this move: it settled there.
        if (openRow && restRef && restRef.row === openRow && now - restRef.t >= SWITCH_SETTLE_MS) openSettled = true;
        lastPos = { x: e.clientX, y: e.clientY };
        if (switched && !switched.unseen && Math.hypot(e.clientX - switched.x, e.clientY - switched.y) > SWITCH_JITTER_PX) {
          // Moving on right after the switch: a move planned before the new submenu appeared.
          if (now - switched.t < SWITCH_REACT_MS) switched.unseen = true;
          else switched = null;
        }
        if (!restRef || Math.hypot(e.clientX - restRef.x, e.clientY - restRef.y) > SWITCH_JITTER_PX) {
          const el = e.target instanceof Element ? e.target : null;
          restRef = { x: e.clientX, y: e.clientY, t: now, row: el ? el.closest(".ctx-row") : null, inSub: el ? el.closest(".ctx-submenu") : null };
        }
        if (openRow && e.target instanceof Element && openRow.contains(e.target)) {
          overOpen = true;
          lastOver = lastPos;
          aimFrom = null;
        } else if (overOpen) {
          overOpen = false;
          aimFrom = openSettled ? lastOver : null;
        }
      };
      const applyHover = (it) => {
        const row = it.parentElement?.classList.contains("ctx-row") ? it.parentElement : null;
        if (row) { if (!row.classList.contains("sub-open")) openSubmenu(row); }
        else closeSubmenus(menu);
      };
      const dropIntent = () => {
        cancelSubIntent();
        intentItem = null;
      };
      // A pending switch, judged every SWITCH_CHECK_MS: it happens when the pointer (still on the
      // item) rested SWITCH_REST_MS (the aim's grace while it is heading for the open submenu), or
      // after SWITCH_MAX_MS.
      const judgeIntent = () => {
        subIntentTimer = 0;
        const it = intentItem;
        if (!it || !menu.classList.contains("open") || !it.isConnected || !it.matches(":hover")) return dropIntent();
        const now = performance.now();
        const prevRow = $(".ctx-row.sub-open", menu);
        const aim = aimAtSubmenu(prevRow, aimFrom, lastPos);
        const need = aim === "deep" ? SWITCH_DEEP_REST_MS : aim ? SWITCH_AIMED_REST_MS : SWITCH_REST_MS;
        const rested = !restRef || now - restRef.t >= need;
        if (rested || now - intentAt >= SWITCH_MAX_MS) {
          dropIntent();
          applyHover(it);
          noteOpened(true);
          // Only a switch away from a path toward the open submenu is watched: a deliberate move
          // to a sibling (no aim) chose it.
          const row = $(".ctx-row.sub-open", menu);
          const sub = row && row !== prevRow ? $(":scope > .ctx-submenu", row) : null;
          switched = sub && prevRow && lastPos && aim ? { sub, t: now, x: lastPos.x, y: lastPos.y, unseen: false } : null;
          return;
        }
        subIntentTimer = setTimeout(judgeIntent, SWITCH_CHECK_MS);
      };
      menu.addEventListener("mouseover", (e) => {
        const it = e.target.closest(MENU_ITEM_SEL);
        if (!it || !menu.contains(it)) return;
        // Boundary events come before the move's own mousemove: judge on this position.
        track(e);
        if (it !== state.menuKbdItem) {
          $$(".is-focus", menu).forEach((x) => x.classList.remove("is-focus"));
          state.menuKbdItem = it.disabled ? null : it;
        }
        // Between the item and its own icon / label: nothing new to judge.
        if (e.relatedTarget && it.contains(e.relatedTarget)) return;
        const openRow = $(".ctx-row.sub-open", menu);
        const row = it.parentElement?.classList.contains("ctx-row") ? it.parentElement : null;
        if (it.closest(".ctx-submenu") || !openRow || row === openRow) {
          dropIntent();
          if (!it.closest(".ctx-submenu") && !openRow) { applyHover(it); noteOpened(false); }
          return;
        }
        // Another parent-level item while a submenu is open: wait for the pointer to settle there
        // before switching.
        if (intentItem !== it) {
          intentItem = it;
          intentAt = performance.now();
        }
        cancelSubIntent();
        subIntentTimer = setTimeout(judgeIntent, SWITCH_CHECK_MS);
      });
      menu.addEventListener("mousemove", track);
      menu.addEventListener("mouseleave", () => { dropIntent(); restRef = null; aimFrom = null; overOpen = false; });
      // A press on an item never takes DOM focus off the menu (Chrome focuses a clicked <button>):
      // a focused parent item would keep its submenu shown through :focus-within beside the hovered
      // one. The click itself still fires.
      menu.addEventListener("mousedown", (e) => {
        pressItem = e.target.closest(MENU_ITEM_SEL);
        pressBlocked = false;
        if (pressItem) e.preventDefault();
        // A press in the submenu of an unseen switch counts only after a rest there.
        if (pressItem && switched?.unseen) {
          confirmSwitched(performance.now());
          if (switched?.unseen && switched.sub.contains(pressItem)) pressBlocked = true;
        }
      });
      // A mouse click on a submenu item needs a press on that same item, in a submenu that has
      // been open for SUB_CLICK_GUARD_MS and (after a hover switch the pointer did not wait for)
      // been rested in (keyboard activation, detail 0, is not affected).
      menu.addEventListener("click", (e) => {
        const it = e.target.closest(MENU_ITEM_SEL);
        const sub = it?.closest(".ctx-submenu");
        const pressed = pressItem;
        const blocked = pressBlocked;
        pressItem = null;
        pressBlocked = false;
        // A click on another parent-level item is a decision: its submenu opens at once.
        const prow = it && !sub && it.parentElement?.classList.contains("ctx-row") ? it.parentElement : null;
        if (prow && e.detail && pressed === it && !it.disabled && !prow.classList.contains("sub-open")) {
          dropIntent();
          applyHover(it);
          noteOpened(true);
          return;
        }
        if (!sub || !e.detail) return;
        const fresh = performance.now() - (subOpenedAt.get(sub) || 0) < SUB_CLICK_GUARD_MS;
        if (pressed !== it || fresh || blocked) {
          e.preventDefault();
          e.stopImmediatePropagation();
        }
      }, true);
    });
    commitQuickNote = () => savePopNote();
    document.addEventListener("contextmenu", (e) => {
      if (!e.target.closest("input, textarea, pre, code, tr[data-row-id]")) e.preventDefault();
    });

    // Shell navigation
    $("#btn-brand-home").onclick = () => switchNav("windows");
    $("#btn-sidebar-toggle").onclick = () => applySidebarCollapsed(!$("#sidebar").classList.contains("collapsed"));
    $("#btn-new-profile").onclick = (e) => openEditor(null, null, "basic", e.currentTarget);
    $("#btn-banner-kernels").onclick = () => switchNav("kernels");
    $("#btn-health-check").onclick = () => openSettingsModal("engine");
    $("#btn-engine-diag").onclick = () => openSettingsModal("engine");
    $("#btn-nav-settings").onclick = () => openSettingsModal("appearance");
    $("#btn-nav-shortcuts").onclick = () => openSettingsModal("shortcuts");
    $("#btn-top-legacy").onclick = importLegacyWorkspace;
    $("#btn-nav-legacy").onclick = importLegacyWorkspace;
    $("#btn-cmd-palette").onclick = openCommandPalette;
    $("#btn-top-refresh").onclick = (e) => manualRefresh(e.currentTarget);
    $("#btn-tb-refresh").onclick = (e) => manualRefresh(e.currentTarget);
    $("#btn-goto-cdp").onclick = () => switchNav("cdp");
    $("#btn-test-all-proxy").onclick = testAllProxies;

    $("#btn-nav-px-add").onclick = (e) => {
      e.stopPropagation();
      switchNav("proxies");
      $("#btn-px-import-open").click();
    };

    $$(".nav-item[data-nav]").forEach((b) => { b.onclick = () => switchNav(b.dataset.nav); });
    $$("[data-toggle-group]").forEach((h) => {
      h.onclick = () => { h.classList.toggle("is-collapsed"); $(`#${h.dataset.toggleGroup}`).classList.toggle("is-collapsed"); };
    });

    window.addEventListener("kameleo:storage-error", (ev) => {
      const now = Date.now();
      if (now - state.lastStorageErrAt < 2000) return;
      state.lastStorageErrAt = now;
      toast("本地配置保存失败：" + asStr(ev.detail?.message, "存储空间不足"), "err");
    });
    // Secrets vault (account passwords, 2FA secrets, proxy passwords in the engine's encrypted
    // store): its notices as toasts; once it is read, views that show accounts / pool entries
    // are drawn again with the secrets back in memory.
    window.addEventListener("kameleo:vault", (ev) => {
      const d = ev.detail || {};
      const msg = asStr(d.message).trim();
      if (d.level === "ready" || d.level === "changed" || d.level === "state") {
        // Secrets came back (or another page changed some), or the vault went away: pages that show
        // accounts / pool entries (and their "not loaded" notes) are drawn again; an open inspector too.
        renderVaultNotes();
        refillRefreshFields();
        if (state.loaded) renderSecondaryDynamic();
        const inspAcct = state.inspId && (A.getExtras().accounts || []).some((a) => a && a.profileId === state.inspId);
        if (inspAcct && $("#drawer-inspector")?.classList.contains("open")) openInspector(state.inspId);
        return;
      }
      if (!msg) return;
      toast(msg, d.level === "err" ? "err" : d.level === "migrated" || d.level === "restored" ? "ok" : "warn");
    });
    // 刷新代理 IP 跟随系统代理 / 直连 chosen in another tab (the adapter took it over): open settings show it.
    window.addEventListener("kameleo:refresh-route", () => {
      if ($("#modal-health")?.classList.contains("open")) syncRefreshRouteCard();
    });
    // Non-secret UI state loaded or updated from engine SQLite (/api/ui-state, v2.3.0+):
    // re-apply visual prefs (without re-saving) and re-render open views.
    window.addEventListener("kameleo:ui-state", (ev) => {
      const d = ev.detail || {};
      if (d.changed) {
        const ex = A.getExtras();
        applyTheme(ex.theme || "light", false);
        applyDensity(ex.density || "normal", false);
        applySidebarCollapsed(Boolean(ex.sidebarCollapsed), false);
        state.pageSize = PAGE_SIZE_OPTIONS.includes(Number(ex.pageSize)) ? Number(ex.pageSize) : 20;
        const pgSel = $("#pg-size");
        if (pgSel) pgSel.value = String(state.pageSize);
        const profFolders = state.profiles.map((p) => asStr(p.folder)).filter(Boolean);
        const customFolders = Array.isArray(ex.customFolders) ? ex.customFolders : [];
        state.folders = Array.from(new Set(["Default", ...profFolders, ...customFolders])).filter(Boolean);
        state.lastTbodyHtml = "";
        if (state.loaded) {
          renderFilterOptions();
          renderSavedViewTabs();
          renderShellStatus();
          renderWindowsTable();
          renderSecondaryDynamic();
        }
        if ($("#modal-health")?.classList.contains("open")) syncRefreshRouteCard();
      }
      const msg = asStr(d.message).trim();
      if (msg) toast(msg, d.level === "err" ? "err" : d.level === "warn" ? "warn" : "ok");
    });

    $("#btn-theme-toggle").onclick = () => {
      const seq = ["light", "dim", "dark"];
      const next = seq[(seq.indexOf(document.documentElement.getAttribute("data-theme") || "light") + 1) % seq.length];
      applyTheme(next);
      toast(`已切换主题：${next === "light" ? "冰川浅色" : next === "dim" ? "护眼柔暗" : "深邃极夜"}`);
    };

    // Workspace switcher popover
    $("#btn-ws-switcher").onclick = (e) => {
      e.stopPropagation();
      const pop = $("#pop-ws");
      if (pop.classList.contains("open")) return closeAllMenus();
      closeAllMenus();
      const cur = $("#flt-folder").value || ALL_FOLDER;
      $("#pop-ws-list").innerHTML = [ALL_FOLDER, ...state.folders].map((f) => `
        <button class="ctx-item" data-pick-ws="${esc(f)}" style="${cur === f ? "color:var(--brand);font-weight:600" : ""}"${cur === f ? ` aria-current="true"` : ""}>
          <span>${f === ALL_FOLDER ? "全部项目" : esc(f)}</span>${cur === f ? `<span class="ctx-chev">${CHECK_SM_SVG}</span>` : ""}
        </button>`).join("");
      openPopover(pop, $("#btn-ws-switcher"), { alignRight: true, focus: $("#pop-ws-list [aria-current]") });
    };
    $("#pop-ws-list").addEventListener("click", (e) => {
      const b = e.target.closest("[data-pick-ws]");
      if (!b) return;
      closeAllMenus();
      $("#flt-folder").value = b.dataset.pickWs;
      resetToAllWindowsTab();
      switchNav("windows"); renderShellStatus(); renderWindowsTable();
    });

    // Tabs bar
    $("#pv-windows .tabs-bar").addEventListener("click", (e) => {
      const del = e.target.closest("[data-del-view]");
      if (del) {
        e.stopPropagation();
        const ex = A.getExtras();
        ex.savedViews = (ex.savedViews || []).filter((v) => v.id !== del.dataset.delView);
        A.saveExtras();
        if (state.activeTab === "view:" + del.dataset.delView) { state.activeTab = "all"; state.activeViewFilters = null; }
        renderSavedViewTabs(); renderWindowsTable();
        return;
      }
      const tab = e.target.closest(".tab-btn[data-wt]");
      if (!tab) return;
      state.activeTab = tab.dataset.wt; state.page = 1; state.selected.clear();
      state.activeViewFilters = state.activeTab.startsWith("view:")
        ? (A.getExtras().savedViews || []).find((v) => v.id === state.activeTab.slice(5))?.filters || null
        : null;
      renderSavedViewTabs(); renderWindowsTable();
      // The bin is read now and then while another tab is shown: opening it reads it again (quietly,
      // like a poll), which also asks an engine that answered 404 once whether it has a bin now.
      if (state.activeTab === "recycle") refreshAll(true, true);
    });

    $("#btn-tabs-settings").onclick = (e) => { e.stopPropagation(); $("#btn-col-settings").click(); };
    const openTagManagerModal = () => {
      const ex = A.getExtras();
      ex.tagColors = ex.tagColors || Object.create(null);
      const allTagNames = Array.from(new Set([...Object.keys(ex.tagColors), ...state.profiles.flatMap(safeTagsList)]));
      openActionModal("标签管理", `
        <div id="ma-tag-list" style="display:flex;flex-wrap:wrap;gap:7px">
          ${allTagNames.map((name) => {
            const col = uiColor(tagColor(name), DEFAULT_TAG_COLOR);
            return `<span class="rx-tag"><span class="rx-tag-dot${colorClasses(col)}" style="background-color:${esc(col)}"></span>${esc(name)} <button type="button" class="tab-close-x" data-del-gtag="${esc(name)}" aria-label="删除标签" data-tip="删除标签" style="border:none;background:transparent;cursor:pointer;padding:0">×</button></span>`;
          }).join("") || `<span style="font-size:12px;color:var(--text-4)">暂无标签</span>`}
        </div>
        <div class="field" style="margin-top:8px"><label>新增全局标签</label><input id="ma-new-gtag" class="input" placeholder="输入标签名..." /></div>
      `, () => {
        const name = $("#ma-new-gtag").value.trim();
        if (!name) return toast("请输入标签名", "warn");
        if (hasOwn(ex.tagColors, name) || allTagNames.includes(name)) {
          return toast(`标签「${name}」已存在，无需重复添加`, "warn");
        }
        const col = TAG_PALETTE[Object.keys(ex.tagColors).length % TAG_PALETTE.length];
        safeSet(ex.tagColors, name, col);
        A.saveExtras();
        toast(`已新增标签「${name}」`);
        openTagManagerModal();
      });
      $("#ma-body").onclick = async (e) => {
        const delBtn = e.target.closest("[data-del-gtag]");
        if (!delBtn) return;
        const tagName = delBtn.dataset.delGtag;
        const affected = state.profiles.filter((p) => safeTagsList(p).includes(tagName));
        if (affected.length && !confirm(`标签「${tagName}」已绑定到 ${affected.length} 个窗口，确认删除该全局标签并从这些窗口中移除？`)) {
          return;
        }
        safeDel(ex.tagColors, tagName);
        A.saveExtras();
        let okCnt = 0;
        let failCnt = 0;
        let firstErr = "";
        // Running windows included: only {tags} is sent, which the engine accepts while they run.
        for (const p of affected) {
          try {
            await A.patchProfileQuick(p.id, (full) => ({ tags: tagsOfProfile(full).filter((t) => t !== tagName) }));
            okCnt++;
          } catch (err) {
            failCnt++;
            if (!firstErr) firstErr = asStr(err?.message, "未知错误");
          }
        }
        if (affected.length) await refreshAll(true);
        else renderWindowsTable();
        toast(failCnt ? `已移除标签「${tagName}」：成功 ${okCnt} 个，失败 ${failCnt} 个（${firstErr}）` : `已删除标签「${tagName}」`, failCnt ? "warn" : "ok");
        if ($("#modal-action").classList.contains("open")) openTagManagerModal();
      };
    };
    $("#btn-manage-tags").onclick = openTagManagerModal;

    // Quick create & prefs (enforce OS/browser compatibility + Fail-Closed proxy validation!)
    const syncQuickPrefsCompat = (changedField) => {
      const osEl = $("#qp-os");
      const bpEl = $("#qp-browser");
      if (!osEl || !bpEl) return;
      if (changedField === "browser") {
        if (bpEl.value === "safari") osEl.value = "macos";
        else if (bpEl.value === "firefox" && osEl.value === "android") {
          osEl.value = "windows";
          toast("Android 移动端不支持 Firefox (Junglefox)，已自动切换为 Windows", "warn");
        }
      } else {
        if (bpEl.value === "safari" && osEl.value !== "macos") bpEl.value = "chrome";
        else if (bpEl.value === "firefox" && osEl.value === "android") {
          bpEl.value = "chrome";
          toast("Android 移动端不支持 Firefox (Junglefox)，已自动切换为 Chrome", "warn");
        }
      }
    };
    $("#qp-os").onchange = () => syncQuickPrefsCompat("os");
    $("#qp-browser").onchange = () => syncQuickPrefsCompat("browser");

    $("#btn-quick-create").onclick = quickCreateWindow;
    // The default proxy's password is a vault secret: the dialog shows the rest of the string and an
    // always-empty password field. Blank keeps the saved password of the same endpoint, and of an
    // endpoint that only differs in port (same protocol, host and account); any other change of an
    // endpoint with an account that had a password asks for it again (a second 保存 saves without
    // one); an endpoint without an account needs none.
    // Its refresh URL is a vault secret too: a masked field holding the saved one (or, not loaded yet,
    // empty: left so, it is kept); a [refresh URL] typed into the string goes there.
    const QP_HINT_OK = "密码和刷新 URL 单独保存在引擎加密存储中，浏览器本地只保存协议、账号、主机和端口。";
    const qpCarryOk = (fromEp, toEp) => {
      const a = A.parseProxyStringDetailed(asStr(fromEp));
      const b = A.parseProxyStringDetailed(asStr(toEp));
      return a.ok && b.ok && a.value.scheme === b.value.scheme && asLow(a.value.host) === asLow(b.value.host)
        && asStr(a.value.username) === asStr(b.value.username);
    };
    const renderQuickPrefsPwHint = () => {
      const qp = A.getExtras().quickPrefs || {};
      const endpoint = asStr(qp.proxy).trim();
      const typedRaw = asStr($("#qp-proxy").value).trim();
      const typed = typedRaw ? A.splitProxyPassword(typedRaw) : { text: "", password: "" };
      const pending = A.quickProxyPending();
      const lost = A.quickProxyLost();
      const saved = Boolean(endpoint) && Boolean(asStr(qp.proxyPassword));
      let ph = "无密码可留空";
      let msg = QP_HINT_OK;
      let warn = false;
      if (!typed.text) {
        if (pending && !endpoint) {
          msg = "加密存储暂不可用，旧版保存的默认代理未载入：在能读取之前，快速创建会中止（不会创建直连窗口）。";
          warn = true;
        }
      } else if (typed.password) {
        ph = "代理字符串中已含密码";
      } else if (typed.text === endpoint) {
        if (saved) ph = "已保存（留空则沿用）";
        else if (pending) {
          ph = "已保存，暂未载入（留空则沿用）";
          msg = "加密存储暂不可用，已保存的代理密码未载入：在能读取之前，快速创建会中止（不会创建直连窗口）；也可在此重新填写密码。";
          warn = true;
        } else if (lost) {
          ph = "已保存的密码已丢失，请重新填写";
          msg = "引擎加密存储中已找不到此代理保存的密码（可能已被删除或存储被重置）：请重新填写，否则快速创建会中止。";
          warn = true;
        }
      } else if (A.quickProxyHadPassword()) {
        const typedDet = A.parseProxyStringDetailed(typed.text);
        if (saved && qpCarryOk(endpoint, typed.text)) {
          ph = "仅端口变更：留空则沿用原密码";
        } else if (typedDet.ok && !typedDet.value.username) {
          // No account: one 保存 saves it without a password (nothing to ask again).
          ph = "新端点无账号，无需密码";
          msg = "新端点无账号：保存后不再使用原密码。";
        } else {
          ph = "端点已更改：请重新填写密码";
          msg = saved
            ? "协议、主机或账号已更改，原密码不会带到新端点：请填写新端点的密码（新端点无需密码时留空，并再次点击保存）。"
            : "原密码尚未载入，无法带到新端点：请填写新端点的密码（新端点无需密码时留空，并再次点击保存）。";
          warn = true;
        }
      }
      $("#qp-proxy-pw").placeholder = ph;
      const hint = $("#qp-proxy-hint");
      hint.textContent = msg;
      hint.classList.toggle("is-warn", warn);
    };
    $("#qp-proxy").addEventListener("input", () => { state.qpPwAck = ""; renderQuickPrefsPwHint(); });
    $("#btn-quick-prefs").onclick = () => {
      const qp = A.getExtras().quickPrefs || {};
      $("#qp-os").value = qp.os || "windows"; $("#qp-browser").value = qp.browser || "chrome";
      $("#qp-folder").value = resolveFolderPref(qp.folder); $("#qp-prefix").value = qp.prefix || "Quick";
      $("#qp-proxy").value = qp.proxy || ""; $("#qp-auto-open").checked = Boolean(qp.autoOpen);
      $("#qp-proxy-pw").value = "";
      fillRefreshField($("#qp-proxy-refresh"), $("#btn-qp-toggle-refresh"), asStr(qp.proxyRefreshUrl), A.quickRefreshPending(), "动态代理专用，静态代理留空");
      state.qpPwAck = "";
      renderQuickPrefsPwHint();
      syncQuickPrefsCompat("os");
      openMask("#modal-quick-prefs");
    };
    $("#btn-qp-save").onclick = () => {
      const os = $("#qp-os").value;
      const browser = $("#qp-browser").value;
      if (browser === "firefox" && os === "android") {
        return toast("Android 移动端不支持 Firefox (Junglefox)，请重新选择", "err");
      }
      if (browser === "safari" && os !== "macos") {
        return toast("Safari 仅支持 macOS 系统，请重新选择", "err");
      }
      const rawPx = $("#qp-proxy").value.trim();
      const typedPw = $("#qp-proxy-pw").value;
      const typedRef = $("#qp-proxy-refresh").value.trim();
      const prev = A.getExtras().quickPrefs || {};
      let proxy = "";
      let proxyPassword = "";
      let proxyRefreshUrl = "";
      let carried = false;
      if (rawPx) {
        const det = A.parseProxyStringDetailed(rawPx);
        if (!det.ok) {
          $("#qp-proxy").focus();
          return toast("默认代理格式无效（拒绝静默降级直连）：" + det.error, "err");
        }
        // A password typed into the string moves to the vault field. A blank field keeps the saved
        // password when the endpoint is unchanged, or only its port differs; any other endpoint
        // change of a proxy that had a password asks again (never a silent drop).
        const sp = A.splitProxyPassword(rawPx);
        const prevEp = asStr(prev.proxy).trim();
        proxy = sp.text;
        // A [refresh URL] in the string wins over the field. (An empty field while the saved one is
        // not loaded keeps it for the same endpoint: the vault fills it in.)
        proxyRefreshUrl = sp.refreshUrl || typedRef;
        // Only a URL other than the saved default's is checked (see the window editor's check): an
        // unchecked v2.1.2 one left as it is never blocks saving the OS, folder or prefix.
        const refBad = proxyRefreshUrl === asStr(prev.proxyRefreshUrl).trim() ? "" : refreshUrlProblem(proxyRefreshUrl);
        if (refBad) return rejectRefreshField(sp.refreshUrl ? $("#qp-proxy") : $("#qp-proxy-refresh"), refBad);
        if (typedPw || sp.password) proxyPassword = typedPw || sp.password;
        else if (proxy === prevEp) proxyPassword = asStr(prev.proxyPassword);
        else if (A.quickProxyHadPassword()) {
          const prevPw = asStr(prev.proxyPassword);
          if (prevPw && qpCarryOk(prevEp, proxy)) {
            proxyPassword = prevPw;
            carried = true;
          } else if (det.value.username && state.qpPwAck !== proxy) {
            state.qpPwAck = proxy;
            renderQuickPrefsPwHint();
            $("#qp-proxy-pw").focus();
            return toast(prevPw
              ? "默认代理的协议、主机或账号已更改，原密码不会带到新端点：请填写新端点的密码；确认无需密码请再次点击保存"
              : "原密码尚未载入，无法带到新的代理端点：请填写新端点的密码；确认无需密码请再次点击保存", "warn");
          }
        }
      }
      A.getExtras().quickPrefs = {
        os, browser,
        folder: $("#qp-folder").value.trim() || defaultFolderName(), prefix: $("#qp-prefix").value.trim() || "Quick",
        proxy, proxyPassword, proxyRefreshUrl, autoOpen: $("#qp-auto-open").checked,
        pwSlot: prev.pwSlot, // this browser's vault slot (adapter makes one if missing)
      };
      $("#qp-proxy").value = proxy;
      $("#qp-proxy-pw").value = "";
      $("#qp-proxy-refresh").value = "";
      state.qpPwAck = "";
      A.saveExtras(); closeMask("#modal-quick-prefs");
      toast(carried ? "已保存快速创建偏好（仅端口变更，已沿用原代理密码）" : "已保存快速创建偏好");
    };

    // Search & filter
    $("#search-input").oninput = () => { $("#btn-search-clear").classList.toggle("hidden", !$("#search-input").value); state.page = 1; renderWindowsTable(); };
    $("#btn-search-clear").onclick = () => { $("#search-input").value = ""; $("#btn-search-clear").classList.add("hidden"); state.page = 1; renderWindowsTable(); };
    $("#btn-toggle-filter").onclick = () => $("#filter-strip").classList.toggle("open");
    ["#flt-os", "#flt-browser", "#flt-folder", "#flt-proxy", "#flt-tag"].forEach((s) => {
      $(s).onchange = () => {
        if (state.activeTab.startsWith("view:") || state.activeTab === "recycle") {
          resetToAllWindowsTab();
        } else {
          state.page = 1;
        }
        renderShellStatus();
        renderWindowsTable();
      };
    });
    $("#btn-flt-reset").onclick = () => {
      $("#flt-os").value = ""; $("#flt-browser").value = ""; $("#flt-folder").value = ALL_FOLDER; $("#flt-proxy").value = ""; $("#flt-tag").value = ""; $("#search-input").value = "";
      $("#btn-search-clear").classList.add("hidden");
      resetToAllWindowsTab();
      renderShellStatus(); renderWindowsTable();
    };
    $("#btn-flt-save-tab").onclick = () => {
      const f = getActiveFilters();
      openActionModal("存为快捷筛选标签页", `<div class="field"><label>标签页名称</label><input id="ma-vname" class="input" placeholder="如：美区主力" /></div>`, () => {
        const name = $("#ma-vname").value.trim();
        if (!name) return;
        const v = { id: "v-" + Math.random().toString(36).slice(2, 7), name, filters: { ...f } };
        const ex = A.getExtras(); ex.savedViews.push(v); A.saveExtras();
        state.activeTab = "view:" + v.id; state.activeViewFilters = v.filters;
        closeMask("#modal-action"); renderSavedViewTabs(); renderWindowsTable(); toast(`已保存视图「${name}」`);
      });
    };

    // Column Config Popover
    $("#btn-col-settings").onclick = (e) => {
      e.stopPropagation();
      const pop = $("#pop-columns");
      if (pop.classList.contains("open")) return closeAllMenus();
      closeAllMenus(); renderColumnConfigPopover();
      openPopover(pop, $("#btn-col-settings"), { alignRight: true, focus: $("#pop-columns [data-density].primary") });
    };
    $("#pop-columns").addEventListener("click", (e) => {
      const d = e.target.closest("[data-density]");
      if (d) { applyDensity(d.dataset.density); renderWindowsTable(); return; }
      const mv = e.target.closest("[data-col-move]");
      if (mv) {
        const [i, delta] = mv.dataset.colMove.split(":").map(Number);
        const cols = A.getExtras().columns;
        if (i + delta >= 0 && i + delta < cols.length) {
          const hadFocus = document.activeElement === mv;
          [cols[i], cols[i + delta]] = [cols[i + delta], cols[i]]; A.saveExtras(); renderColumnConfigPopover(); renderWindowsTable();
          // The list re-renders: keep the keyboard on the moved column's same arrow (or its other one).
          if (hadFocus) {
            const j = i + delta;
            const next = [$(`#col-cfg-list [data-col-move="${j}:${delta}"]`), $(`#col-cfg-list [data-col-move="${j}:${-delta}"]`)].find((b) => b && !b.disabled);
            next?.focus({ preventScroll: true });
          }
        }
      }
    });
    $("#pop-columns").addEventListener("change", (e) => {
      const cb = e.target.closest("[data-col-vis]");
      if (!cb) return;
      const col = A.getExtras().columns.find((c) => c.key === cb.dataset.colVis);
      if (col) { col.visible = cb.checked; A.saveExtras(); renderWindowsTable(); }
    });
    $("#btn-col-reset").onclick = () => {
      const ex = A.getExtras();
      ex.columns = JSON.parse(JSON.stringify(A.DEFAULT_COLUMNS)); ex.density = "normal"; A.saveExtras();
      applyDensity("normal"); renderColumnConfigPopover(); renderWindowsTable(); toast("已恢复默认列配置");
    };

    // Recycle Banner
    // Both run once at a time (state.recycleBusy disables them, re-rendered by refreshAll).
    const RECYCLE_BTNS = ["#btn-recycle-restore-all", "#btn-recycle-empty", "#btn-recycle-empty-older"];
    // purge: the windows that left the bin without coming back to the list were purged by fn; what
    // the UI kept for them goes too (forgetPurgedWindows). A failed re-read keeps the bin as it was,
    // so nothing is dropped on a guess.
    const recycleBulk = async (fn, { purge = false } = {}) => {
      if (state.recycleBusy || !state.recycleBin.length) return;
      state.recycleBusy = true;
      RECYCLE_BTNS.forEach((s) => { $(s).disabled = true; });
      const before = purge ? state.recycleBin.map((r) => asLow(r.id)) : [];
      try { await fn(); } finally {
        state.recycleBusy = false;
        await refreshAll(true);
        if (purge) {
          const still = new Set([...state.recycleBin, ...state.profiles].map((r) => asLow(r.id)));
          forgetPurgedWindows(before.filter((id) => !still.has(id)));
        }
      }
    };
    const emptyResultToast = (res, days = null) => {
      const n = Number(res?.purged) || 0;
      const later = res?.cleanupPending ? "，部分文件稍后清理" : ""; // one toast per action
      if (days === null) toast((n ? `已清空回收站（彻底删除 ${n} 个窗口）` : "回收站已清空") + later, "warn");
      else if (!days) toast((n ? `已清空回收站（彻底删除 ${n} 个窗口）` : "回收站已清空") + later, "warn");
      else toast((n ? `已彻底删除 ${n} 个 ${days} 天前删除的窗口` : `没有 ${days} 天前删除的窗口`) + later, "warn");
    };
    $("#btn-recycle-restore-all").onclick = () => recycleBulk(async () => {
      await restoreRecycleItems(state.recycleBin.map((p) => p.id), { refresh: false });
    });
    $("#btn-recycle-empty").onclick = async () => {
      if (state.recycleBusy || !state.recycleBin.length) return;
      const n = state.recycleBin.length;
      if (!(await confirmDialog({ title: "清空回收站", message: `确认彻底删除回收站中的全部 ${n} 个窗口？\n它们的配置、Cookie、缓存和扩展数据将被永久删除，无法恢复。`, okText: "清空", danger: true, enterConfirms: false })).ok) return;
      await recycleBulk(async () => {
        try { emptyResultToast(await A.emptyRecycleBin()); }
        catch (err) { toast(`清空失败：${shortErr(err.message)}`, "err"); }
      }, { purge: true });
    };
    // 清空 N 天前: what was deleted N or more days ago (the engine's olderThanDays), with a live count.
    $("#btn-recycle-empty-older").onclick = () => {
      if (state.recycleBusy || !state.recycleBin.length) return;
      const countOlder = (days) => {
        const cutoff = Date.now() - days * 86400000;
        return state.recycleBin.filter((r) => {
          const t = Date.parse(asStr(r.deletedAt));
          return Number.isFinite(t) && t <= cutoff;
        }).length;
      };
      const readDays = () => {
        const v = asStr($("#ma-days")?.value).trim();
        return /^\d{1,5}$/.test(v) ? Number(v) : null;
      };
      const syncPreview = () => {
        const days = readDays();
        const pv = $("#ma-days-preview");
        const okBtn = $("#btn-ma-confirm");
        const inp = $("#ma-days");
        if (days === null) {
          pv.textContent = "请输入 0 或更大的整数天数";
          pv.classList.add("is-err");
          inp?.classList.add("is-invalid");
          inp?.setAttribute("aria-invalid", "true");
          okBtn.disabled = true;
          return;
        }
        const n = countOlder(days);
        pv.classList.remove("is-err");
        inp?.classList.remove("is-invalid");
        inp?.removeAttribute("aria-invalid");
        // 0 days = everything in the bin, said as such (not "N 个删除的窗口").
        pv.textContent = n
          ? (days ? `将彻底删除 ${n} 个 ${days} 天前（含）删除的窗口，无法恢复。` : `将彻底删除回收站中的全部 ${n} 个窗口，无法恢复。`)
          : `没有 ${days} 天前删除的窗口。`;
        okBtn.disabled = n === 0;
      };
      openActionModal("清空较早删除的窗口", `
        <div class="field">
          <label for="ma-days">删除时间早于（天）</label>
          <input id="ma-days" class="input mono" type="number" min="0" max="36500" step="1" inputmode="numeric" value="30" />
        </div>
        <p class="ma-hint" id="ma-days-preview" role="status"></p>`, async () => {
        const days = readDays();
        if (days === null) return;
        closeMask("#modal-action");
        await recycleBulk(async () => {
          try { emptyResultToast(await A.emptyRecycleBin(days), days); }
          catch (err) { toast(`清空失败：${shortErr(err.message)}`, "err"); }
        }, { purge: true });
      }, { okText: "彻底删除", danger: true, enterSubmits: false });
      $("#ma-body").oninput = syncPreview;
      syncPreview();
    };

    // Tooltips: the rich chain-node card (delegated on the tbody) and simple [data-tip] tips
    // (delegated on the document). Both hide at once on scroll (any element, capture), wheel,
    // pointer press, Escape and resize, so a tip never lingers over moved content (T4).
    const hideAllTips = () => hideTooltip();
    $(".table-scroll")?.addEventListener("scroll", hideAllTips, { passive: true });
    window.addEventListener("scroll", hideAllTips, true);
    window.addEventListener("resize", hideAllTips);
    document.addEventListener("wheel", hideAllTips, { capture: true, passive: true });
    document.addEventListener("pointerdown", hideAllTips, true);
    document.addEventListener("pointerover", (e) => {
      const a = e.target?.closest?.("[data-tip]");
      if (!a || a === state.tipAnchor) return;
      hideSmallTip();
      if (a.closest("[data-hover-node]")) return; // the rich card owns chain nodes
      // While a menu / popover is open, only its own items get tips (nothing pops over it from outside).
      const openOverlays = $$(".rx-menu.open, .popover.open");
      if (openOverlays.length && !openOverlays.some((o) => o.contains(a))) return;
      state.tipAnchor = a;
      const d = Number(a.dataset.tipDelay);
      state.tipTimer = setTimeout(() => {
        if (state.tipAnchor === a && a.isConnected) showSmallTip(a);
      }, Number.isFinite(d) && d >= 0 ? d : SMALL_TIP_DELAY);
    });
    document.addEventListener("pointerout", (e) => {
      const a = state.tipAnchor;
      if (a && (e.target === a || a.contains(e.target)) && !(e.relatedTarget && a.contains(e.relatedTarget))) hideSmallTip();
    });
    // Collapsed rail: keyboard focus (Tab) shows the same right-hand label tip at once.
    $("#sidebar")?.addEventListener("focusin", (e) => {
      const a = e.target?.closest?.("[data-tip]");
      if (!a || !$("#sidebar").classList.contains("collapsed") || !a.matches(":focus-visible")) return;
      if ($(".rx-menu.open, .popover.open")) return;
      clearTimeout(state.tipTimer);
      state.tipAnchor = a;
      showSmallTip(a);
    });
    $("#sidebar")?.addEventListener("focusout", (e) => {
      if (state.tipAnchor && e.target === state.tipAnchor) hideSmallTip();
    });

    const tbody = $("#profiles-tbody");
    tbody.addEventListener("mouseover", async (e) => {
      const node = e.target.closest("[data-hover-node]");
      if (!node || !node.isConnected || node === state.ttAnchor) return;
      const hoverSeq = ++state.ttHoverSeq;
      const idx = node.dataset.hoverNode.indexOf(":");
      const kind = node.dataset.hoverNode.slice(0, idx);
      const id = node.dataset.hoverNode.slice(idx + 1);
      const p = state.profiles.find((x) => x.id === id);
      if (!p) return;
      if (kind === "proxy") {
        // Honest proxy card: a location only from a real detection, never guessed (proxyFlagState).
        const st = proxyFlagState(p);
        const geo = getProfileGeo(p);
        const tip = proxyStateTip(p, st);
        // 刷新代理 IP in flight (its node spins): the card says so, never 未检测 / 去测活 meanwhile.
        const rotating = state.rotatingProxy.has(rotKey("win", id));
        if (rotating && (st.kind === "unknown" || st.kind === "geo")) {
          const now = st.kind === "geo" ? `<div class="rx-tt-sub">当前出口：${esc(geoLabel(geo))}${geo?.ip ? ` · IP: ${esc(asStr(geo.ip))}` : ""}</div>` : "";
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">${esc(tip.addr)}</span></div><div class="rx-tt-sub">${esc(ROTATE_BUSY_TIP)}</div>${now}`);
        } else if (st.kind === "bad") {
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc rx-tt-warn">${esc(tip.addr)}</span></div><div class="rx-tt-sub">端口或主机缺失，已启用 Fail-Closed 拦截</div>`);
        } else if (st.kind === "direct") {
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">${esc(tip.addr)}</span></div><div class="rx-tt-sub">点击可配置或选用代理 IP</div>`);
        } else if (st.kind === "unknown") {
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">${esc(tip.addr)}</span></div><div class="rx-tt-sub${tip.warn ? " rx-tt-warn" : ""}">${esc(tip.note)}</div>`);
        } else {
          const loc = esc(geoLabel(geo));
          const ipTxt = geo?.ip ? `IP: ${esc(asStr(geo.ip))}` : "";
          // A cached location stays (it was real), but a later failed test is said out loud.
          const failTxt = tip.warn ? `<div class="rx-tt-div"></div><div class="rx-tt-sub rx-tt-warn">${esc(tip.note)}</div>` : "";
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">${flagNodeHtml(st, 16)} ${loc}</span><span class="rx-tt-time">${esc(fmtRelTime(geo?.checkedAt))}</span></div>${ipTxt ? `<div class="rx-tt-sub">${ipTxt}</div>` : ""}${failTxt}`);
        }
      } else if (kind === "os") {
        const effScr = p.spoofing?.screen?.mode === "manual" ? p.spoofing.screen : p.fingerprint?.screen;
        const effRenderer = (p.spoofing?.webglMeta?.mode === "manual" && p.spoofing?.webglMeta?.renderer)
          ? p.spoofing.webglMeta.renderer
          : p.fingerprint?.webglMeta?.renderer;
        // Display names (Windows · Chrome 158), the screen, then the whole GPU string on its own
        // lines (wraps at spaces, clamped to 2 lines with an ellipsis; never cut mid-word).
        const gpu = asStr(effRenderer).trim();
        showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">${esc(osName(p.fingerprint?.os?.family, "windows"))} · ${esc(browserName(p.fingerprint?.browser?.product, "chrome"))} ${esc(asStr(p.fingerprint?.browser?.major))}</span></div><div class="rx-tt-sub">屏幕 ${esc(asStr(effScr?.width, "-"))}×${esc(asStr(effScr?.height, "-"))}</div>${gpu ? `<div class="rx-tt-div"></div><div class="rx-tt-sub rx-tt-gpu">${esc(gpu)}</div>` : ""}`);
      } else if (kind === "acct") {
        const ac = (A.getExtras().accounts || []).find((a) => a.profileId === id);
        if (!ac) showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">未绑定平台账号</span></div><div class="rx-tt-sub">点击快速绑定账号或管理 Cookie</div>`);
        else {
          const t = ac.secret2fa ? await A.computeTotp(ac.secret2fa) : null;
          if (hoverSeq !== state.ttHoverSeq || !node.isConnected) return;
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">${KEY_SVG}${esc(asStr(ac.platform))}</span><span class="rx-tt-time">${t ? `2FA: ${esc(t.code)}` : ""}</span></div><div class="rx-tt-sub">${esc(asStr(ac.username))}</div>`);
        }
      }
    });
    tbody.addEventListener("mouseout", (e) => {
      const node = e.target.closest("[data-hover-node]");
      if (node && !(e.relatedTarget && node.contains(e.relatedTarget))) hideRichTooltip();
    });

    // Shift+click extends a range: keep the browser from also extending a text selection.
    // preventDefault also keeps focus where it was (the anchor row), so move it to the clicked row, as
    // a plain click does: keyboard steps then continue from the row the user clicked.
    tbody.addEventListener("mousedown", (e) => {
      if (!e.shiftKey) return;
      const tr = e.target.closest("tr[data-row-id]");
      if (!tr || e.target.closest("input, textarea")) return;
      e.preventDefault();
      if (!e.target.closest(ROW_SELECT_IGNORE)) tr.focus({ preventScroll: true });
    });
    // The focus ring is for keyboard use only (Roxy shows none): tbody.kbd-nav is set by table
    // navigation keys and Tab, and cleared by any pointer press, so a held Shift or a click never
    // lights a row up.
    document.addEventListener("pointerdown", () => tbody.classList.remove("kbd-nav"), true);
    document.addEventListener("keydown", (e) => { if (e.key === "Tab") tbody.classList.add("kbd-nav"); }, true);
    // Roving tabindex follows focus (mouse or keyboard).
    tbody.addEventListener("focusin", (e) => {
      const tr = e.target.closest("tr[data-row-id]");
      if (!tr || tr.dataset.rowId === state.focusRowId) return;
      state.focusRowId = tr.dataset.rowId;
      syncRowSelectedClasses();
    });

    // Table Clicks, Double-Click Rename, Right-Click Context Menu
    tbody.addEventListener("click", async (e) => {
      const cb = e.target.closest(".row-cb");
      if (cb) {
        // Checkbox toggles its row (native); Shift+click applies the new state to the range from the
        // anchor: checking extends the selection (Explorer), unchecking clears just the rows from the
        // anchor to here and keeps everything else, and the anchor stays where it was (Gmail).
        const id = cb.dataset.id;
        const ranged = e.shiftKey && state.anchorId && state.anchorId !== id
          && (cb.checked ? extendRange(id, true) : clearRange(id));
        if (ranged) {
          // anchor stays at the start of the range
        } else {
          if (cb.checked) state.selected.add(id); else state.selected.delete(id);
          setAnchor(id);
        }
        afterSelectionChange();
        return;
      }

      const actEl = e.target.closest("[data-act]");
      if (!actEl) {
        // A click on a plain part of a row toggles its selection (Roxy). Interactive children and
        // double-clicks (rename) never do (T14).
        const tr = e.target.closest("tr[data-row-id]");
        if (!tr || e.detail > 1) return;
        if (e.target.closest(ROW_SELECT_IGNORE)) return;
        rowClickSelect(tr.dataset.rowId, e.shiftKey);
        return;
      }
      const act = actEl.dataset.act, id = actEl.dataset.id || "";
      if (state.activeTab === "recycle" && !["restore", "ctx", "copy-id"].includes(act)) return;
      if (act === "proxy-menu") { e.stopPropagation(); openProxyQuickMenu(actEl, id, e.detail === 0); }
      else if (act === "acct-menu") { e.stopPropagation(); openAccountQuickMenu(actEl, id, e.detail === 0); }
      else if (act === "start") await startProf(id);
      else if (act === "stop") await stopProf(id);
      else if (act === "launch-err") { e.stopPropagation(); openLaunchErrPopover(actEl, id); }
      else if (act === "edit") await openEditor(id, null, "basic", actEl);
      else if (act === "inspect") await openInspector(id);
      else if (act === "copy-id") copyText(id, "窗口 ID");
      else if (act === "test-proxy") await testOneProxy(id); // a direct row answers with the warn toast 该窗口未绑定代理 IP
      else if (act === "auto") showAutoModal(id);
      else if (act === "ctx") openContextMenu(e, id, actEl);
      else if (act === "quick-note") { e.stopPropagation(); openQuickNote(id, actEl); }
      else if (act === "quick-tag") { e.stopPropagation(); openQuickTag(id, actEl); }
      else if (act === "restore") await restoreRecycleItems([id]);
      else if (act === "filter-proj") {
        $("#flt-folder").value = actEl.dataset.val;
        resetToAllWindowsTab();
        renderShellStatus();
        renderWindowsTable();
      }
    });

    // Keyboard on a focused row: ↑/↓ (Shift extends), Home/End, Space toggles, Enter edits,
    // Ctrl/⌘+A selects the page. Escape is left to the global handler (menus, masks, selection).
    // Nothing here acts while a drawer, modal, menu or popover is open: focus can stay on the row
    // behind it (opening one does not move focus yet), and the table must not change underneath.
    tbody.addEventListener("keydown", (e) => {
      if ($(".drawer-mask.open, .rx-menu.open, .popover.open")) return;
      const mod = e.ctrlKey || e.metaKey;
      if (mod && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "a" && !e.target.closest("input:not([type=checkbox]), textarea, select")) {
        if (!state.pageIds.length) return;
        e.preventDefault();
        state.pageIds.forEach((x) => state.selected.add(x));
        afterSelectionChange();
        return;
      }
      // Arrow keys on a row checkbox move to the next / previous row's checkbox (Shift extends the
      // selection, as on a row); Space stays the checkbox's own toggle.
      const rcb = e.target.closest?.(".row-cb");
      if (rcb && (e.key === "ArrowDown" || e.key === "ArrowUp" || ((e.key === "Home" || e.key === "End") && !mod))) {
        const ctr = rcb.closest("tr[data-row-id]");
        const crows = $$("tr[data-row-id]", tbody);
        const ci = crows.indexOf(ctr);
        if (ci < 0) return;
        e.preventDefault();
        const t = e.key === "Home" ? crows[0] : e.key === "End" ? crows[crows.length - 1] : crows[ci + (e.key === "ArrowDown" ? 1 : -1)];
        if (!t) return;
        if (e.shiftKey) {
          if (!state.anchorId || !state.pageIds.includes(state.anchorId)) setAnchor(ctr.dataset.rowId);
          extendRange(t.dataset.rowId, true);
          afterSelectionChange();
        }
        state.focusRowId = t.dataset.rowId;
        syncRowSelectedClasses();
        const tcb = $(".row-cb", t);
        (tcb || t).focus({ preventScroll: true });
        t.scrollIntoView({ block: "nearest" });
        return;
      }
      const tr = e.target;
      if (!(tr instanceof HTMLTableRowElement) || !tr.dataset.rowId || tr.parentElement !== tbody) return;
      const rows = $$("tr[data-row-id]", tbody);
      const i = rows.indexOf(tr);
      const id = tr.dataset.rowId;
      // Real keyboard use of the table: from here on the focused row shows its ring (until a pointer press).
      if (ROW_NAV_KEYS.has(e.key)) tbody.classList.add("kbd-nav");
      const focusRow = (t) => {
        if (!t) return;
        state.focusRowId = t.dataset.rowId;
        syncRowSelectedClasses();
        t.focus({ preventScroll: true });
        t.scrollIntoView({ block: "nearest" });
      };
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        const t = rows[i + (e.key === "ArrowDown" ? 1 : -1)];
        if (!t) return;
        if (e.shiftKey) {
          if (!state.anchorId || !state.pageIds.includes(state.anchorId)) setAnchor(id);
          extendRange(t.dataset.rowId, true);
          afterSelectionChange();
        }
        focusRow(t);
      } else if ((e.key === "Home" || e.key === "End") && !mod) {
        e.preventDefault();
        const t = e.key === "Home" ? rows[0] : rows[rows.length - 1];
        // Shift+Home / Shift+End extend the selection from the anchor to the first / last row.
        if (t && e.shiftKey) {
          if (!state.anchorId || !state.pageIds.includes(state.anchorId)) setAnchor(id);
          extendRange(t.dataset.rowId, true);
          afterSelectionChange();
        }
        focusRow(t);
      } else if (e.key === " " || e.key === "Spacebar") {
        e.preventDefault();
        if (state.selected.has(id)) state.selected.delete(id); else state.selected.add(id);
        setAnchor(id);
        afterSelectionChange();
      } else if (e.key === "Enter" && !mod) {
        e.preventDefault();
        if (state.activeTab !== "recycle") openEditor(id);
      }
    });

    tbody.addEventListener("dblclick", (e) => {
      const sp = e.target.closest("[data-dbl-rename]");
      if (sp && state.activeTab !== "recycle") startInlineRename(sp.dataset.dblRename, sp);
    });
    tbody.addEventListener("contextmenu", (e) => {
      const tr = e.target.closest("tr[data-row-id]");
      if (tr) openContextMenu(e, tr.dataset.rowId);
    });

    // Empty-state actions (清除筛选 / 创建窗口 / 快速创建 / 重试)
    $("#profiles-empty").addEventListener("click", (e) => {
      const b = e.target.closest("[data-act]");
      if (!b) return;
      const act = b.dataset.act;
      // 清除筛选 / 重试 replace the empty state they sit in: the focus they had goes to the list's
      // first row (or the new 重试 when the load still fails), never to <body>.
      const refocus = () => {
        const ae = document.activeElement;
        if (ae && ae !== document.body && ae.isConnected && isShown(ae)) return;
        const next = $("#profiles-empty [data-act='reload-list']") || $("#profiles-tbody tr[data-row-id]");
        if (next && isShown(next)) { try { next.focus({ preventScroll: true }); } catch {} }
      };
      if (act === "clear-filters") { clearListFilters(); refocus(); }
      else if (act === "empty-create") openEditor(null);
      else if (act === "empty-quick") quickCreateWindow();
      else if (act === "reload-list") manualRefresh(b).finally(refocus);
    });

    // Launch-error popover actions
    $("#pop-launch-err").addEventListener("click", async (e) => {
      const b = e.target.closest("[data-lea]");
      if (!b) return;
      const id = state.launchErrId;
      const act = b.dataset.lea;
      closeAllMenus();
      if (!id) return;
      if (act === "edit-proxy") openEditProxyDrawer(id);
      else if (act === "test-proxy") await testOneProxy(id);
      else if (act === "retry") await startProf(id);
    });

    // Proxy Quick Menu Actions
    $("#pop-proxy-menu").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-pxm]");
      if (!btn || btn.disabled) return;
      const id = state.pxMenuId;
      const act = btn.dataset.pxm;
      closeAllMenus();
      if (!id) return;
      if (act === "test") await testOneProxy(id);
      else if (act === "rotate") await rotateProxyForProfile(id);
      else if (act === "refresh") await refreshDynamicProxyForProfile(id);
      else if (act === "edit") openEditProxyDrawer(id);
      else if (act === "pick") openPickPoolProxyModal([id]);
      else if (act === "delete") await unbindProxies([id]);
    });

    // Account Quick Menu Actions
    $("#pop-acct-menu").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-acm]");
      if (!btn) return;
      const id = state.acctMenuId, act = btn.dataset.acm;
      closeAllMenus();
      if (!id) return;
      const ex = A.getExtras();
      const ac = (ex.accounts || []).find((a) => a.profileId === id);
      if (act === "pick") openPickAccountModal(id);
      else if (act === "add") openAddAccountModal(id);
      else if (act === "copy-user" && ac) copyText(ac.username, "登录账号");
      else if (act === "copy-2fa" && ac) {
        if (!(await accountSecretReady(ac.id, "secret2fa", "2FA 密钥"))) return;
        const t = await A.computeTotp(ac.secret2fa);
        if (!t.valid) return toast("2FA 密钥无效：" + (t.error || "无法生成验证码"), "err");
        copyText(t.code, "2FA 验证码");
      }
      else if (act === "cookies") await openCookiesModal(id);
      else if (act === "unbind" && ac) {
        // The same confirm as the row menu's 解绑平台账号 (a stray click never unbinds).
        const p = state.profiles.find((x) => x.id === id);
        const r = await confirmDialog({ title: "解绑平台账号", message: `确认解除窗口「${asStr(p?.name, "Profile")}」与平台账号「${`${asStr(ac.platform)} ${asStr(ac.username)}`.trim()}」的绑定？\n账号本身不会删除，可随时重新绑定。`, okText: "解绑", danger: false });
        if (!r.ok) return;
        ac.profileId = ""; A.saveExtras(); toast("已解绑平台账号"); renderWindowsTable();
      }
    });

    // Row Context Menu Actions + colour labels. state.ctxIds = the right-clicked row, or every
    // selected row when the menu was opened on a multi-selection (batch-capable items only).
    const countToast = (ok, fail, firstErr, doneMsg, failMsg) => {
      if (ok && !fail) toast(doneMsg);
      else if (ok && fail) toast(`成功 ${ok} 个，失败 ${fail} 个（${firstErr}）`, "warn");
      else if (fail) toast(`${failMsg} (${fail} 个)：${firstErr}`, "err");
    };
    $("#ctx-menu").addEventListener("click", async (e) => {
      const colorBtn = e.target.closest("[data-set-wcolor]");
      if (colorBtn && state.ctxId) {
        const col = safeCssColor(colorBtn.dataset.setWcolor, "");
        const ids = state.ctxIds.length ? state.ctxIds.slice() : [state.ctxId];
        const ex = A.getExtras();
        ex.windowColors = ex.windowColors || Object.create(null);
        ids.forEach((x) => { if (col) safeSet(ex.windowColors, x, col); else safeDel(ex.windowColors, x); });
        A.saveExtras();
        closeAllMenus();
        renderWindowsTable();
        return toast(col ? "已更新窗口颜色标记" : "已清除窗口颜色标记");
      }

      const btn = e.target.closest("[data-ctx]");
      if (!btn || btn.disabled) return;
      const id = state.ctxId, act = btn.dataset.ctx;
      const ids = state.ctxIds.length > 1 ? state.ctxIds.slice() : (id ? [id] : []);
      const multi = ids.length > 1;
      closeAllMenus();
      if (!id) return;
      if (state.activeTab === "recycle" && !["restore", "purge", "copy-id"].includes(act)) return;
      const p = state.profiles.find((x) => x.id === id) || state.recycleBin.find((x) => x.id === id);
      if (!p) return;
      const rowAnchor = (sel) => $(`#profiles-tbody tr[data-row-id="${CSS.escape(id)}"] ${sel}`) || $(`#profiles-tbody tr[data-row-id="${CSS.escape(id)}"]`) || { x: 400, y: 200 };

      if (multi) {
        // Batch path: the same actions (and confirmations) as the batch bar where one exists.
        const targets = ids.map((x) => state.profiles.find((q) => q.id === x)).filter(Boolean);
        if (act === "quick-note") return runBatchAction("note", ids);
        if (act === "quick-tag") return runBatchAction("tag", ids);
        if (act === "move-folder") return runBatchAction("folder", ids);
        if (act === "add-sync") return runBatchAction("sync", ids);
        if (act === "pick-proxy") return runBatchAction("proxy", ids);
        if (act === "delete") return runBatchAction("delete", ids);
        if (act === "restore" || act === "purge") return runBatchAction(act, ids);
        if (act === "toggle-run") {
          const stopped = targets.filter((t) => t.status?.state !== "Running").map((t) => t.id);
          return runBatchAction(stopped.length ? "start" : "stop", stopped.length ? stopped : ids);
        }
        if (act === "fav") {
          const ex = A.getExtras();
          const favs = new Set(ex.favorites || []);
          const allFav = ids.every((x) => favs.has(x));
          ids.forEach((x) => { if (allFav) favs.delete(x); else favs.add(x); });
          ex.favorites = Array.from(favs);
          A.saveExtras(); renderWindowsTable();
          return toast(allFav ? `已取消收藏 ${ids.length} 个窗口` : `已收藏 ${ids.length} 个窗口`);
        }
        if (act === "test-proxy") {
          const withPx = targets.filter(hasValidProxy);
          if (!withPx.length) return toast("所选窗口均未绑定代理 IP", "warn");
          const results = await runBoundedPool(withPx, 4, (t) => testOneProxy(t.id, true));
          const okCnt = results.filter((r) => r?.ok).length;
          const failCnt = results.filter((r) => r && !r.ok && !r.skipped && !r.stale).length;
          return toast(`代理检测完成：成功 ${okCnt} / 失败 ${failCnt}`, failCnt ? "warn" : "ok");
        }
        if (act === "unbind-proxy") return unbindProxies(ids);
        if (act === "upgrade-kernel") {
          if (targets.every((t) => isRunLocked(t.id))) return runLockedToast(ids, "切换内核");
          const r = await runBatchPatch(targets.map((t) => t.id), (x) => {
            const t = targets.find((q) => q.id === x);
            return { browserSettings: { ...(t?.browserSettings || {}), kernelId: "" } };
          });
          batchEditToast(r.ok, r.fail, r.locked, r.firstErr, `已将 ${r.ok} 个窗口切换为自动跟随最新内核`, "切换内核失败");
          return refreshAll(true);
        }
        if (act === "unbind-acct") {
          const ex = A.getExtras();
          const set = new Set(ids.map((x) => asLow(x)));
          const bound = (ex.accounts || []).filter((a) => a.profileId && set.has(asLow(a.profileId)));
          if (!bound.length) return toast("所选窗口没有绑定平台账号", "warn");
          const r = await confirmDialog({ title: "解绑平台账号", message: `确认解除所选 ${ids.length} 个窗口与 ${bound.length} 个平台账号的绑定？\n账号本身不会删除，可随时重新绑定。`, okText: "解绑", danger: false });
          if (!r.ok) return;
          bound.forEach((a) => { a.profileId = ""; });
          A.saveExtras(); toast("已解绑所选窗口的平台账号"); return renderWindowsTable();
        }
        if (act === "clear-cookies") {
          const r = await confirmDialog({ title: "清空 Cookies", message: `确认清空所选 ${ids.length} 个窗口的全部 Cookies？此操作不可撤销。`, okText: "清空", enterConfirms: false });
          if (!r.ok) return;
          let ok = 0, fail = 0, firstErr = "";
          for (const x of ids) {
            try { await A.clearCookies(x); ok++; } catch (err) { fail++; if (!firstErr) firstErr = err.message; }
          }
          return countToast(ok, fail, firstErr, `已清空 ${ok} 个窗口的 Cookies`, "清空失败");
        }
        return; // single-window items are disabled in a multi-selection menu
      }

      if (act === "quick-note") openQuickNote(id, rowAnchor('[data-act="quick-note"]'));
      else if (act === "quick-tag") openQuickTag(id, rowAnchor('[data-act="quick-tag"]'));
      else if (act === "fav") toggleFav(id);
      else if (act === "edit") await openEditor(id);
      else if (act === "test-proxy") await testOneProxy(id);
      else if (act === "rotate-proxy") await rotateProxyForProfile(id);
      else if (act === "refresh-proxy") await refreshDynamicProxyForProfile(id);
      else if (act === "edit-proxy") openEditProxyDrawer(id);
      else if (act === "pick-proxy") openPickPoolProxyModal([id]);
      else if (act === "copy-proxy") {
        const formatted = A.formatProxyString(p.proxy);
        if (!formatted) return toast(hasIncompleteProxy(p) ? "代理配置不完整，无法生成连接串" : "当前为直连模式", "warn");
        copyText(formatted, "代理连接串");
      } else if (act === "unbind-proxy") await unbindProxies([id]);
      else if (act === "toggle-run") { if (p.status?.state === "Running") await stopProf(id); else await startProf(id); }
      else if (act === "inspect") await openInspector(id);
      else if (act === "clone") {
        // The engine copies only a closed window (409 "Stop profile before duplicating"): a running
        // (or opening / closing) one is refused here in Chinese like the other run-locked actions, and
        // a 409 that still comes back (started meanwhile) says the same instead of the English text.
        // The engine also answers 409 while a closed window is busy with another offline operation
        // (a clone still copying, 导出配置包, a save in progress): that one is not "running". Which
        // of the two is told by the list read again first: the one shown may be up to a poll old, and
        // miss a run another page or the API started since. A failed read says nothing of its own
        // (one toast: the clone's, told by the list as last read).
        if (isRunLocked(id)) return runLockedToast([id], "克隆");
        try { const c = await A.duplicateProfile(id); flashProfile(c.id); toast(`已克隆：${asStr(c.name)}`); await refreshAll(true); }
        catch (err) {
          if (err?.status === 409) {
            try { await refreshAll(true, false, true); } catch {}
            if (isRunLocked(id)) runLockedToast([id], "克隆");
            else toast("窗口正在进行其他操作（如导出、保存），请稍后再试", "warn");
          } else toast("克隆失败: " + err.message, "err");
        }
      } else if (act === "upgrade-kernel") {
        if (isRunLocked(id)) return runLockedToast([id], "切换内核");
        try {
          const bs = { ...(p.browserSettings || {}), kernelId: "" };
          await A.patchProfileQuick(id, { browserSettings: bs });
          toast("已切换为自动跟随最新安装内核"); await refreshAll(true);
        } catch (err) { toast("切换内核失败: " + err.message, "err"); }
      } else if (act === "add-sync") {
        const ex = A.getExtras();
        ex.sync = ex.sync || { selectedIds: [] };
        if (!ex.sync.selectedIds.includes(id)) ex.sync.selectedIds.push(id);
        A.saveExtras(); switchNav("sync"); toast(`已将「${asStr(p.name)}」加入多窗编排`);
      } else if (act === "focus-win") {
        await focusSingleWindow(id);
      } else if (act === "clear-cookies") {
        const r = await confirmDialog({ title: "清空 Cookies", message: `确认清空窗口「${asStr(p.name)}」的全部 Cookies？此操作不可撤销。`, okText: "清空", enterConfirms: false });
        if (!r.ok) return;
        try { await A.clearCookies(id); toast("已清空窗口 Cookies"); }
        catch (err) { toast("清空失败: " + err.message, "err"); }
      } else if (act === "export") {
        try { const r = await A.exportProfile(id); toast(`已导出配置包：${r.filename}`); }
        catch (err) { toast("导出失败: " + err.message, "err"); }
      } else if (act === "copy-id") copyText(id, "窗口 ID");
      else if (act === "pick-acct") openPickAccountModal(id);
      else if (act === "add-acct") openAddAccountModal(id);
      else if (act === "unbind-acct") {
        const ex = A.getExtras();
        const bound = (ex.accounts || []).filter((a) => asLow(a.profileId) === asLow(id));
        if (!bound.length) return;
        const label = bound.slice(0, 2).map((a) => `${asStr(a.platform)} ${asStr(a.username)}`.trim()).join("、") + (bound.length > 2 ? ` 等 ${bound.length} 个` : "");
        const r = await confirmDialog({ title: "解绑平台账号", message: `确认解除窗口「${asStr(p.name, "Profile")}」与平台账号「${label}」的绑定？\n账号本身不会删除，可随时重新绑定。`, okText: "解绑", danger: false });
        if (!r.ok) return;
        bound.forEach((a) => { a.profileId = ""; });
        A.saveExtras(); toast("已解绑平台账号"); renderWindowsTable();
      } else if (act === "cookies") await openCookiesModal(id);
      else if (act === "cdp") showAutoModal(id);
      else if (act === "move-folder") {
        // Running windows too: only {folder} is sent, which the engine accepts while it runs.
        openActionModal("移动窗口到项目", `<div class="field"><label>目标项目</label><input id="ma-mv-f" class="input" list="folder-datalist" value="${esc(asStr(p.folder).trim() || defaultFolderName())}" /></div>`, async () => {
          const f = $("#ma-mv-f").value.trim() || defaultFolderName();
          try {
            await A.patchProfileQuick(id, { folder: f });
            closeMask("#modal-action"); toast(`已移到项目「${f}」`); await refreshAll(true);
          } catch (err) { toast("移动失败: " + err.message, "err"); }
        });
      } else if (act === "delete") await deleteProfiles([id]);
      else if (act === "restore") await restoreRecycleItems([id]);
      else if (act === "purge") await purgeRecycleItems([id]);
    });

    // Dedicated Edit Proxy Drawer Interactions (debounced smart input + Fail-Closed save + race guards)
    let epSmartTimer = null;
    let epLastSmartSig = "";
    let epLastSmartErr = "";
    // clearOnOk: as in the editor (applySmartEditorProxy), a parsed paste leaves no password in the box.
    const applySmartEditProxy = (showErrorToast = false, clearOnOk = false) => {
      const raw = $("#ep-smart-input").value.trim();
      const hint = $("#ep-smart-hint");
      if (!raw) {
        epLastSmartSig = "";
        epLastSmartErr = "";
        if (hint) { hint.textContent = ""; hint.classList.add("hidden"); }
        return;
      }
      const det = A.parseProxyStringDetailed(raw);
      if (!det.ok) {
        if (hint) { hint.textContent = det.error; hint.classList.remove("hidden"); }
        if (showErrorToast && det.error !== epLastSmartErr) {
          epLastSmartErr = det.error;
          toast("智能识别失败：" + det.error, "err");
        }
        return;
      }
      epLastSmartErr = "";
      if (hint) { hint.textContent = ""; hint.classList.add("hidden"); }
      const parsed = det.value;
      const sig = `${parsed.scheme}|${parsed.host}|${parsed.port}|${parsed.username}|${parsed.password}|${parsed.refreshUrl}`;
      clearFieldError($("#ep-host"));
      $("#ep-scheme").value = parsed.scheme;
      $("#ep-host").value = parsed.host;
      $("#ep-port").value = parsed.port;
      $("#ep-user").value = parsed.username;
      $("#ep-pass").value = parsed.password;
      if (parsed.refreshUrl) setRefreshFieldValue($("#ep-refresh-url"), parsed.refreshUrl);
      if (clearOnOk) $("#ep-smart-input").value = "";
      state.epIpVer = parsed.ipVersion || "ipv4";
      syncEditProxyUi(state.profiles.find((x) => x.id === $("#ep-profile-id").value));
      if (sig !== epLastSmartSig) {
        epLastSmartSig = sig;
        toast(`智能识别：${parsed.scheme.toUpperCase()} ${parsed.host}:${parsed.port}`);
      }
    };
    // A paste fires paste, then input (insertFromPaste): the input keeps the paste handling.
    $("#ep-smart-input").addEventListener("input", (e) => {
      clearTimeout(epSmartTimer);
      const pasted = e.inputType === "insertFromPaste";
      epSmartTimer = setTimeout(() => applySmartEditProxy(pasted, pasted), pasted ? 20 : 350);
    });
    $("#ep-smart-input").addEventListener("paste", () => {
      clearTimeout(epSmartTimer);
      epSmartTimer = setTimeout(() => applySmartEditProxy(true, true), 20);
    });
    $("#ep-smart-input").addEventListener("change", () => {
      clearTimeout(epSmartTimer);
      applySmartEditProxy(true, true);
    });
    $("#ep-ipver-group").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-ipver]");
      if (!btn) return;
      state.epIpVer = btn.dataset.ipver;
      syncEditProxyUi(state.profiles.find((x) => x.id === $("#ep-profile-id").value));
    });
    const invalidateStaleEpGeo = () => {
      if (!state.epLastGeoKey) return;
      const curKey = proxySig({
        scheme: $("#ep-scheme").value,
        host: $("#ep-host").value,
        port: $("#ep-port").value,
        username: $("#ep-user").value,
        password: $("#ep-pass").value,
      });
      if (curKey !== state.epLastGeoKey) {
        state.epLastGeo = null;
        state.epLastGeoKey = "";
        state.epSyncGeoFlag = false;
        $("#btn-ep-sync-geo")?.classList.add("hidden");
      }
    };
    ["#ep-scheme", "#ep-host", "#ep-port", "#ep-tunnel", "#ep-user", "#ep-pass"].forEach((s) => {
      $(s).addEventListener("input", () => {
        invalidateStaleEpGeo();
        syncEditProxyUi(state.profiles.find((x) => x.id === $("#ep-profile-id").value));
      });
      $(s).addEventListener("change", () => {
        // 直连 empties a shown URL (the user's own clearing); an already empty field stays untouched.
        if (s === "#ep-scheme" && $("#ep-scheme").value === "none" && $("#ep-refresh-url").value) setRefreshFieldValue($("#ep-refresh-url"), "");
        invalidateStaleEpGeo();
        syncEditProxyUi(state.profiles.find((x) => x.id === $("#ep-profile-id").value));
      });
    });
    $("#btn-ep-toggle-pass").onclick = (e) => {
      const inp = $("#ep-pass");
      inp.type = inp.type === "password" ? "text" : "password";
      e.currentTarget.setAttribute("aria-pressed", String(inp.type === "text"));
    };
    $("#btn-ep-do-refresh").onclick = async () => {
      let url = $("#ep-refresh-url").value.trim();
      const pid = $("#ep-profile-id").value;
      if (!url && A.secretPending("pmeta", pid, "refreshUrl")) {
        if (!(await refreshSecretReady("pmeta", pid, "复制刷新链接"))) return;
        url = asStr(safeGet(A.getExtras().proxyMeta, pid, {})?.refreshUrl).trim();
        refillRefreshFields();
      }
      if (!url) return toast("请先填写动态代理刷新 URL", "warn");
      if (await copyText(url, "刷新链接", { quiet: true })) toast("已复制刷新链接：在浏览器中打开以更换 IP，然后点「点击检测代理 IP」查看新出口");
    };
    // Typing, cutting or pasting in a window's refresh-URL field is an edit (refreshFieldEdited): an
    // emptied field then removes the saved URL on save.
    ["#ep-refresh-url", "#f-px-refresh-url"].forEach((s) => {
      $(s)?.addEventListener("input", (e) => refreshFieldsEdited.add(e.currentTarget));
    });
    // Eye buttons of the (masked) refresh-URL fields.
    [["#btn-ep-toggle-refresh", "#ep-refresh-url"], ["#btn-f-px-toggle-refresh", "#f-px-refresh-url"], ["#btn-qp-toggle-refresh", "#qp-proxy-refresh"]].forEach(([b, f]) => {
      const btn = $(b);
      if (!btn) return;
      btn.onclick = (e) => {
        const inp = $(f);
        if (!inp) return;
        inp.type = inp.type === "password" ? "text" : "password";
        e.currentTarget.setAttribute("aria-pressed", String(inp.type === "text"));
      };
    });
    $("#btn-ep-test").onclick = (e) => withBusy(e.currentTarget, runEpTest);
    // 刷新代理 IP (proxyRefresh engines): its busy state belongs to the window (syncEpRotateBtn), so a
    // refresh started from a menu shows here too and a press meanwhile does nothing.
    $("#btn-ep-rotate").onclick = (e) => {
      // Also not while 点击检测代理 IP runs: both write the result line and the detected exit.
      if (isBtnBusy(e.currentTarget) || isBtnBusy($("#btn-ep-test"))) return;
      rotateProxyFromDrawer();
    };
    const runEpTest = async () => {
      const targetId = $("#ep-profile-id").value;
      const v = validateProxyFields($("#ep-scheme").value, $("#ep-host").value, $("#ep-port").value);
      if (!v.ok) {
        $("#ep-test-out").innerHTML = testResultHtml(false, v.error);
        markProxyFieldError(v, { scheme: "ep-scheme", host: "ep-host", port: "ep-port" });
        return toast(v.error, "err");
      }
      const seq = ++state.epTestSeq;
      const testPx = {
        scheme: v.scheme, host: v.host, port: v.port,
        username: $("#ep-user").value, password: $("#ep-pass").value,
      };
      const testKey = proxySig(testPx);
      $("#ep-test-out").textContent = "纯 Rust 握手与出口 GeoIP 探测中...";
      $("#btn-ep-sync-geo").classList.add("hidden");
      state.epLastGeo = null;
      state.epLastGeoKey = "";
      state.epSyncGeoFlag = false;
      try {
        const res = await A.testProxy({ ...testPx, checkGeoip: true });
        if (seq !== state.epTestSeq || $("#ep-profile-id").value !== targetId || !$("#drawer-edit-proxy").classList.contains("open")) return;
        if (res.ok && res.geo) {
          state.epLastGeo = res.geo;
          state.epLastGeoKey = testKey;
          $("#btn-ep-sync-geo").classList.remove("hidden");
          $("#ep-test-out").innerHTML = `<span class="test-ok">连接成功</span> · 出口 IP: <strong>${esc(asStr(res.geo.ip))}</strong> | ${esc(asStr(res.geo.countryCode))}/${esc(asStr(res.geo.city))} | ${esc(asStr(res.geo.timezone))} | <span class="lat-ok">${esc(asStr(res.geo.latencyMs))}ms</span>`;
        } else {
          $("#ep-test-out").innerHTML = res.ok
            ? testResultHtml(true, "已连通 · 未获取到出口地区（GeoIP 不可达）")
            : testResultHtml(false, proxyFailText(proxyTestErrText(res)));
        }
      } catch (e) {
        if (seq !== state.epTestSeq || $("#ep-profile-id").value !== targetId) return;
        $("#ep-test-out").innerHTML = testResultHtml(false, proxyFailText(proxyErrReason(e?.message)));
      }
    };
    $("#btn-ep-sync-geo").onclick = () => {
      if (!state.epLastGeo) return;
      state.epSyncGeoFlag = true;
      toast(`已标记同步出口时区 (${state.epLastGeo.timezone}) / 语言 / WebRTC，点「保存」生效`);
    };
    $("#btn-ep-pick-pool").onclick = () => {
      const id = $("#ep-profile-id").value;
      closeMask("#drawer-edit-proxy");
      if (id) openPickPoolProxyModal([id]);
    };
    $("#btn-ep-save").onclick = async () => {
      if (state.savingEditProxy) return;
      const id = $("#ep-profile-id").value;
      if (!id) return;
      const v = validateProxyFields($("#ep-scheme").value, $("#ep-host").value, $("#ep-port").value);
      if (!v.ok) {
        toast(v.error, "err");
        markProxyFieldError(v, { scheme: "ep-scheme", host: "ep-host", port: "ep-port" });
        if (v.field === "host") $("#ep-host")?.focus();
        else if (v.field === "port") $("#ep-port")?.focus();
        return;
      }
      const proxy = v.scheme === "none"
        ? { scheme: "none", host: "", port: 0, username: "", password: "", useLocalTunnel: true, webrtcSocks5Udp: true, quicSocks5Udp: true }
        : { scheme: v.scheme, host: v.host, port: v.port, username: $("#ep-user").value, password: $("#ep-pass").value, useLocalTunnel: $("#ep-tunnel").checked, webrtcSocks5Udp: $("#ep-udp").checked, quicSocks5Udp: $("#ep-quic").checked };
      const existingProf = state.profiles.find((x) => x.id === id);
      const prevPxSig = proxySig(existingProf?.proxy);
      const nextPxSig = proxySig(proxy);
      const proxyChanged = prevPxSig !== nextPxSig;
      // Read now: a drawer closed while the save is in flight empties its refresh-URL field.
      const refUrlTyped = $("#ep-refresh-url").value.trim();
      // Empty and never edited in this drawer: the saved URL (if any) is kept, not cleared.
      const refUrlKeep = !refUrlTyped && !refreshFieldEdited($("#ep-refresh-url"));
      // Only a URL changed in this drawer is checked (see the window editor's check): a saved one
      // left as it is never blocks a port / host change.
      const refChanged = refreshFieldEdited($("#ep-refresh-url")) || refUrlTyped !== asStr(safeGet(A.getExtras().proxyMeta, id, {})?.refreshUrl).trim();
      if (v.scheme !== "none" && refChanged) {
        const refBad = refreshUrlProblem(refUrlTyped);
        if (refBad) return rejectRefreshField($("#ep-refresh-url"), refBad);
      }

      state.savingEditProxy = true;
      const epBtn = $("#btn-ep-save");
      setBtnBusy(epBtn, true); // keeps its focus when a save fails (re-entry: state.savingEditProxy)
      let staleReset = false;
      try {
        const patch = { proxy };
        if (state.epSyncGeoFlag && state.epLastGeo && state.epLastGeoKey === nextPxSig) {
          const full = await A.getProfile(id);
          const g = state.epLastGeo;
          patch.spoofing = {
            ...(full.spoofing || {}),
            timezone: { mode: "manual", value: g.timezone },
            geolocation: { mode: "manual", latitude: g.latitude, longitude: g.longitude, accuracy: 120 },
            webrtc: { mode: "manual", publicIp: g.ip },
            language: g.language || "en-US",
            languages: g.languages || "",
          };
        } else if (proxyExitSig(existingProf?.proxy) !== proxyExitSig(proxy)) {
          // A new exit without 同步出口 Geo: drop what the old exit set (U2), compared before the
          // old geo cache is cleared below.
          const full = await A.getProfile(id);
          const sp = resetProxyDerivedSpoofing(full?.spoofing, getProfileGeo(existingProf || full));
          if (sp) { patch.spoofing = sp; staleReset = true; }
        }
        await A.patchProfileQuick(id, patch);
        const ex = A.getExtras();
        ex.proxyMeta = ex.proxyMeta || Object.create(null);
        if (v.scheme === "none") {
          A.cacheProxyGeo(id, null);
          safeDel(state.proxyLatency, id);
          safeDel(ex.proxyMeta, id);
        } else {
          if (state.epLastGeo && state.epLastGeoKey === nextPxSig) {
            A.cacheProxyGeo(id, state.epLastGeo);
          } else if (proxyChanged) {
            A.cacheProxyGeo(id, null);
            safeDel(state.proxyLatency, id);
          }
          const ipVer = v.host.includes(":") ? "ipv6" : (state.epIpVer || "ipv4");
          // (Left empty while the saved one is not loaded yet, it is kept: filled in from the vault.)
          // An untouched empty field keeps what the record holds now (read after the awaits above).
          const refUrl = refUrlKeep ? asStr(safeGet(ex.proxyMeta, id, {})?.refreshUrl) : refUrlTyped;
          safeSet(ex.proxyMeta, id, { ipVersion: ipVer, refreshUrl: refUrl });
        }
        A.saveExtras();
        flashProfile(id);
        if ($("#ep-profile-id").value === id) closeMask("#drawer-edit-proxy");
        toast(staleReset ? `代理 IP 配置已保存；${STALE_GEO_NOTE}` : "代理 IP 配置已保存");
        await refreshAll(true);
      } catch (e) {
        toast("保存失败: " + e.message, "err");
      } finally {
        state.savingEditProxy = false;
        setBtnBusy(epBtn, false);
        const curProf = state.profiles.find((x) => x.id === $("#ep-profile-id").value);
        if (epBtn) epBtn.disabled = Boolean(curProf?.status?.state === "Running");
      }
    };

    // Quick Note & Quick Tag Popovers
    // Saves in flight (a double-click on 保存, Ctrl+Enter twice): the same text is saved once; the
    // button is busy meanwhile. Saves of one window run in order (A.patchProfileQuick).
    let noteSaving = 0;
    const noteSaveBtn = $("#btn-pop-note-save");
    const savePopNote = async () => {
      const id = state.popNoteId;
      if (!id) return;
      const notes = $("#pop-note-input").value;
      if (noteSaving && notes === state.popNoteOrig) return;
      const prevOrig = state.popNoteOrig;
      state.popNoteOrig = notes; // an outside click right after this does not save twice
      noteSaving++;
      setBtnBusy(noteSaveBtn, true);
      try {
        await A.patchProfileQuick(id, { notes });
        safeDel(state.popNoteDrafts, id);
        if (state.popNoteId === id && $("#pop-note").classList.contains("open")) closeAllMenus();
        toast("备注已保存"); await refreshAll(true);
      } catch (e) {
        if (state.popNoteId === id && $("#pop-note").classList.contains("open")) {
          // Still editing: the text is unsaved again, so the next dismissal retries the save.
          if (state.popNoteOrig === notes) state.popNoteOrig = prevOrig;
          toast("保存失败: " + e.message, "err");
        } else {
          // Dismissed (outside click, scroll …) while saving: never lose the typed text. Keep it as a
          // draft that reopening this window's note restores.
          safeSet(state.popNoteDrafts, id, notes);
          toast(`备注保存失败: ${e.message}（已保留草稿，重新打开备注可继续编辑）`, "err");
        }
      } finally {
        noteSaving--;
        if (!noteSaving) setBtnBusy(noteSaveBtn, false);
      }
    };
    $("#btn-pop-note-save").onclick = () => { if (!isBtnBusy(noteSaveBtn)) savePopNote(); };
    $("#btn-pop-note-cancel").onclick = () => closeAllMenus({ discardNote: true });
    $("#pop-note-input").addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") savePopNote(); });

    $("#pop-tag").addEventListener("click", async (e) => {
      const t = e.target.closest("[data-toggle-tag]");
      if (t && state.popTagId) return await toggleTagOnProfile(state.popTagId, t.dataset.toggleTag);
      const sw = e.target.closest("[data-pick-color]");
      if (sw) {
        state.popTagColor = safeCssColor(sw.dataset.pickColor, DEFAULT_TAG_COLOR);
        $$("#pop-tag-colors .swatch").forEach((x) => { x.classList.toggle("active", x === sw); x.setAttribute("aria-pressed", String(x === sw)); });
      }
    });
    const addPopTag = async () => {
      const name = $("#pop-tag-input").value.trim();
      if (!name || !state.popTagId) return;
      const ex = A.getExtras();
      ex.tagColors = ex.tagColors || Object.create(null);
      safeSet(ex.tagColors, name, safeCssColor(state.popTagColor, DEFAULT_TAG_COLOR));
      A.saveExtras();
      $("#pop-tag-input").value = "";
      await addTagToProfile(state.popTagId, name);
    };
    $("#btn-pop-tag-add").onclick = addPopTag;
    $("#pop-tag-input").addEventListener("keydown", (e) => { if (e.key === "Enter") addPopTag(); });

    // Bottom Floating Batch Action Bar (report actual success/failure counts!)
    $("#btn-batch-clear").onclick = () => { state.selected.clear(); renderWindowsTable(); };
    // One batch run at a time: a double-click (or a click on another batch button meanwhile) does not
    // start a second run; the bar shows aria-busy on the running button until it settles.
    $("#batch-bar").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-batch]");
      if (!btn || btn.disabled) return;
      const ids = Array.from(state.selected);
      if (!ids.length) return;
      if (state.batchBusy) return;
      state.batchBusy = true;
      btn.setAttribute("aria-busy", "true");
      $("#batch-bar").classList.add("is-busy");
      // Where the selection started on this page: the keyboard's place if the bar goes away.
      const pageIdx = state.pageIds.findIndex((x) => state.selected.has(x));
      try {
        await runBatchAction(btn.dataset.batch, ids);
      } finally {
        state.batchBusy = false;
        btn.removeAttribute("aria-busy");
        $("#batch-bar").classList.remove("is-busy");
        focusRowAfterBatchBar(pageIdx);
      }
    });
    // The bar closed under the focus (e.g. 删除 emptied the selection): focus goes to the row now at
    // the selection's place (the nearest remaining one), not to <body>. Nothing moves while a
    // dialog / menu is up or the focus is already somewhere else.
    function focusRowAfterBatchBar(pageIdx) {
      const bar = $("#batch-bar");
      const ae = document.activeElement;
      const lost = !ae || ae === document.body || (bar.contains(ae) && !bar.classList.contains("open"));
      if (!lost || topOpenMask() || $(".rx-menu.open, .popover.open")) return;
      const rows = $$("#profiles-tbody tr[data-row-id]");
      if (!rows.length) return;
      const tr = rows[Math.max(0, Math.min(rows.length - 1, pageIdx))];
      state.focusRowId = tr.dataset.rowId;
      syncRowSelectedClasses();
      try { tr.focus({ preventScroll: true }); } catch {}
    }

    // Pagination + Direct Jump Input (supports both Enter and change!)
    const applyPageJump = () => {
      const maxP = Math.max(1, Math.ceil(getFilteredRows().length / state.pageSize));
      const target = Math.max(1, Math.min(maxP, Math.round(Number($("#pg-jump").value) || 1)));
      state.page = target;
      renderWindowsTable();
    };
    // Rows per page (Roxy 5/10/20/50/100/500), persisted in extras.pageSize (adapter sanitises it).
    $("#pg-size").onchange = (e) => {
      const n = Number(e.target.value);
      state.pageSize = PAGE_SIZE_OPTIONS.includes(n) ? n : 20;
      const ex = A.getExtras();
      ex.pageSize = state.pageSize;
      A.saveExtras();
      state.page = 1;
      renderWindowsTable();
    };
    $("#pg-prev").onclick = () => { if (state.page > 1) { state.page--; renderWindowsTable(); } };
    $("#pg-next").onclick = () => {
      const maxP = Math.max(1, Math.ceil(getFilteredRows().length / state.pageSize));
      if (state.page < maxP) { state.page++; renderWindowsTable(); }
    };
    $("#pg-jump").addEventListener("keydown", (e) => { if (e.key === "Enter") applyPageJump(); });
    $("#pg-jump").addEventListener("change", applyPageJump);
    $("#pg-numbers").addEventListener("click", (e) => { const b = e.target.closest("[data-pg]"); if (b) { state.page = Number(b.dataset.pg); renderWindowsTable(); } });

    // Dual-pane full editor (Bidirectional sync between native <select> and Roxy segmented radio buttons!)
    bindSpoofPickerEvents();

    const handleOsChanged = () => {
      const os = $("#f-os").value;
      const bp = $("#f-browser-product").value;
      if (bp === "safari" && os !== "macos") $("#f-browser-product").value = "chrome";
      else if (bp === "firefox" && os === "android") $("#f-browser-product").value = "chrome";
      syncKernelSelectionForBrowser();
      syncEditorSegRadios();
      regenerateEditingFp().catch(fpSyncFailed);
    };
    const fpSyncFailed = (e) => editorFailToast("指纹同步失败", e);
    const handleBrowserChanged = () => {
      const bp = $("#f-browser-product").value;
      if (bp === "safari") $("#f-os").value = "macos";
      else if (bp === "firefox" && $("#f-os").value === "android") $("#f-os").value = "windows";
      syncKernelSelectionForBrowser();
      syncEditorSegRadios();
      regenerateEditingFp().catch(fpSyncFailed);
    };

    $("#f-os").onchange = handleOsChanged;
    $("#f-timezone").addEventListener("change", () => { syncTimezonePickerLabel(); hintEditorTimezone(); renderFingerprintOverview(); });
    $("#f-timezone").addEventListener("blur", hintEditorTimezone);
    $("#f-browser-product").onchange = handleBrowserChanged;
    // Dirty only while the UA really differs from the one the editor wrote (D2): an untouched or
    // restored UA follows the OS / browser on the next regenerate; a real edit is kept (P0-4b).
    $("#f-ua").addEventListener("input", () => { state.editingUaDirty = $("#f-ua").value.trim() !== state.edUaBase; });
    $("#f-webrtc-mode").addEventListener("change", syncWebrtcIpField);
    $("#f-browser-radios").addEventListener("click", (e) => {
      const b = e.target.closest("[data-bp]"); if (!b) return;
      $("#f-browser-product").value = b.dataset.bp;
      handleBrowserChanged();
    });
    $("#f-os-radios").addEventListener("click", (e) => {
      const b = e.target.closest("[data-os]"); if (!b) return;
      $("#f-os").value = b.dataset.os;
      handleOsChanged();
    });

    $("#btn-reroll-fp").onclick = () => regenerateEditingFp(false, { forceOverwriteUa: true }).catch((e) => editorFailToast("抽样失败", e));
    $("#btn-save-profile").onclick = saveEditorProfile;
    const invalidateStaleEdGeo = () => {
      if (!state.lastProxyGeoKey) return;
      const curKey = proxySig({
        scheme: $("#f-px-scheme").value,
        host: $("#f-px-host").value,
        port: $("#f-px-port").value,
        username: $("#f-px-user").value,
        password: $("#f-px-pass").value,
      });
      if (curKey !== state.lastProxyGeoKey) {
        state.lastProxyGeo = null;
        state.lastProxyGeoKey = "";
        $("#btn-sync-geoip")?.classList.add("hidden");
      }
    };
    $("#drawer-editor").addEventListener("input", () => { invalidateStaleEdGeo(); updateFirefoxProxyWarning(); renderFingerprintOverview(); });
    $("#drawer-editor").addEventListener("change", (e) => {
      // 直连 empties a shown URL (the user's own clearing); an already empty field stays untouched.
      if (e.target === $("#f-px-scheme") && $("#f-px-scheme").value === "none" && $("#f-px-refresh-url").value) setRefreshFieldValue($("#f-px-refresh-url"), "");
      invalidateStaleEdGeo();
      updateFirefoxProxyWarning();
      renderFingerprintOverview();
    });

    let edSmartTimer = null;
    let edLastSmartErr = "";
    // clearOnOk (a paste, or leaving the box): once the string is parsed into the fields below, the
    // box is emptied, so the password it holds is not left there in plain text (the 密码 field is
    // masked). While typing (debounced) the box is kept: the string may not be finished yet.
    const applySmartEditorProxy = (showErrorToast = false, clearOnOk = false) => {
      const raw = $("#f-px-smart").value.trim();
      const hint = $("#f-px-smart-hint");
      if (!raw) {
        edLastSmartErr = "";
        if (hint) { hint.textContent = ""; hint.classList.add("hidden"); }
        return;
      }
      const det = A.parseProxyStringDetailed(raw);
      if (!det.ok) {
        if (hint) { hint.textContent = det.error; hint.classList.remove("hidden"); }
        if (showErrorToast && det.error !== edLastSmartErr) {
          edLastSmartErr = det.error;
          toast("智能识别失败：" + det.error, "err");
        }
        return;
      }
      edLastSmartErr = "";
      if (hint) { hint.textContent = ""; hint.classList.add("hidden"); }
      const parsed = det.value;
      clearFieldError($("#f-px-host"));
      $("#f-px-scheme").value = parsed.scheme; $("#f-px-host").value = parsed.host; $("#f-px-port").value = parsed.port;
      $("#f-px-user").value = parsed.username; $("#f-px-pass").value = parsed.password;
      if (parsed.refreshUrl) setRefreshFieldValue($("#f-px-refresh-url"), parsed.refreshUrl);
      if (clearOnOk) $("#f-px-smart").value = "";
      updateFirefoxProxyWarning(); renderFingerprintOverview();
    };
    // A paste fires paste, then input (insertFromPaste): the input keeps the paste handling.
    $("#f-px-smart").addEventListener("input", (e) => {
      clearTimeout(edSmartTimer);
      const pasted = e.inputType === "insertFromPaste";
      edSmartTimer = setTimeout(() => applySmartEditorProxy(pasted, pasted), pasted ? 20 : 350);
    });
    $("#f-px-smart").addEventListener("paste", () => {
      clearTimeout(edSmartTimer);
      edSmartTimer = setTimeout(() => applySmartEditorProxy(true, true), 20);
    });
    $("#f-px-smart").addEventListener("change", () => {
      clearTimeout(edSmartTimer);
      applySmartEditorProxy(true, true);
    });
    $("#f-px-pool-pick").onchange = async (e) => {
      const sel = e.target;
      const pickId = sel.value;
      const openSeq = state.editorOpenSeq;
      if (!(await poolSecretReady(pickId, "选用", true))) {
        if (sel.value === pickId) sel.value = "";
        return;
      }
      if (openSeq !== state.editorOpenSeq || sel.value !== pickId) return;
      const px = (A.getExtras().proxyPool || []).find((x) => x.id === pickId);
      if (!px) return;
      clearFieldError($("#f-px-host"));
      $("#f-px-scheme").value = px.scheme; $("#f-px-host").value = px.host; $("#f-px-port").value = px.port;
      $("#f-px-user").value = px.username || ""; $("#f-px-pass").value = px.password || "";
      setRefreshFieldValue($("#f-px-refresh-url"), px.refreshUrl || ""); // the picked proxy's own URL (or none)
      updateFirefoxProxyWarning(); renderFingerprintOverview();
    };
    $("#btn-test-proxy").onclick = (e) => withBusy(e.currentTarget, runEditorProxyTest);
    const runEditorProxyTest = async () => {
      const v = validateProxyFields($("#f-px-scheme").value, $("#f-px-host").value, $("#f-px-port").value);
      if (!v.ok) {
        $("#proxy-test-res").innerHTML = testResultHtml(false, v.error);
        markProxyFieldError(v, { scheme: "f-px-scheme", host: "f-px-host", port: "f-px-port" });
        return toast(v.error, "err");
      }
      const seq = ++state.edTestSeq;
      const openSeq = state.editorOpenSeq;
      const testPx = {
        scheme: v.scheme, host: v.host, port: v.port,
        username: $("#f-px-user").value, password: $("#f-px-pass").value,
      };
      const testKey = proxySig(testPx);
      $("#proxy-test-res").textContent = "纯 Rust 握手与出口 GeoIP 探测中...";
      $("#btn-sync-geoip").classList.add("hidden");
      state.lastProxyGeo = null;
      state.lastProxyGeoKey = "";
      try {
        const res = await A.testProxy({ ...testPx, checkGeoip: true });
        if (seq !== state.edTestSeq || openSeq !== state.editorOpenSeq || !$("#drawer-editor").classList.contains("open")) return;
        if (res.ok && res.geo) {
          state.lastProxyGeo = res.geo;
          state.lastProxyGeoKey = testKey;
          $("#btn-sync-geoip").classList.remove("hidden");
          $("#proxy-test-res").innerHTML = testResultHtml(true, `出口 IP: ${asStr(res.geo.ip)} | ${asStr(res.geo.country)} ${asStr(res.geo.city)} | 时区: ${asStr(res.geo.timezone)} | 延迟: ${asStr(res.geo.latencyMs)}ms`);
        } else {
          $("#proxy-test-res").innerHTML = res.ok
            ? testResultHtml(true, "已连通 · 未获取到出口地区（GeoIP 不可达）")
            : testResultHtml(false, proxyFailText(proxyTestErrText(res)));
        }
      } catch (e) {
        if (seq !== state.edTestSeq || openSeq !== state.editorOpenSeq) return;
        $("#proxy-test-res").innerHTML = testResultHtml(false, proxyFailText(proxyErrReason(e?.message)));
      }
    };
    $("#btn-sync-geoip").onclick = applyEditorProxyGeoSync;

    // Inspector Drawer (prevent zombie reopen + pass explicit copy labels!)
    $("#btn-insp-edit").onclick = () => { const tid = state.inspId; closeMask("#drawer-inspector"); if (tid) openEditor(tid); };
    $("#btn-insp-launch").onclick = async () => {
      const targetId = state.inspId;
      if (!targetId) return;
      const p = state.profiles.find((x) => x.id === targetId);
      if (p?.status?.state === "Running") await stopProf(targetId); else await startProf(targetId);
      if ($("#drawer-inspector").classList.contains("open") && state.inspId === targetId) {
        await openInspector(targetId);
      }
    };
    $("#insp-body").addEventListener("click", (e) => {
      if (e.target.closest("#btn-insp-edit-px") && state.inspId) { const tid = state.inspId; closeMask("#drawer-inspector"); return openEditProxyDrawer(tid); }
      // The password is looked up by account id at click time (never stored in the DOM).
      const pw = e.target.closest("[data-insp-copy-pw]");
      if (pw) return copyAccountPassword(() => inspAccount(pw.dataset.inspCopyPw), pw.dataset.inspLabel || "密码");
      const c = e.target.closest("[data-insp-copy]"); if (c) return copyText(c.dataset.inspCopy, c.dataset.inspLabel || "内容");
      const t = e.target.closest("[data-insp-copy-totp]");
      if (t) {
        const code = t.textContent.replace(/\s+/g, "");
        if (!/^\d{6,8}$/.test(code)) return toast("2FA 密钥无效，无法复制验证码", "err");
        copyText(code, "2FA 验证码");
      }
    });

    // Subviews bindings + Enter key support on #modal-action
    // One submit at a time (double-click, Enter + click): the button is busy (setBtnBusy, it keeps
    // keyboard focus) until the submit settles.
    $("#btn-ma-confirm").onclick = async (e) => {
      const btn = e.currentTarget;
      const submit = state.actionModalSubmit;
      if (!submit || state.actionModalBusy || btn.disabled) return;
      state.actionModalBusy = true;
      setBtnBusy(btn, true);
      try { await submit(); } finally {
        state.actionModalBusy = false;
        setBtnBusy(btn, false);
      }
    };
    $("#modal-action").addEventListener("keydown", (e) => {
      if (e.isComposing || e.key !== "Enter" || e.shiftKey || e.altKey) return;
      // Enter in a one-line field, or Ctrl/⌘+Enter in a text area (batch 备注, like the quick note).
      const inField = e.target.tagName === "INPUT" && !(e.ctrlKey || e.metaKey);
      const inArea = e.target.tagName === "TEXTAREA" && (e.ctrlKey || e.metaKey);
      if (!inField && !inArea) return;
      e.preventDefault();
      if (state.actionModalEnter === false) return; // irreversible: only a click on the button confirms
      $("#btn-ma-confirm").click();
    });
    $("#btn-add-project").onclick = () => openActionModal("新建项目", `<div class="field"><label>项目名称</label><input id="ma-pn" class="input" /></div>`, () => {
      const n = $("#ma-pn").value.trim(); if (!n) return;
      const ex = A.getExtras(); if (!ex.customFolders.includes(n)) ex.customFolders.push(n); A.saveExtras();
      closeMask("#modal-action"); refreshAll(true); toast(`已新建项目「${n}」`);
    });
    $("#projects-grid").addEventListener("click", (e) => {
      const f = e.target.closest("[data-act='filter-proj']");
      if (f) {
        $("#flt-folder").value = f.dataset.val;
        resetToAllWindowsTab();
        switchNav("windows"); renderShellStatus(); renderWindowsTable();
        return;
      }
      const d = e.target.closest("[data-del-proj]");
      if (d) { A.getExtras().customFolders = A.getExtras().customFolders.filter((x) => x !== d.dataset.delProj); A.saveExtras(); refreshAll(true); }
    });

    $("#btn-px-import-open").onclick = () => openActionModal("批量添加代理 IP", `
      <div class="field"><label>每行一条（支持 host:port:user:pass[刷新URL]{备注} 或 socks5://...）</label><textarea id="ma-px-raw" class="input mono" rows="6"></textarea></div>
    `, () => {
      const lines = $("#ma-px-raw").value.split("\n").map((l) => l.trim()).filter(Boolean);
      const parsed = [];
      let badCnt = 0;
      let firstErr = "";
      for (const l of lines) {
        const det = A.parseProxyStringDetailed(l);
        // A [刷新 URL] the engine would refuse makes the line invalid, as in the other forms.
        const refBad = det.ok ? refreshUrlProblem(det.value.refreshUrl) : "";
        if (det.ok && !refBad) parsed.push(det.value);
        else { badCnt++; if (!firstErr) firstErr = refBad || det.error; }
      }
      if (!parsed.length) return toast(firstErr || "未识别到有效代理行", "err");
      const ex = A.getExtras();
      parsed.forEach((px) => ex.proxyPool.unshift({
        id: "px-" + Math.random().toString(36).slice(2, 8),
        ...px, region: "", ip: "", latency: 0, checked: false, ok: null, notes: px.note || "",
      }));
      A.saveExtras(); closeMask("#modal-action"); renderProxiesView();
      toast(badCnt ? `已导入 ${parsed.length} 条代理，忽略 ${badCnt} 条无效行（${firstErr}）` : `已导入 ${parsed.length} 条代理`, badCnt ? "warn" : "ok");
    });
    $("#btn-px-retest-all").onclick = async () => {
      if (state.retestingProxyPool) return toast("代理池正在批量检测中...", "warn");
      const pool = A.getExtras().proxyPool || [];
      state.retestingProxyPool = true;
      const btn = $("#btn-px-retest-all");
      if (btn) btn.disabled = true;
      try {
        if (pool.length) {
          toast(`正在并发检测代理池中的 ${pool.length} 条代理...`);
          await runBoundedPool(pool, 4, (px) => testPoolProxy(px, true));
          A.saveExtras();
        }
        await testAllProxies();
        renderProxiesView();
      } finally {
        state.retestingProxyPool = false;
        if (btn) btn.disabled = false;
      }
    };
    $("#proxies-tbody").addEventListener("click", async (e) => {
      const ex = A.getExtras();
      const t = e.target.closest("[data-px-test]");
      if (t) {
        const px = ex.proxyPool.find((x) => x.id === t.dataset.pxTest);
        if (px) await testPoolProxy(px);
        return;
      }
      const rt = e.target.closest("[data-px-rotate]");
      if (rt) {
        if (!isBtnBusy(rt)) await rotatePoolProxy(rt.dataset.pxRotate);
        return;
      }
      const prt = e.target.closest("[data-px-prof-rotate]");
      if (prt) {
        if (!isBtnBusy(prt)) await rotateProxyForProfile(prt.dataset.pxProfRotate);
        return;
      }
      const c = e.target.closest("[data-px-copy]");
      if (c) {
        // Never a connection string silently missing its password (vault not loaded).
        if (!(await poolSecretReady(c.dataset.pxCopy, "复制"))) return;
        const px = (A.getExtras().proxyPool || []).find((x) => x.id === c.dataset.pxCopy);
        if (px) {
          const fmt = A.formatProxyString(px);
          if (fmt) copyText(fmt, "代理连接串");
          else toast("代理配置不完整，无法复制", "warn");
        }
        return;
      }
      const d = e.target.closest("[data-px-del]");
      if (d) {
        // The saved credentials are gone once deleted, so ask first (themed confirm, not a T1 native one).
        const px = ex.proxyPool.find((x) => x.id === d.dataset.pxDel);
        if (!px) return;
        const h = A.stripHostBrackets(asStr(px.host));
        const addr = `${h.includes(":") ? `[${h}]` : h}:${asStr(px.port)}`;
        const user = asStr(px.username);
        const r = await confirmDialog({ title: "删除代理", message: `确认从代理池删除 ${addr}${user ? `（用户名 ${user}）` : ""}？已保存的账号和密码会一并删除，无法恢复。`, okText: "删除", danger: true, enterConfirms: false });
        if (!r.ok) return;
        const cur = A.getExtras();
        cur.proxyPool = (cur.proxyPool || []).filter((x) => x.id !== px.id);
        A.saveExtras(); renderProxiesView(); toast(`已删除代理 ${addr}`);
        return;
      }
      const pt = e.target.closest("[data-px-prof-test]");
      if (pt) return await testOneProxy(pt.dataset.pxProfTest);
      const pe = e.target.closest("[data-px-prof-edit]");
      if (pe) return openEditProxyDrawer(pe.dataset.pxProfEdit);
    });

    $("#btn-add-account").onclick = () => openAddAccountModal("");
    $("#accounts-grid").addEventListener("click", async (e) => {
      if (e.target.closest("[data-ac-add]")) return openAddAccountModal("");
      const ex = A.getExtras();
      const u = e.target.closest("[data-ac-u]"); if (u) return copyText(ex.accounts.find((x) => x.id === u.dataset.acU)?.username, "账号");
      const p = e.target.closest("[data-ac-p]"); if (p) return copyAccountPassword(() => A.getExtras().accounts.find((x) => x.id === p.dataset.acP));
      // (data-ac-2: a hyphen before a digit is not camel-cased, so dataset has no "ac2".)
      const a2 = e.target.closest("[data-ac-2]"); if (a2) {
        const acId = a2.getAttribute("data-ac-2");
        if (!(await accountSecretReady(acId, "secret2fa", "2FA 密钥"))) return;
        const ac = A.getExtras().accounts.find((x) => x.id === acId);
        if (ac) {
          const t = await A.computeTotp(ac.secret2fa);
          if (!t.valid) return toast("2FA 密钥无效：" + (t.error || "无法生成验证码"), "err");
          copyText(t.code, "2FA");
        }
        return;
      }
      const d = e.target.closest("[data-ac-d]");
      if (d) {
        const ac = ex.accounts.find((x) => x.id === d.dataset.acD);
        if (!confirm(`确认删除平台账号「${asStr(ac?.platform)} · ${asStr(ac?.username)}」？此操作不可撤销（包含 2FA 密钥）。`)) return;
        ex.accounts = ex.accounts.filter((x) => x.id !== d.dataset.acD);
        A.saveExtras(); renderAccountsView(); renderWindowsTable(); toast("已删除平台账号", "warn");
      }
    });

    $("#btn-bm-add").onclick = () => {
      const title = $("#bm-add-title").value.trim(), url = $("#bm-add-url").value.trim();
      if (!title || !url) return toast("请填写书签标题与地址", "warn");
      if (!isSafeHttpUrl(url)) return toast("书签地址仅支持 http:// 或 https:// 协议", "err");
      A.getExtras().bookmarks.unshift({ id: "bm-" + Math.random().toString(36).slice(2, 7), title, url });
      A.saveExtras(); $("#bm-add-title").value = ""; $("#bm-add-url").value = ""; renderExtensionsView();
      toast("已添加到书签库（新建窗口将自动携带，可点右上角同步已有窗口）");
    };
    const btnSyncExt = $("#btn-ext-sync-profiles");
    if (btnSyncExt) {
      btnSyncExt.onclick = async () => {
        const stopped = state.profiles.filter((p) => p.status?.state !== "Running");
        if (!stopped.length) return toast("当前没有可同步的已停止窗口", "warn");
        const { bookmarks, extensions } = getEnabledGlobalBrowserExtras();
        if (!bookmarks.length && !extensions.length) {
          const r = await confirmDialog({ title: "同步书签与扩展", message: `书签与已启用扩展均为空，确认清空 ${stopped.length} 个已停止窗口的书签和扩展配置？`, okText: "清空并同步", enterConfirms: false });
          if (!r.ok) return;
        }
        btnSyncExt.disabled = true;
        let ok = 0, fail = 0;
        try {
          for (const p of stopped) {
            try {
              const curBs = (p.browserSettings && typeof p.browserSettings === "object") ? { ...p.browserSettings } : {};
              curBs.bookmarks = bookmarks;
              curBs.extensions = extensions;
              await A.patchProfileQuick(p.id, { browserSettings: curBs });
              ok++;
            } catch {
              fail++;
            }
          }
          toast(
            fail ? `已同步 ${ok} 个窗口，失败 ${fail} 个（运行中窗口已跳过）` : `已将 ${bookmarks.length} 条书签与 ${extensions.length} 个扩展预设同步到 ${ok} 个已停止窗口`,
            fail ? "warn" : "ok"
          );
          await refreshAll(true);
        } finally {
          btnSyncExt.disabled = false;
        }
      };
    }
    const btnFPxToggle = $("#btn-f-px-toggle-pass");
    if (btnFPxToggle) {
      btnFPxToggle.onclick = () => {
        const inp = $("#f-px-pass");
        if (inp) inp.type = inp.type === "password" ? "text" : "password";
        btnFPxToggle.setAttribute("aria-pressed", String(inp?.type === "text"));
      };
    }
    $("#bm-file-input").onchange = async (e) => {
      const f = e.target.files[0]; if (!f) return;
      const items = A.parseBookmarksHtml(await f.text());
      A.getExtras().bookmarks = [...items, ...A.getExtras().bookmarks]; A.saveExtras(); renderExtensionsView(); toast(`导入 ${items.length} 条书签`); e.target.value = "";
    };
    $("#bm-tree").addEventListener("click", (e) => { const d = e.target.closest("[data-del-bm]"); if (d) { A.getExtras().bookmarks = A.getExtras().bookmarks.filter((x) => x.id !== d.dataset.delBm); A.saveExtras(); renderExtensionsView(); } });
    $("#ext-list").addEventListener("change", (e) => { const c = e.target.closest("[data-toggle-ext]"); if (c) { const it = A.getExtras().extensions.find((x) => x.id === c.dataset.toggleExt); if (it) { it.enabled = c.checked; A.saveExtras(); } } });
    $("#ext-list").addEventListener("click", (e) => { const d = e.target.closest("[data-del-ext]"); if (d) { A.getExtras().extensions = A.getExtras().extensions.filter((x) => x.id !== d.dataset.delExt); A.saveExtras(); renderExtensionsView(); } });
    $("#btn-ext-add").onclick = () => openActionModal("添加本地扩展路径预设", `<div class="field"><label>扩展名</label><input id="ma-en" class="input" /></div><div class="field"><label>解压目录路径（或 Firefox .xpi 路径）</label><input id="ma-ed" class="input mono" placeholder="D:\\Extensions\\CookieEditor" /></div>`, () => {
      const n = $("#ma-en").value.trim();
      const desc = $("#ma-ed").value.trim();
      if (!n) return toast("请填写扩展名", "warn");
      if (!desc) return toast("请填写本地扩展目录或 .xpi 路径", "warn");
      if (
        desc.startsWith("\\\\") ||
        desc.startsWith("//") ||
        desc.startsWith("-") ||
        desc.includes(",") ||
        /[\x00-\x1f]/.test(desc) ||
        /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(desc)
      ) {
        return toast("扩展路径无效：禁止 UNC 网络路径、相对遍历 (..)、逗号或控制字符", "err");
      }
      A.getExtras().extensions.unshift({ id: "ext-" + Math.random().toString(36).slice(2, 7), name: n, enabled: true, desc });
      A.saveExtras(); closeMask("#modal-action"); renderExtensionsView();
      toast(`已添加扩展预设「${n}」`);
    });

    // Multi-Window Orchestration (Real Start / Stop / Proxy Test / WS Copy)
    const getSyncIds = () => (A.getExtras().sync?.selectedIds || []).filter((id) => state.profiles.some((p) => p.id === id));
    const batchStartSync = async () => {
      const ids = getSyncIds(); if (!ids.length) return toast("请先勾选至少一个窗口", "warn");
      let ok = 0, fail = 0;
      await collectStartWarnings(ids, async () => { for (const id of ids) { if (await startProf(id)) ok++; else fail++; } });
      if (ids.length > 1) toast(fail ? `编排启动完成：成功 ${ok} 个，失败 ${fail} 个` : `已启动 ${ok} 个窗口`, fail ? "warn" : "ok");
    };
    const batchStopSync = async () => {
      const ids = getSyncIds(); if (!ids.length) return toast("请先勾选至少一个窗口", "warn");
      let ok = 0, fail = 0;
      for (const id of ids) { if (await stopProf(id)) ok++; else fail++; }
      if (ids.length > 1) toast(fail ? `编排关闭完成：成功 ${ok} 个，失败 ${fail} 个` : `已关闭 ${ok} 个窗口`, fail ? "warn" : "ok");
    };
    $("#btn-sync-batch-start").onclick = batchStartSync;
    $("#btn-sync-batch-stop").onclick = batchStopSync;
    $("#btn-sync-select-open").onclick = () => {
      const open = state.profiles.filter((p) => p.status?.state === "Running").map((p) => p.id);
      if (!open.length) return toast("暂无已打开窗口", "warn");
      const ex = A.getExtras(); ex.sync = ex.sync || {}; ex.sync.selectedIds = open; A.saveExtras(); renderSyncView();
    };
    // The whole row toggles its window (the row already reads as clickable on hover); inline master
    // and focus buttons act directly without toggling the checkbox; a click on the checkbox itself
    // is left to its own change event, so nothing toggles twice.
    $("#sync-win-list").addEventListener("click", (e) => {
      const mBtn = e.target.closest("[data-sync-master]");
      if (mBtn && !mBtn.disabled) {
        e.stopPropagation();
        if (state.syncLive.status?.active) return;
        const id = asLow(mBtn.dataset.syncMaster);
        const sync = ensureSyncExtras();
        if (asLow(sync.masterId) === id) {
          sync.masterId = "";
        } else {
          sync.masterId = id;
          if (!sync.selectedIds.includes(id)) sync.selectedIds.push(id);
        }
        A.saveExtras();
        renderSyncView();
        renderShellStatus();
        return;
      }
      const fBtn = e.target.closest("[data-sync-focus]");
      if (fBtn && !fBtn.disabled) {
        e.stopPropagation();
        focusSingleWindow(fBtn.dataset.syncFocus);
        return;
      }
      const row = e.target.closest("[data-sync-row]");
      if (!row || e.target.closest("input,button,a,label,select,textarea")) return;
      const cb = row.querySelector("[data-sync-cb]");
      if (!cb) return;
      cb.checked = !cb.checked;
      cb.dispatchEvent(new Event("change", { bubbles: true }));
    });
    $("#sync-win-list").addEventListener("change", (e) => {
      const c = e.target.closest("[data-sync-cb]"); if (!c) return;
      const ex = A.getExtras(); ex.sync = (ex.sync && typeof ex.sync === "object") ? ex.sync : {};
      if (!Array.isArray(ex.sync.selectedIds)) ex.sync.selectedIds = [];
      const id = c.dataset.syncCb;
      if (c.checked && !ex.sync.selectedIds.includes(id)) ex.sync.selectedIds.push(id);
      if (!c.checked) ex.sync.selectedIds = ex.sync.selectedIds.filter((x) => x !== id);
      const hadFocus = document.activeElement === c;
      // Live hot-update of slave list when sync session is active (keep >= 1 running slave).
      const liveActive = cap("windowSync") && Boolean(state.syncLive.status?.active);
      if (liveActive && asLow(id) !== asLow(state.syncLive.status.masterId)) {
        const activeMaster = asLow(state.syncLive.status.masterId);
        const selSet = new Set(ex.sync.selectedIds);
        const slaveIds = state.profiles
          .filter((p) => selSet.has(p.id) && p.status?.state === "Running" && asLow(p.id) !== activeMaster)
          .map((p) => p.id);
        if (!c.checked && slaveIds.length === 0) {
          ex.sync.selectedIds.push(id);
          renderSyncView();
          if (hadFocus) $$("#sync-win-list [data-sync-cb]").find((x) => x.dataset.syncCb === id)?.focus();
          toast("同步进行中至少需要保留 1 个运行中的从窗，如需全部取消请先停止同步", "warn");
          return;
        }
        A.saveExtras(); renderSyncView(); renderShellStatus();
        if (hadFocus) $$("#sync-win-list [data-sync-cb]").find((x) => x.dataset.syncCb === id)?.focus();
        if (slaveIds.length > 0) pushHotSyncOptions({ slaveIds });
        return;
      }
      A.saveExtras(); renderSyncView(); renderShellStatus();
      // The list is re-rendered: a keyboard user toggling with Space keeps focus on the same box.
      if (hadFocus) $$("#sync-win-list [data-sync-cb]").find((x) => x.dataset.syncCb === id)?.focus();
    });
    $("#pv-sync").addEventListener("click", async (e) => {
      const layoutBtn = e.target.closest("[data-sync-layout]");
      if (layoutBtn && !layoutBtn.disabled) {
        const sync = ensureSyncExtras();
        sync.arrange.layout = layoutBtn.dataset.syncLayout;
        A.saveExtras();
        renderSyncView();
        return;
      }
      const tabBtn = e.target.closest("[data-sync-tab]");
      if (tabBtn && !tabBtn.disabled) {
        await handleBroadcastTab(tabBtn.dataset.syncTab);
        return;
      }
      const t = e.target.closest("[data-sync-act]"); if (!t) return;
      const act = t.dataset.syncAct;
      if (act === "startAll") await batchStartSync();
      else if (act === "stopAll") await batchStopSync();
      else if (act === "testProxies") {
        const ids = getSyncIds(); if (!ids.length) return toast("请先勾选窗口", "warn");
        let ok = 0, fail = 0;
        await runBoundedPool(ids, 4, async (id) => {
          const r = await testOneProxy(id, true);
          if (r?.ok) ok++; else if (r && !r.skipped) fail++;
        });
        toast(`选中窗口测活完成：${ok} 连通 / ${fail} 失败`, fail ? "warn" : "ok");
      }
    });
    const onArrangePrefChange = () => {
      readArrangePrefsFromDom();
      A.saveExtras();
    };
    ["#sync-arr-monitor", "#sync-arr-cols", "#sync-arr-gap", "#sync-arr-padding", "#sync-arr-restore", "#sync-arr-fill-last"].forEach((sel) => {
      $(sel)?.addEventListener("change", onArrangePrefChange);
    });
    $("#btn-sync-arr-refresh-mon")?.addEventListener("click", () => loadSyncMonitors(false));
    $("#btn-sync-arrange-apply")?.addEventListener("click", () => arrangeSelectedWindows(null));

    $("#btn-sync-start")?.addEventListener("click", handleStartSync);
    $("#btn-sync-pause")?.addEventListener("click", handlePauseSync);
    $("#btn-sync-stop")?.addEventListener("click", handleStopSync);
    $("#btn-sfb-pause")?.addEventListener("click", handlePauseSync);
    $("#btn-sfb-stop")?.addEventListener("click", handleStopSync);
    $("#btn-sfb-open")?.addEventListener("click", () => switchNav("sync"));

    ["#sync-opt-click", "#sync-opt-move", "#sync-opt-wheel", "#sync-opt-key", "#sync-opt-nav"].forEach((sel) => {
      $(sel)?.addEventListener("change", () => {
        const options = readSyncOptionsFromDom();
        A.saveExtras();
        if (state.syncLive.status?.active) pushHotSyncOptions({ options });
      });
    });
    $("#sync-opt-hooks")?.addEventListener("change", () => renderSyncView());
    ["#sync-opt-jitter-ms", "#sync-opt-jitter-px", "#sync-opt-throttle-ms"].forEach((sel) => {
      $(sel)?.addEventListener("change", () => {
        const options = readSyncOptionsFromDom();
        A.saveExtras();
        if (state.syncLive.status?.active) {
          if (state.syncLive.optTimer) clearTimeout(state.syncLive.optTimer);
          state.syncLive.optTimer = setTimeout(() => {
            state.syncLive.optTimer = 0;
            pushHotSyncOptions({ options: readSyncOptionsFromDom() });
          }, 200);
        }
      });
    });
    $("#btn-sync-bcast-nav")?.addEventListener("click", handleBroadcastNavigate);
    $("#btn-sync-bcast-text")?.addEventListener("click", handleBroadcastText);
    $("#sync-bcast-url")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); handleBroadcastNavigate(); }
    });
    $("#sync-bcast-text")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); handleBroadcastText(); }
    });
    $("#btn-sync-copy-ws").onclick = () => {
      const ids = new Set(getSyncIds());
      const urls = state.profiles.filter((p) => ids.has(p.id) && p.status?.state === "Running" && p.status?.proxyWsEndpoint).map((p) => p.status.proxyWsEndpoint);
      if (!urls.length) return toast("选中窗口中暂无运行中的 WS 地址", "warn");
      copyText(urls.join("\n"), `${urls.length} 条 WS 地址`);
    };
    $("#btn-sync-goto-cdp").onclick = () => switchNav("cdp");

    // CDP, Script Runner, Fingerprints, Kernels, Cookies
    $("#cdp-subtabs")?.addEventListener("click", (e) => {
      const b = e.target.closest("[data-cdp-tab]");
      if (b) switchCdpSubTab(b.dataset.cdpTab);
    });
    $("#cdp-snippet-tabs")?.addEventListener("click", (e) => {
      const b = e.target.closest("[data-snippet-tab]");
      if (!b || !VALID_CDP_SNIPPET_TABS.has(b.dataset.snippetTab)) return;
      state.cdp.snippetTab = b.dataset.snippetTab;
      renderCdpSnippet();
    });
    $("#cdp-snippet-profile")?.addEventListener("change", (e) => {
      state.cdp.snippetProfileId = asStr(e.target.value).trim();
      renderCdpSnippet();
    });
    $("#cdp-live-list").addEventListener("click", (e) => {
      const c = e.target.closest("[data-copy-val]"); if (c) return copyText(c.dataset.copyVal, "WS");
      const s = e.target.closest("[data-show-auto]"); if (s) showAutoModal(s.dataset.showAuto);
    });
    $("#btn-copy-cdp-snippet").onclick = () => copyText($("#cdp-snippet").textContent, "示例");
    $("#btn-copy-ws").onclick = () => copyText($("#auto-ws").value, "WS");
    const copyAutoPwBtn = $("#btn-copy-auto-pw");
    if (copyAutoPwBtn) copyAutoPwBtn.onclick = () => copyText($("#auto-pw")?.value || "", "示例");

    $("#btn-sr-refresh-rt")?.addEventListener("click", () => refreshScriptRuntimes(false));
    $("#btn-sr-new")?.addEventListener("click", () => {
      resetScriptEditorNew(asLow($("#sr-lang")?.value) === "node" ? "node" : "python");
      $("#sr-name")?.focus?.();
    });
    $("#btn-sr-clone-tpl")?.addEventListener("click", handleCloneTemplate);
    $("#sr-list")?.addEventListener("click", (e) => {
      const b = e.target.closest("[data-sr-select]");
      if (!b) return;
      const hit = state.scripts.items.find((s) => s.id === b.dataset.srSelect);
      if (hit) loadScriptIntoEditor(hit, { dirty: false });
    });
    ["#sr-name", "#sr-timeout", "#sr-concurrency", "#sr-desc"].forEach((sel) => {
      $(sel)?.addEventListener("input", () => setScriptDirty(true));
    });
    $("#sr-lang")?.addEventListener("change", (e) => {
      const nextLang = asLow(e.target.value) === "node" ? "node" : "python";
      const codeEl = $("#sr-code");
      if (!state.scripts.selectedId && !state.scripts.dirty && codeEl) {
        if (!codeEl.value.trim() || codeEl.value === SCRIPT_STARTER_CODE.python || codeEl.value === SCRIPT_STARTER_CODE.node) {
          codeEl.value = SCRIPT_STARTER_CODE[nextLang];
          updateScriptCodeSize();
          return;
        }
      }
      setScriptDirty(true);
    });
    $("#sr-code")?.addEventListener("input", () => {
      setScriptDirty(true);
      updateScriptCodeSize();
    });
    $("#btn-sr-save")?.addEventListener("click", () => handleSaveScript(false));
    $("#btn-sr-dup")?.addEventListener("click", handleDuplicateScript);
    $("#btn-sr-copy-code")?.addEventListener("click", () => copyText($("#sr-code")?.value || "", "脚本代码"));
    $("#btn-sr-delete")?.addEventListener("click", handleDeleteScript);
    $("#btn-sr-sel-all")?.addEventListener("click", () => {
      state.profiles.forEach((p) => { if (p.status?.state === "Running") state.scripts.selectedTargets.add(p.id); });
      renderScriptTargets();
    });
    $("#btn-sr-sel-none")?.addEventListener("click", () => {
      state.scripts.selectedTargets.clear();
      renderScriptTargets();
    });
    $("#sr-targets")?.addEventListener("change", (e) => {
      const cb = e.target.closest("input[data-sr-target]");
      if (!cb) return;
      const pid = cb.dataset.srTarget;
      if (cb.checked) state.scripts.selectedTargets.add(pid);
      else state.scripts.selectedTargets.delete(pid);
      renderScriptTargets();
    });
    $("#btn-sr-run")?.addEventListener("click", handleRunScript);
    $("#btn-sr-stop")?.addEventListener("click", handleStopScriptRun);
    $("#btn-sr-refresh-runs")?.addEventListener("click", () => refreshScriptRuns(false));
    $("#sr-runs")?.addEventListener("click", (e) => {
      const b = e.target.closest("[data-sr-run]");
      if (b) selectScriptRun(b.dataset.srRun);
    });
    $("#sr-log-filter")?.addEventListener("change", (e) => {
      state.scripts.logFilterProfileId = asStr(e.target.value).trim();
      renderScriptLogs();
    });
    $("#sr-log-autoscroll")?.addEventListener("change", (e) => {
      state.scripts.autoScroll = Boolean(e.target.checked);
      if (state.scripts.autoScroll) {
        const out = $("#sr-log-output");
        if (out) out.scrollTop = out.scrollHeight;
      }
    });
    $("#btn-sr-log-copy")?.addEventListener("click", () => copyText($("#sr-log-output")?.textContent || "", "日志"));
    $("#btn-sr-log-clear")?.addEventListener("click", () => {
      state.scripts.clearedBeforeSeq = state.scripts.nextSeq;
      state.scripts.logEntries = [];
      state.scripts.truncated = false;
      renderScriptLogs();
    });
    $("#btn-fp-search").onclick = renderFingerprintsView;
    $("#fp-grid").addEventListener("click", (e) => { const b = e.target.closest("[data-use-fp]"); if (b) openEditor(null, lastFps[Number(b.dataset.useFp)]); });
    $("#btn-install-kernel").onclick = async () => {
      const p = $("#kernel-archive-path").value.trim();
      if (!p) return toast("请输入 .7z 归档路径", "warn");
      try {
        toast("正在使用纯 Rust sevenz 引擎解压内核...");
        await A.installKernel(p);
        $("#kernel-archive-path").value = "";
        toast("内核安装完成");
        await refreshAll(true);
        renderKernelsView();
      } catch (e) { toast("安装失败: " + e.message, "err"); }
    };
    $("#kernels-grid").addEventListener("click", (e) => {
      const b = e.target.closest("[data-del-kernel]");
      if (!b || b.disabled) return;
      deleteInstalledKernel(b.dataset.delKernel);
    });

    $("#btn-ck-save").onclick = async () => {
      const id = state.cookieProfileId;
      if (!id) return;
      const modalSeq = state.cookieModalReqSeq;
      let cookies;
      try {
        cookies = A.parseCookiesJsonInput($("#ck-json").value);
      } catch (e) {
        return toast("写入失败: " + e.message, "err");
      }
      $("#btn-ck-save").disabled = true;
      $("#btn-ck-clear").disabled = true;
      try {
        const r = await A.setCookies(id, cookies);
        toast(`已写入 ${r.added} 条 Cookie`);
        if (modalSeq === state.cookieModalReqSeq && state.cookieProfileId === id && $("#modal-cookies").classList.contains("open")) {
          closeMask("#modal-cookies");
        }
      } catch (e) {
        toast("写入失败: " + e.message, "err");
      } finally {
        if (modalSeq === state.cookieModalReqSeq) {
          $("#btn-ck-save").disabled = false;
          $("#btn-ck-clear").disabled = false;
        }
      }
    };
    $("#btn-ck-copy").onclick = () => copyText($("#ck-json").value, "Cookie");
    $("#btn-ck-clear").onclick = async () => {
      const id = state.cookieProfileId;
      if (!id) return;
      if (!confirm("确认清空该窗口的全部 Cookies？此操作不可撤销。")) return;
      const modalSeq = state.cookieModalReqSeq;
      $("#btn-ck-save").disabled = true;
      $("#btn-ck-clear").disabled = true;
      try {
        await A.clearCookies(id);
        if (modalSeq === state.cookieModalReqSeq && state.cookieProfileId === id && $("#modal-cookies").classList.contains("open")) {
          $("#ck-json").value = "[]";
          $("#ck-status").textContent = "已清空全部 Cookie";
        }
        toast("已清空全部 Cookie");
      } catch (e) {
        toast("清空失败: " + e.message, "err");
      } finally {
        if (modalSeq === state.cookieModalReqSeq) {
          $("#btn-ck-save").disabled = false;
          $("#btn-ck-clear").disabled = false;
        }
      }
    };
    $("#ck-page-select").onchange = () => { loadCookiesPageFor($("#ck-page-select").value); };
    $("#btn-ck-page-load").onclick = () => { loadCookiesPageFor($("#ck-page-select").value); };
    $("#btn-ck-page-fmt").onclick = () => {
      try {
        const parsed = A.parseCookiesJsonInput($("#ck-page-json").value);
        $("#ck-page-json").value = JSON.stringify(parsed, null, 2);
      } catch (e) { toast("JSON 格式错误: " + e.message, "err"); }
    };
    $("#btn-ck-page-save").onclick = async () => {
      const id = $("#ck-page-select").value;
      if (!id) return;
      const pageSeq = state.cookiePageReqSeq;
      let cookies;
      try {
        cookies = A.parseCookiesJsonInput($("#ck-page-json").value);
      } catch (e) {
        return toast("写入失败: " + e.message, "err");
      }
      $("#btn-ck-page-save").disabled = true;
      $("#btn-ck-page-clear").disabled = true;
      try {
        const r = await A.setCookies(id, cookies);
        toast(`已写入 ${r.added} 条 Cookie`);
        if (pageSeq === state.cookiePageReqSeq && $("#ck-page-select").value === id) {
          await loadCookiesPageFor(id);
        }
      } catch (e) {
        toast("写入失败: " + e.message, "err");
      } finally {
        if (pageSeq === state.cookiePageReqSeq) {
          $("#btn-ck-page-save").disabled = false;
          $("#btn-ck-page-clear").disabled = false;
        }
      }
    };
    $("#btn-ck-page-clear").onclick = async () => {
      const id = $("#ck-page-select").value;
      if (!id) return;
      if (!(await confirmDialog({ title: "清空 Cookies", message: "确认清空选中窗口的全部 Cookies？此操作不可撤销。", okText: "清空", enterConfirms: false })).ok) return;
      const pageSeq = state.cookiePageReqSeq;
      $("#btn-ck-page-save").disabled = true;
      $("#btn-ck-page-clear").disabled = true;
      try {
        await A.clearCookies(id);
        if (pageSeq === state.cookiePageReqSeq && $("#ck-page-select").value === id) {
          $("#ck-page-json").value = "[]";
          $("#ck-page-status").textContent = "共 0 条";
          state.cookiePageLoadedId = id;
        }
        toast("已清空 Cookie");
      } catch (e) {
        toast("清空失败: " + e.message, "err");
      } finally {
        if (pageSeq === state.cookiePageReqSeq) {
          $("#btn-ck-page-save").disabled = false;
          $("#btn-ck-page-clear").disabled = false;
        }
      }
    };

    $("#import-zip-input").onchange = async (e) => {
      const f = e.target.files[0]; if (!f) return;
      try {
        const r = await A.importZipFile(f);
        toast(`已导入窗口：${asStr(r.name)}（已移除启动参数、扩展和自定义偏好）`);
        if (r?.id) flashProfile(r.id);
        await refreshAll(true);
      }
      catch (err) { toast("导入失败: " + err.message, "err"); }
      e.target.value = "";
    };

    // Settings / Health Modal
    $$("#settings-tabs .d-tab").forEach((b) => { b.onclick = () => { $$("#settings-tabs .d-tab").forEach((x) => x.classList.toggle("active", x === b)); $$("#modal-health .fpane").forEach((p) => p.classList.toggle("active", p.dataset.spane === b.dataset.stab)); }; });
    $$("[data-set-theme]").forEach((b) => { b.onclick = () => { applyTheme(b.dataset.setTheme); toast(`已切换主题：${b.dataset.setTheme}`); }; });
    $("#set-confirm-del").onchange = () => { A.getExtras().skipRecycleConfirm = $("#set-confirm-del").checked; A.saveExtras(); };
    $("#set-show-notes").onchange = () => { A.getExtras().showNotes = $("#set-show-notes").checked; A.saveExtras(); renderWindowsTable(); };
    $("#set-refresh-route").addEventListener("click", (e) => {
      const b = e.target.closest("[data-refresh-route]");
      if (!b) return;
      const route = b.dataset.refreshRoute === "direct" ? "direct" : "auto";
      const ex = A.getExtras();
      if (ex.refreshRoute !== route) { ex.refreshRoute = route; A.saveExtras(); }
      syncRefreshRouteCard();
    });
    $("#btn-sys-proxy-recheck").onclick = () => loadSysProxyStatus();
    // Online Updater card (Settings modal)
    const markUpdaterDirty = () => { state.updater.configDirty = true; };
    $("#upd-manifest-url")?.addEventListener("input", () => { markUpdaterDirty(); renderUpdaterHttpWarn(); });
    $("#upd-pubkey")?.addEventListener("input", markUpdaterDirty);
    $("#upd-allow-http")?.addEventListener("change", () => { markUpdaterDirty(); renderUpdaterHttpWarn(); });
    $("#upd-auto-check")?.addEventListener("change", markUpdaterDirty);
    $("#upd-route")?.addEventListener("click", (e) => {
      const b = e.target.closest("[data-upd-route]");
      if (!b || b.disabled) return;
      const route = b.dataset.updRoute === "direct" ? "direct" : "auto";
      if (state.updater.selectedRoute !== route) {
        state.updater.selectedRoute = route;
        markUpdaterDirty();
        renderUpdaterRouteButtons();
      }
    });
    $("#btn-upd-save")?.addEventListener("click", () => { saveUpdaterConfigFromForm(); });
    $("#btn-upd-check")?.addEventListener("click", () => { runUpdateCheck({ silent: false, autoSaveDirty: true }); });
    $("#btn-upd-clear-token")?.addEventListener("click", () => { clearUpdaterToken(); });
    $("#btn-upd-cancel")?.addEventListener("click", () => { runCancelUpdate(); });
    $("#btn-upd-restart")?.addEventListener("click", () => { runRestartForUpdate(); });
    const onUpdaterCompClick = (e) => {
      const applyBtn = e.target.closest("[data-upd-apply]");
      if (applyBtn && !applyBtn.disabled) {
        runApplyUpdate(applyBtn.dataset.updApply, applyBtn.dataset.updSha || "");
        return;
      }
      const rbBtn = e.target.closest("[data-upd-rollback]");
      if (rbBtn && !rbBtn.disabled) {
        runRollbackUpdate(rbBtn.dataset.updRollback);
      }
    };
    $("#upd-comp-list")?.addEventListener("click", onUpdaterCompClick);
    $("#upd-rollback-strip")?.addEventListener("click", onUpdaterCompClick);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        stopSyncStatusPoll();
        stopScriptLogPoll();
      } else {
        if (cap("windowSync") && (state.syncLive.status?.active || state.health?.syncActive)) {
          startSyncStatusPoll();
          refreshSyncStatus(true);
        }
        if (canPollScriptLogs()) {
          startScriptLogPoll();
          pollScriptRunLogs(true);
        }
      }
    });
    window.addEventListener("pagehide", () => {
      stopUpdaterPoll();
      stopUpdaterRestartPoll();
      stopSyncStatusPoll();
      stopScriptLogPoll();
      if (state.syncLive.optTimer) { clearTimeout(state.syncLive.optTimer); state.syncLive.optTimer = 0; }
      const tok = $("#upd-token");
      if (tok) tok.value = "";
    });
    $("#btn-health-stop-all").onclick = async () => {
      if (!confirm("确认优雅关闭全部运行中的浏览器窗口？")) return;
      try { await A.stopAllProfiles(); toast("已优雅关闭全部运行中的浏览器窗口"); closeMask("#modal-health"); await refreshAll(true); }
      catch (e) { toast("操作失败: " + e.message, "err"); }
    };
    $("#btn-health-import-leg").onclick = () => { closeMask("#modal-health"); importLegacyWorkspace(); };

    // Command Palette
    $("#cmd-input").oninput = (e) => { state.cmdIndex = 0; renderCommandResults(e.target.value); };
    $("#cmd-input").addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { e.preventDefault(); state.cmdIndex = (state.cmdIndex + 1) % Math.max(1, state.cmdItems.length); renderCommandResults($("#cmd-input").value); }
      else if (e.key === "ArrowUp") { e.preventDefault(); state.cmdIndex = (state.cmdIndex - 1 + state.cmdItems.length) % Math.max(1, state.cmdItems.length); renderCommandResults($("#cmd-input").value); }
      else if (e.key === "Enter" && !e.isComposing && state.cmdItems[state.cmdIndex]) {
        e.preventDefault();
        const item = state.cmdItems[state.cmdIndex];
        // Ctrl / Cmd+Enter: the item's second action (a window: open / close), else its main one.
        const run = ((e.ctrlKey || e.metaKey) && item.alt) || item.run;
        closeMask("#modal-cmd");
        state.cmdRanAt = performance.now();
        try { run(); } finally { state.cmdRanAt = performance.now(); }
      }
    });
    $("#cmd-results").addEventListener("click", (e) => {
      const it = e.target.closest("[data-cmd-idx]");
      if (!it) return;
      const item = state.cmdItems[Number(it.dataset.cmdIdx)];
      const fn = item && (((e.ctrlKey || e.metaKey) && item.alt) || item.run);
      closeMask("#modal-cmd");
      if (fn) fn();
    });
    // One highlight only: a real pointer move over a row makes it the selected row (what Enter runs).
    // Same-coordinate moves (Chromium's synthetic move after an ArrowDown scroll) are ignored so the
    // keyboard selection is not stolen back by a resting mouse.
    let cmdPtrX = -1, cmdPtrY = -1;
    $("#cmd-results").addEventListener("pointermove", (e) => {
      if (e.clientX === cmdPtrX && e.clientY === cmdPtrY) return;
      cmdPtrX = e.clientX; cmdPtrY = e.clientY;
      const it = e.target.closest?.("[data-cmd-idx]"); if (!it) return;
      const idx = Number(it.dataset.cmdIdx);
      if (!Number.isInteger(idx) || idx === state.cmdIndex || !state.cmdItems[idx]) return;
      state.cmdIndex = idx;
      $$("#cmd-results .cmd-item.selected").forEach((n) => n.classList.remove("selected"));
      it.classList.add("selected");
    });

    // Close drawers / modals (layer-aware cleanup)
    $$(".close-drawer").forEach((b) => { b.onclick = () => closeMask(`#${b.dataset.close}`); });
    // Backdrop: dialogs (.center) never close on it (Roxy dismissableMask:false; Esc and X do),
    // except the X-less command palette;
    // drawers do, except an edited #drawer-editor, which asks first (Esc and X never ask, T3).
    // A press that started inside the panel (e.g. a text selection drag) is not a backdrop click.
    $$(".drawer-mask").forEach((m) => {
      let downOnMask = false;
      m.addEventListener("pointerdown", (e) => { downOnMask = e.target === m; });
      // A stray press on a dialog's backdrop (which does not close it) keeps the focus inside the
      // dialog: on <body> Enter / Tab would act on nothing.
      m.addEventListener("mousedown", (e) => { if (e.target === m && m.classList.contains("center")) e.preventDefault(); });
      m.onclick = async (e) => {
        if (e.target !== m || !downOnMask) return;
        downOnMask = false;
        // The 2nd click of a double-click on the trigger (e.g. the ⌘ button) lands on the backdrop
        // that the 1st click just opened: it must not close it again.
        if (e.detail > 1) return;
        // The command palette has no X: its backdrop still closes it (Esc too).
        if (m.classList.contains("center") && m.id !== "modal-cmd") return;
        if (m.id === "drawer-editor" && editorFormSignature() !== state.editorFormSig) {
          const seq = state.editorOpenSeq;
          // Discarding edits is irreversible: Enter on the focused 继续编辑 keeps editing.
          const r = await confirmDialog({ title: "放弃未保存的修改？", message: "关闭后，本次在编辑器中的修改不会保存。", okText: "放弃", cancelText: "继续编辑", enterConfirms: false });
          if (!r.ok || seq !== state.editorOpenSeq || !m.classList.contains("open")) return;
        }
        closeMask(m);
      };
    });
    // Editing a field marked invalid (or any part of its proxy combo) clears the mark and message.
    const clearInvalidOnEdit = (e) => {
      const t = e.target;
      const box = t?.closest?.(".proxy-combo.is-invalid, .sp-field.is-invalid") || (t?.classList?.contains("is-invalid") ? t : null);
      if (box) clearFieldError(box);
    };
    document.addEventListener("input", clearInvalidOnEdit, true);
    document.addEventListener("change", clearInvalidOnEdit, true);
    // Remember the last focused element inside each open drawer / dialog (restoreMaskFocus).
    document.addEventListener("focusin", (e) => {
      const m = e.target?.closest?.(".drawer-mask.open");
      if (m && e.target !== m) maskLastFocus.set(m, e.target);
    }, true);

    // Themed confirm dialog buttons + Enter
    $("#btn-confirm-ok").onclick = () => settleConfirm(true);
    $("#btn-confirm-cancel").onclick = () => settleConfirm(false);
    $("#modal-confirm").addEventListener("keydown", (e) => {
      const isEnter = e.key === "Enter" && !e.isComposing && !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey;
      if (!isEnter) {
        // Any other key (not a modifier alone) is keyboard use: the ring shows from now on.
        if (!["Shift", "Control", "Alt", "Meta", "CapsLock"].includes(e.key)) {
          confirmRing = true;
          e.currentTarget.classList.remove("no-ring");
        }
        if (e.key === "Tab") confirmTabbed = true;
        return;
      }
      // Enter confirms, but a Cancel / X that visibly holds the focus (the ring: tabbed to, a
      // keyboard-opened dialog, or an irreversible action) keeps its native meaning (cancel): the
      // screen and the key never disagree on a destructive step.
      const cancelEl = e.target?.closest?.("#btn-confirm-cancel, .close-drawer");
      if (cancelEl && (confirmTabbed || confirmRing || !confirmEnterOk)) return;
      e.preventDefault();
      settleConfirm(true);
    });

    // Toast close buttons (the card itself never takes the pointer, T12)
    $("#toast").addEventListener("click", (e) => {
      const x = e.target.closest(".t-close");
      if (x) dismissToast(x.closest(".toast-item"));
    });

    // Shortcuts. Escape peels one layer: tooltip, then menus/popovers, then the topmost drawer or
    // dialog, then the search text (when typing in the search box), and only then the row selection.
    document.addEventListener("keydown", (e) => {
      const mod = e.ctrlKey || e.metaKey, k = e.key.toLowerCase();
      if (e.key === "Tab" && !mod && !e.altKey) { trapTabInMask(e); return; }
      // The themed confirm is modal (native confirm() used to block everything): while it is up only
      // Tab (trapped above), Escape (below) and its own Enter act. No shortcut opens a layer behind
      // it, moves focus out of it or creates a window while a destructive prompt is pending.
      if ($("#modal-confirm.open") && e.key !== "Escape") {
        if (mod && (k === "k" || k === "f" || k === "n")) e.preventDefault();
        return;
      }
      if (mod && k === "k") { e.preventDefault(); openCommandPalette(); }
      else if (mod && k === "f") { e.preventDefault(); switchNav("windows"); $("#search-input").focus(); $("#search-input").select(); }
      else if (mod && e.shiftKey && k === "n") { e.preventDefault(); quickCreateWindow(); }
      else if (mod && k === "n") { e.preventDefault(); openEditor(null); }
      else if (e.key === "?" && !e.target.closest("input, textarea, select")) openSettingsModal("shortcuts");
      else if (e.key === "Escape") {
        hideTooltip();
        if ($(".rx-menu.open, .popover.open")) { closeAllMenus({ discardNote: true }); return; }
        if (closeTopMask()) return; /* closed topmost modal/drawer layer */
        if (cancelPendingEditorOpen()) return; /* an editor still loading is the next layer */
        const t = e.target;
        if (t && t.closest && t.closest("input:not([type=checkbox]):not([type=radio]):not([type=button]):not([type=submit]), textarea, [contenteditable='true']")) {
          // A text field consumes Escape: the search box clears its text (then blurs when empty);
          // it never clears the row selection.
          if (t.id === "search-input") {
            e.preventDefault();
            if (t.value) $("#btn-search-clear").click();
            else t.blur();
          }
          return;
        }
        if (state.selected.size) { state.selected.clear(); setAnchor(null); renderWindowsTable(); }
      }
    });
  }

  (async function start() {
    const ex = A.getExtras();
    applyTheme(ex.theme || "light");
    applyDensity(ex.density || "normal");
    applySidebarCollapsed(Boolean(ex.sidebarCollapsed));
    state.pageSize = PAGE_SIZE_OPTIONS.includes(Number(ex.pageSize)) ? Number(ex.pageSize) : 20;
    $("#pg-size").value = String(state.pageSize);
    renderCdpSnippet();
    decorateSelects();
    bindEvents();
    const fitHost = $("#pv-windows .table-scroll");
    if (fitHost && typeof ResizeObserver === "function") new ResizeObserver(scheduleTableFit).observe(fitHost);
    // Sidebar nav on short windows: fade the bottom edge while there is more to scroll.
    const navSc = $(".nav-scroll");
    if (navSc) {
      const syncNavClip = () => navSc.classList.toggle("is-clipped-bottom", navSc.scrollTop + navSc.clientHeight < navSc.scrollHeight - 1);
      navSc.addEventListener("scroll", syncNavClip, { passive: true });
      navSc.addEventListener("click", () => requestAnimationFrame(syncNavClip)); // group expand / collapse
      if (typeof ResizeObserver === "function") new ResizeObserver(syncNavClip).observe(navSc);
      syncNavClip();
    }
    // Skeleton rows right away: nothing else renders the list until the first refreshAll settles.
    renderWindowsTable();
    // The address is known before the first health answer (the engine serves this page).
    if (location.host) $("#st-addr").textContent = location.host;
    updateRefreshTips();
    setInterval(updateRefreshTips, 60000);
    let portFallbackDef = "";
    try {
      const u = new URL(window.location.href);
      if (u.searchParams.get("portFallback") === "1") {
        portFallbackDef = u.searchParams.get("defaultPort") || "5055";
        u.searchParams.delete("portFallback");
        u.searchParams.delete("defaultPort");
        window.history.replaceState(null, "", u.pathname + (u.search ? u.search : "") + u.hash);
      }
    } catch {
      // ignore
    }
    await A.init();
    if (portFallbackDef) {
      toast(
        cap("uiState")
          ? `默认端口 ${portFallbackDef} 已被占用，当前运行在备用端口 ${location.port}（非敏感工作区配置与加密密钥库仍通过引擎 data\\ 目录共享）`
          : `默认端口 ${portFallbackDef} 已被占用，当前运行在备用端口 ${location.port}（本地代理池/账号库按端口隔离，释放端口 ${portFallbackDef} 后重启即可恢复）`,
        "warn"
      );
    }
    await refreshAll(true, false);
    setInterval(() => refreshAll(true, true), 5000);
    // Once per load, silent: rotation URLs of windows removed outside this UI leave the vault, with
    // those windows' per-window extras (see the adapter).
    A.pruneOrphanWindowSecrets((ids) => forgetPurgedWindows(ids, false)).catch(() => {});
  })();
})();
