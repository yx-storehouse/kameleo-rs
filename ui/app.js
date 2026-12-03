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

  const TAG_PALETTE = [
    "#11a3fd", "#1dc94d", "#8b5cf6", "#f59e0b",
    "#f04438", "#2fc5a5", "#ec4899", "#6366f1",
  ];

  // Exact 8-dot window marker palette from RoxyBrowser v4.1.4
  const WIN_COLORS = [
    { val: "", label: "清除颜色" },
    { val: "#ef4444", label: "红色" },
    { val: "#f59e0b", label: "黄色" },
    { val: "#22c55e", label: "绿色" },
    { val: "#38bdf8", label: "天蓝" },
    { val: "#818cf8", label: "靛紫" },
    { val: "#8b949e", label: "灰色" },
    { val: "#7c3aed", label: "深紫" },
  ];

  const ALL_FOLDER = "";
  const HEX_COLOR_RE = /^(?:#[0-9a-fA-F]{3}|#[0-9a-fA-F]{6}|#[0-9a-fA-F]{8})$/;

  const state = {
    profiles: [],
    recycleBin: [],
    folders: [],
    kernels: [],
    health: null,
    activeNav: "windows",
    activeTab: "all",
    activeViewFilters: null,
    sortKey: "code",
    sortDir: "desc",
    page: 1,
    pageSize: 20,
    selected: new Set(),
    lastCheckedIdx: -1,
    busyIds: new Set(),
    testingProxyIds: new Set(),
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
    popTagColor: TAG_PALETTE[0],
    cmdIndex: 0,
    cmdItems: [],
    actionModalSubmit: null,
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

  function getProfileGeo(p) {
    if (p?.status?.resolvedGeo && typeof p.status.resolvedGeo === "object") return p.status.resolvedGeo;
    const cached = safeGet(A.getExtras().proxyGeoCache, p?.id, null);
    return cached && typeof cached === "object" ? cached : null;
  }

  function toast(msg, type = "ok") {
    const stack = $("#toast");
    if (!stack) return;
    while (stack.children.length >= 2) stack.firstElementChild.remove();
    const el = document.createElement("div");
    el.className = `toast-item ${type}`;
    el.textContent = String(msg ?? "");
    stack.appendChild(el);
    setTimeout(() => {
      if (!el.isConnected) return;
      el.style.opacity = "0";
      el.style.transform = "translateY(-6px)";
      el.style.transition = "0.18s";
      setTimeout(() => el.remove(), 200);
    }, 2600);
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

  async function copyText(text, label) {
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
      toast(label ? `已复制 ${label}` : "已复制到剪贴板");
    } else {
      toast(label ? `复制${label}失败，请手动复制` : "复制失败，请手动复制", "err");
    }
    return ok;
  }

  function openMask(selOrEl) {
    const el = typeof selOrEl === "string" ? $(selOrEl) : selOrEl;
    if (!el) return;
    el.classList.add("open");
    if (el.id) {
      state.overlayStack = state.overlayStack.filter((id) => id !== el.id);
      state.overlayStack.push(el.id);
    }
  }

  function closeMask(selOrEl) {
    const el = typeof selOrEl === "string" ? $(selOrEl) : selOrEl;
    if (!el) return;
    el.classList.remove("open");
    if (el.id) {
      state.overlayStack = state.overlayStack.filter((id) => id !== el.id);
      if (el.id === "drawer-editor") {
        state.editorOpenSeq++;
        state.fpReqSeq++;
        state.edTestSeq++;
        state.pendingFpPromise = null;
        state.pendingFpKey = "";
      } else if (el.id === "drawer-edit-proxy") {
        state.epTestSeq++;
      } else if (el.id === "drawer-inspector") {
        state.inspId = null;
        state.inspReqSeq++;
      } else if (el.id === "modal-cookies") {
        state.cookieModalReqSeq++;
        state.cookieProfileId = null;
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

  function fmtTime(iso) {
    const raw = asStr(iso);
    if (!raw) return "-";
    const d = new Date(raw);
    if (Number.isNaN(d.getTime())) return raw.slice(0, 19);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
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
    windows: `<svg width="14" height="14" viewBox="0 0 24 24" fill="#11a3fd"><path d="M2 3.8l8.8-1.2v8.6H2V3.8zm9.8-1.3L22 1v10.2h-10.2V2.5zM2 12.2h8.8v8.6L2 19.6v-7.4zm9.8 0H22V23l-10.2-1.5v-9.3z"/></svg>`,
    macos: `<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><path d="M18.7 19.5c-.8 1.2-1.7 2.4-3 2.4-1.3 0-1.7-.8-3.2-.8-1.5 0-2 .8-3.2.8-1.3 0-2.3-1.3-3.1-2.5-1.7-2.5-3-7-1.2-10.1.9-1.5 2.4-2.5 4.1-2.5 1.3 0 2.5.9 3.3.9.8 0 2.2-1.1 3.8-.9.6 0 2.5.3 3.7 2-3.2 1.9-2.7 6.1.6 7.3-.5 1.3-1.1 2.5-1.8 3.4zM15.4 5.4c.7-.8 1.1-2 1-3.1-1 .1-2.2.7-2.9 1.5-.6.7-1.2 1.9-1 3 1.1.1 2.2-.6 2.9-1.4z"/></svg>`,
    ios: `<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><path d="M18.7 19.5c-.8 1.2-1.7 2.4-3 2.4-1.3 0-1.7-.8-3.2-.8-1.5 0-2 .8-3.2.8-1.3 0-2.3-1.3-3.1-2.5-1.7-2.5-3-7-1.2-10.1.9-1.5 2.4-2.5 4.1-2.5 1.3 0 2.5.9 3.3.9.8 0 2.2-1.1 3.8-.9.6 0 2.5.3 3.7 2-3.2 1.9-2.7 6.1.6 7.3-.5 1.3-1.1 2.5-1.8 3.4zM15.4 5.4c.7-.8 1.1-2 1-3.1-1 .1-2.2.7-2.9 1.5-.6.7-1.2 1.9-1 3 1.1.1 2.2-.6 2.9-1.4z"/></svg>`,
    android: `<svg width="14" height="14" viewBox="0 0 24 24" fill="#1dc94d"><path d="M6 18c0 .55.45 1 1 1h1v3.5c0 .83.67 1.5 1.5 1.5s1.5-.67 1.5-1.5V19h2v3.5c0 .83.67 1.5 1.5 1.5s1.5-.67 1.5-1.5V19h1c.55 0 1-.45 1-1V8H6v10zM16.6 5.1l1.3-2.2c.1-.2 0-.5-.2-.6-.2-.1-.5 0-.6.2l-1.4 2.3C14.6 4.3 13.3 4 12 4s-2.6.3-3.7.8L6.9 2.5c-.1-.2-.4-.3-.6-.2-.2.1-.3.4-.2.6l1.3 2.2C5.9 6 5 7.4 5 9h14c0-1.6-.9-3-2.4-3.9z"/></svg>`,
    linux: `<svg width="14" height="14" viewBox="0 0 24 24" fill="#64748b"><circle cx="12" cy="12" r="9"/><circle cx="9.5" cy="10" r="1.4" fill="#fff"/><circle cx="14.5" cy="10" r="1.4" fill="#fff"/><path d="M9 14.5c1 .9 5 .9 6 0" stroke="#fff" stroke-width="1.6" fill="none" stroke-linecap="round"/></svg>`,
  });

  function browserSvg(product) {
    const bp = asLow(product, "chrome");
    if (bp === "firefox") return `<svg width="15" height="15" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#fff1e6"/><circle cx="12" cy="12" r="8.2" fill="none" stroke="#ea580c" stroke-width="2.5"/><path d="M12 6.5a5.5 5.5 0 1 1-4.8 8.2" fill="none" stroke="#f97316" stroke-width="2.1" stroke-linecap="round"/><circle cx="12" cy="12" r="2.5" fill="#ea580c"/></svg>`;
    if (bp === "safari") return `<svg width="15" height="15" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#e0f2fe"/><circle cx="12" cy="12" r="8.2" fill="none" stroke="#0284c7" stroke-width="2.3"/><polygon points="15.8,8.2 13.4,13.4 8.2,15.8 10.6,10.6" fill="#ef4444"/></svg>`;
    if (bp === "edge") return `<svg width="15" height="15" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#ecfeff"/><circle cx="12" cy="12" r="8.2" fill="none" stroke="#0891b2" stroke-width="2.5"/><path d="M8.5 13.5c0-2.4 2-4.2 4.6-4.2 1.7 0 3 .7 3.8 1.8" fill="none" stroke="#0e7490" stroke-width="2.2" stroke-linecap="round"/></svg>`;
    return `<svg width="15" height="15" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#e3f4ff"/><circle cx="12" cy="12" r="8.2" fill="none" stroke="#11a3fd" stroke-width="2.5"/><circle cx="12" cy="12" r="3.3" fill="#11a3fd"/></svg>`;
  }

  function inferRegion(p) {
    const geo = getProfileGeo(p);
    const cc = asLow(geo?.countryCode);
    if (cc) {
      if (cc === "gb" || cc === "uk") return "uk";
      if (cc === "vn") return "vn";
      if (cc === "us" || cc === "ca") return "us";
      if (cc === "de" || cc === "at" || cc === "ch") return "de";
      if (cc === "jp") return "jp";
      if (cc === "sg") return "sg";
      if (cc === "cn" || cc === "hk" || cc === "tw") return "cn";
    }
    const px = p?.proxy && typeof p.proxy === "object" ? p.proxy : {};
    const pxHost = asLow(px.host);
    const pxUser = asLow(px.username);
    if (!hasValidProxy(p)) {
      const tz = asLow(p?.status?.effectiveTimezone || p?.spoofing?.timezone?.value || p?.fingerprint?.timezone);
      const lang = asLow(p?.spoofing?.language || p?.fingerprint?.language);
      const s = `${tz} ${lang}`;
      if (s.includes("shanghai") || s.includes("zh-cn")) return "cn";
      if (s.includes("tokyo") || s.includes("ja")) return "jp";
      if (s.includes("berlin") || s.includes("de-")) return "de";
      if (s.includes("london") || s.includes("en-gb")) return "uk";
      if (s.includes("ho_chi_minh") || s.includes("vi-vn")) return "vn";
      if (s.includes("singapore")) return "sg";
      if (s.includes("america") || s.includes("en-us")) return "us";
      return "direct";
    }
    const hay = `${pxHost} ${pxUser}`;
    if (hay.includes("-vn") || hay.includes("vn.") || hay.includes("hanoi")) return "vn";
    if (hay.includes("jp") || hay.includes("tyo") || hay.includes("tokyo")) return "jp";
    if (hay.includes("de") || hay.includes("fra") || hay.includes("berlin")) return "de";
    if (hay.includes("uk") || hay.includes("gb") || hay.includes("lon")) return "uk";
    if (hay.includes("sg") || hay.includes("sin")) return "sg";
    if (hay.includes("cn") || hay.includes("hk")) return "cn";
    return "us";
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
    const stored = safeCssColor(safeGet(ex.tagColors, s, ""), "");
    if (stored) return stored;
    let h = 0;
    for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
    return TAG_PALETTE[h % TAG_PALETTE.length];
  }

  function closeAllMenus() {
    $$(".rx-menu.open, .popover.open").forEach((el) => el.classList.remove("open"));
    $$(".chain-node.is-open").forEach((el) => el.classList.remove("is-open"));
    hideTooltip();
  }

  function placeFloating(el, anchorOrPt, alignRight = false) {
    el.classList.add("open");
    const w = el.offsetWidth || el.getBoundingClientRect().width;
    const h = el.offsetHeight || el.getBoundingClientRect().height;
    let x = 0, y = 0;
    if (anchorOrPt instanceof Element) {
      const a = anchorOrPt.getBoundingClientRect();
      x = alignRight ? a.right - w : a.left;
      y = a.bottom + 6;
      if (y + h > window.innerHeight - 10) y = Math.max(10, a.top - h - 6);
    } else {
      x = anchorOrPt.x;
      y = anchorOrPt.y;
    }
    x = Math.max(8, Math.min(window.innerWidth - w - 8, x));
    y = Math.max(8, Math.min(window.innerHeight - h - 8, y));
    el.style.left = `${x}px`;
    el.style.top = `${y}px`;
  }

  // --------------------------------------------------------------------------
  // Roxy Rich Black Hover Tooltip
  // --------------------------------------------------------------------------
  function showTooltip(anchor, html) {
    clearTimeout(state.ttTimer);
    if (!anchor || !anchor.isConnected) return;
    if ($(".rx-menu.open, .popover.open")) return;
    state.ttAnchor = anchor;
    state.ttTimer = setTimeout(() => {
      if (!anchor || !anchor.isConnected || $(".rx-menu.open, .popover.open")) {
        hideTooltip();
        return;
      }
      const tt = $("#rx-tooltip");
      tt.innerHTML = html;
      tt.classList.add("show");
      const a = anchor.getBoundingClientRect();
      const r = tt.getBoundingClientRect();
      let x = a.left - 8;
      let y = a.top - r.height - 8;
      if (y < 8) y = a.bottom + 8;
      x = Math.max(8, Math.min(window.innerWidth - r.width - 8, x));
      tt.style.left = `${x}px`;
      tt.style.top = `${y}px`;
    }, 80);
  }

  function hideTooltip() {
    state.ttHoverSeq++;
    clearTimeout(state.ttTimer);
    state.ttAnchor = null;
    $("#rx-tooltip")?.classList.remove("show");
  }

  // --------------------------------------------------------------------------
  // Theme, Density & Sidebar State
  // --------------------------------------------------------------------------
  function applyTheme(t) {
    const v = ["light", "dim", "dark"].includes(t) ? t : "light";
    document.documentElement.setAttribute("data-theme", v);
    A.getExtras().theme = v;
    A.saveExtras();
    $$("[data-set-theme]").forEach((b) => b.classList.toggle("active", b.dataset.setTheme === v));
  }

  function applyDensity(d) {
    const v = ["compact", "normal", "relaxed"].includes(d) ? d : "normal";
    document.documentElement.setAttribute("data-density", v);
    A.getExtras().density = v;
    A.saveExtras();
    $$("[data-density]").forEach((b) => b.classList.toggle("primary", b.dataset.density === v));
  }

  function applySidebarCollapsed(flag) {
    $("#sidebar").classList.toggle("collapsed", Boolean(flag));
    A.getExtras().sidebarCollapsed = Boolean(flag);
    A.saveExtras();
  }

  // --------------------------------------------------------------------------
  // Data Refresh & Status Rendering (Preserving Open Dropdowns & Active Inputs)
  // --------------------------------------------------------------------------
  async function refreshAll(silent = true, isBackgroundPoll = false) {
    if (isBackgroundPoll && (state.resizingCol || $(".name-inline-input"))) return;
    try {
      const [profData, health, kernData] = await Promise.all([A.listProfiles(), A.getHealth(), A.listKernels()]);
      state.profiles = profData.profiles || [];
      state.recycleBin = profData.recycleBin || [];
      state.folders = profData.folders || [];
      state.health = health || {};
      state.kernels = kernData.kernels || [];

      renderFilterOptions();
      renderSavedViewTabs();
      renderShellStatus();
      renderWindowsTable();
      renderSecondaryDynamic();
      if (!silent) toast("列表与引擎状态已刷新");
    } catch (e) {
      if (!isBackgroundPoll) toast("刷新失败: " + e.message, "err");
    }
  }
  window.refreshProfiles = () => refreshAll(true, false);

  function renderShellStatus() {
    const h = state.health || {};
    $("#st-addr").textContent = `${h.host || "127.0.0.1"}:${h.port || 5055}`;
    if (h.name && asLow(h.name).includes("rust")) $("#hdr-engine-tag").textContent = "Rust";
    $("#legacy-dot")?.classList.toggle("hidden", !h.hasLegacyWorkspace);

    const cdbEl = $("#st-cdb");
    if (cdbEl) {
      cdbEl.textContent = h.hasCdb ? "已就绪" : "缺失";
      cdbEl.style.color = h.hasCdb ? "var(--green)" : "var(--red)";
    }

    const runCnt = Number.isFinite(h.runningCount)
      ? h.runningCount
      : state.profiles.filter((p) => p.status?.state === "Running").length;
    $("#st-running").textContent = `${runCnt} / ∞`;
    $$("#seg-meter .seg-cell").forEach((c, i) => c.classList.toggle("on", i < Math.min(5, runCnt)));

    const ch = state.kernels.filter((k) => asLow(k.engine, "chroma") !== "junglefox");
    const jf = state.kernels.filter((k) => asLow(k.engine) === "junglefox");
    if (ch.length && jf.length) {
      $("#hdr-kernel-summary").textContent = `Chroma ${ch[0].majorVersion || ""} · Junglefox ${jf[0].majorVersion || ""} · 无限窗口 →`;
    } else if (ch.length) {
      $("#hdr-kernel-summary").textContent = `离线 Chroma ${ch[0].majorVersion || ""} · 无限窗口 →`;
    } else if (jf.length) {
      $("#hdr-kernel-summary").textContent = `离线 Junglefox ${jf[0].majorVersion || ""} · 无限窗口 →`;
    } else {
      $("#hdr-kernel-summary").textContent = "未检测到本地内核 · 点击安装 →";
    }
    $("#nav-kernel-cnt").textContent = String(state.kernels.length);
    $("#nav-folder-cnt").textContent = String(state.folders.length);
    const liveIds = new Set(state.profiles.map((p) => p.id));
    const exSync = A.getExtras();
    if (exSync.sync && Array.isArray(exSync.sync.selectedIds)) {
      const pruned = exSync.sync.selectedIds.filter((id) => liveIds.has(id));
      if (pruned.length !== exSync.sync.selectedIds.length) {
        exSync.sync.selectedIds = pruned;
        A.saveExtras();
      }
      $("#nav-sync-tag").classList.toggle("hidden", pruned.length === 0);
    } else {
      $("#nav-sync-tag").classList.add("hidden");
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
        <span class="tab-close-x" data-del-view="${esc(v.id)}" title="删除视图">×</span>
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

  function matchesBaseSearch(p) {
    const q = $("#search-input").value.trim().toLowerCase();
    if (!q) return true;
    const tags = safeTagsList(p);
    if (q.startsWith("#")) return tags.some((t) => t.toLowerCase().includes(q.slice(1)));
    const geo = getProfileGeo(p);
    return [
      asStr(p.name), asStr(p.id), asStr(p.folder, "Default"),
      asStr(p.notes), asStr(p.proxy?.host), asStr(geo?.ip), ...tags,
    ].join(" ").toLowerCase().includes(q);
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
    const dir = state.sortDir === "asc" ? 1 : -1;
    list.sort((a, b) => {
      if (state.sortKey === "code") return dir * ((codeRank.get(a.id) || 0) - (codeRank.get(b.id) || 0));
      if (state.sortKey === "name") return dir * asStr(a.name).localeCompare(asStr(b.name), "zh-CN");
      if (state.sortKey === "folder") return dir * asStr(a.folder, "Default").localeCompare(asStr(b.folder, "Default"), "zh-CN");
      if (state.sortKey === "updated") return dir * (new Date(a.updatedAt || a.createdAt || 0).getTime() - new Date(b.updatedAt || b.createdAt || 0).getTime());
      // Default sort by createdAt / updatedAt order
      return dir * (new Date(a.createdAt || a.updatedAt || 0).getTime() - new Date(b.createdAt || b.updatedAt || 0).getTime());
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
    });
    if (state.lastTheadSig === sig && $("#profiles-thead").children.length) {
      return;
    }
    state.lastTheadSig = sig;
    const arrow = (key) => state.sortKey !== key
      ? `<span class="sort-ind">⇅</span>`
      : `<span class="sort-ind" style="color:var(--brand)">${state.sortDir === "asc" ? "▲" : "▼"}</span>`;

    $("#profiles-thead").innerHTML = `
      <tr>
        <th style="width:40px;text-align:center"><input type="checkbox" class="cb" id="cb-all" /></th>
        ${cols.map((c, idx) => {
          const w = safeColWidth(c.width);
          const isStickyRight = c.key === "other" && idx === cols.length - 1;
          const noteEye = c.key === "notes"
            ? ` <button class="micro-btn" id="btn-th-eye-notes" style="display:inline-grid;width:22px;height:22px;vertical-align:middle;color:${ex.showNotes ? "var(--brand)" : "var(--text-3)"}" title="切换显示 / 隐藏备注原文"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button>`
            : "";
          const thCls = [c.sortable ? "sortable" : "", isStickyRight ? "col-sticky-right" : ""].filter(Boolean).join(" ");
          return `
            <th style="width:${w}px;${c.key === "other" ? "text-align:right" : ""}"
                class="${thCls}" data-sort-col="${c.sortable ? esc(c.key) : ""}">
              ${esc(c.label)}${noteEye}${c.sortable ? arrow(c.key) : ""}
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

    $$("th[data-sort-col]", $("#profiles-thead")).forEach((th) => {
      if (!th.dataset.sortCol) return;
      th.addEventListener("click", (e) => {
        if (e.target.closest(".th-resizer, button")) return;
        const k = th.dataset.sortCol;
        if (state.sortKey === k) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
        else { state.sortKey = k; state.sortDir = "asc"; }
        renderWindowsTable();
      });
    });

    $$(".th-resizer", $("#profiles-thead")).forEach((handle) => {
      handle.addEventListener("mousedown", (e) => {
        e.preventDefault(); e.stopPropagation();
        state.resizingCol = true;
        const colKey = handle.dataset.resizeCol;
        const th = handle.closest("th");
        const startX = e.clientX, startW = th.getBoundingClientRect().width;
        handle.classList.add("resizing");
        const onMove = (ev) => {
          const nw = Math.max(70, Math.min(460, Math.round(startW + ev.clientX - startX)));
          th.style.width = `${nw}px`;
          const col = A.getExtras().columns.find((x) => x.key === colKey);
          if (col) col.width = nw;
        };
        const onUp = () => {
          state.resizingCol = false;
          handle.classList.remove("resizing");
          document.removeEventListener("mousemove", onMove);
          document.removeEventListener("mouseup", onUp);
          A.saveExtras();
        };
        document.addEventListener("mousemove", onMove);
        document.addEventListener("mouseup", onUp);
      });
    });
  }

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

    const list = getFilteredRows();
    const visSet = new Set(list.map((p) => p.id));
    for (const sid of Array.from(state.selected)) if (!visSet.has(sid)) state.selected.delete(sid);

    const totalPages = Math.max(1, Math.ceil(list.length / state.pageSize));
    if (state.page > totalPages) state.page = totalPages;
    const startIdx = (state.page - 1) * state.pageSize;
    const pageItems = list.slice(startIdx, startIdx + state.pageSize);

    $("#pg-total").textContent = `总计 ${list.length} 个`;
    $("#pg-jump").value = String(state.page);
    $("#pg-jump").max = String(totalPages);
    renderPager(totalPages);

    const tb = $("#profiles-tbody");
    const empty = $("#profiles-empty");
    if (!pageItems.length) {
      if (state.lastTbodyHtml !== "" || tb.children.length) {
        tb.innerHTML = "";
        state.lastTbodyHtml = "";
        if (state.ttAnchor && !state.ttAnchor.isConnected) hideTooltip();
      }
      $("#profiles-empty-title").textContent = isRecycle ? "回收站为空" : "暂无匹配的浏览器窗口";
      empty.classList.remove("hidden");
      syncCbAll([]);
      renderBatchBar();
      return;
    }
    empty.classList.add("hidden");

    const stableCodeMap = buildStableProfileCodeMap(isRecycle ? state.recycleBin : state.profiles);
    const nextTbodyHtml = pageItems.map((p, idx) => {
      const running = p.status?.state === "Running";
      const busy = state.busyIds.has(p.id);
      const pxTesting = state.testingProxyIds.has(p.id);
      const osFam = asLow(p.fingerprint?.os?.family, "windows") || "windows";
      const bp = asLow(p.fingerprint?.browser?.product, "chrome") || "chrome";
      const major = asStr(p.fingerprint?.browser?.major);
      const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
      const pxScheme = asLow(px.scheme, "none");
      const pxHost = asStr(px.host).trim();
      const pxPort = asStr(px.port);
      const hasPx = hasValidProxy(p);
      const badPx = hasIncompleteProxy(p);
      const region = inferRegion(p);
      const lat = safeGet(state.proxyLatency, p.id, null);
      const isFav = favSet.has(p.id);
      const colorMark = safeCssColor(safeGet(winColors, p.id, ""), "");
      const acct = accts.find((a) => a.profileId === p.id);
      const pid = esc(asStr(p.id));
      const codeTxt = `KM-${stableCodeMap.get(p.id) || (list.length - (startIdx + idx))}`;
      const nameStr = asStr(p.name, "Profile");
      const notesStr = asStr(p.notes);
      const folderStr = asStr(p.folder, "Default") || "Default";
      const tags = safeTagsList(p);

      const cellMap = Object.assign(Object.create(null), {
        code: () => `
          <td class="cell-noclip">
            <div class="chain-cell">
              <span class="code-id" data-act="copy-id" data-id="${pid}" title="点击复制窗口 ID">${esc(codeTxt)}</span>
              <div class="chain-track">
                <button type="button" class="chain-node" ${isRecycle ? "disabled title=\"回收站快照不可直接编辑，请先恢复\"" : `data-act="edit" data-id="${pid}" data-hover-node="os:${pid}"`}>
                  ${safeGet(OS_SVG, osFam, OS_SVG.windows)}
                </button>
                <span class="chain-dash"></span>
                <button type="button" class="chain-node" ${isRecycle ? "disabled title=\"回收站快照不可操作代理\"" : `data-act="proxy-menu" data-id="${pid}" data-hover-node="proxy:${pid}"`}>
                  ${pxTesting
                    ? `<svg class="spinning" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="var(--brand)" stroke-width="2.4"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg>`
                    : badPx
                      ? `<span style="color:var(--red);font-weight:700;font-size:13px" title="代理配置不完整">!</span>`
                      : flagSvg(region, 18)}
                </button>
                <span class="chain-dash"></span>
                <button type="button" class="chain-node ${acct ? "has-acct" : "plus"}" ${isRecycle ? "disabled title=\"回收站快照不可绑定账号\"" : `data-act="acct-menu" data-id="${pid}" data-hover-node="acct:${pid}"`}>
                  ${acct ? esc(asStr(acct.short || asStr(acct.platform).slice(0, 2)).toUpperCase()) : "+"}
                </button>
              </div>
            </div>
          </td>`,
        name: () => `
          <td>
            <div class="name-cell">
              ${colorMark ? `<span class="color-mark" style="background:${esc(colorMark)}"></span>` : ""}
              ${isFav && !isRecycle ? `<span class="fav-mark" title="已收藏">★</span>` : ""}
              <span class="name-text" ${isRecycle ? "" : `data-dbl-rename="${pid}"`} title="${esc(nameStr)}${isRecycle ? "" : "（双击原地改名）"}">${esc(nameStr)}</span>
              ${!isRecycle ? `
                <div class="row-hover-tools">
                  <button class="micro-btn" data-act="inspect" data-id="${pid}" title="查看详情与 2FA">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                  </button>
                </div>` : ""}
            </div>
          </td>`,
        action: () => isRecycle
          ? `<td class="cell-noclip"><button class="btn sm soft" data-act="restore" data-id="${pid}">↩ 恢复窗口</button></td>`
          : `<td class="cell-noclip">
              <div class="launch-wrap">
                <button class="launch-btn ${running ? "running" : ""}" data-act="${running ? "stop" : "start"}" data-id="${pid}" ${busy ? "disabled" : ""}>
                  ${busy
                    ? `<svg class="spinning" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3"><path d="M21 12a9 9 0 1 1-6.219-8.56"/></svg><span>${running ? "关闭中" : "打开中"}</span>`
                    : running
                      ? `<span class="pulse-dot"></span><span class="lbl-open">运行中</span><span class="lbl-close">关闭窗口</span>`
                      : `${browserSvg(bp)}<span>打开窗口</span>`}
                </button>
                ${running ? `<button class="micro-btn" data-act="auto" data-id="${pid}" title="CDP / Juggler 自动化接入"><svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--brand)" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg></button>` : ""}
              </div>
            </td>`,
        notes: () => `
          <td class="cell-noclip">
            <button class="note-btn ${notesStr ? "has-note" : ""}" ${isRecycle ? "disabled" : `data-act="quick-note" data-id="${pid}"`} title="${esc(notesStr || (isRecycle ? "回收站快照只读" : "点击添加备注"))}">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" style="flex-shrink:0"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="12" x2="12" y2="18"/><line x1="9" y1="15" x2="15" y2="15"/></svg>
              ${ex.showNotes ? `<span class="truncate" style="font-size:12px">${esc(notesStr || "-")}</span>` : ""}
            </button>
          </td>`,
        tags: () => `
          <td class="cell-noclip">
            <div class="tags-wrap" ${isRecycle ? "" : `data-act="quick-tag" data-id="${pid}"`} title="${tags.length ? esc("标签：" + tags.join("、") + (isRecycle ? "" : "（点击编辑）")) : (isRecycle ? "无标签" : "点击添加标签")}">
              ${tags.length
                ? tags.slice(0, 1).map((t) => `<span class="rx-tag"><span class="rx-tag-dot" style="background:${esc(tagColor(t))}"></span>${esc(t)}</span>`).join("") +
                  (tags.length > 1 ? `<span class="rx-tag">+${tags.length - 1}</span>` : "")
                : `<span class="tag-circle-btn"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/></svg></span>`}
            </div>
          </td>`,
        folder: () => `
          <td class="cell-noclip">
            <span class="proj-pill" ${isRecycle ? "" : `data-act="filter-proj" data-val="${esc(folderStr)}" title="点击按此项目筛选"`}>
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 12 12 17 22 12"/></svg>
              <span class="truncate">${esc(folderStr)}</span>
            </span>
          </td>`,
        updated: () => `<td class="mono" style="font-size:12px;color:var(--text-2)">${esc(fmtTime(p.updatedAt || p.createdAt))}</td>`,
        proxy: () => `<td class="mono" style="font-size:11.5px;color:${badPx ? "var(--red)" : "var(--text-2)"}">${hasPx ? `${esc(pxScheme.toUpperCase())} ${esc(pxHost)}:${esc(pxPort)}` : badPx ? `⚠ ${esc(pxScheme.toUpperCase())} 配置不完整` : "直连"}</td>`,
        kernel: () => `<td class="mono" style="font-size:11.5px;color:var(--text-2)">${esc(bp)} ${esc(major)} · ${esc(osFam)}</td>`,
        other: () => `
          <td class="cell-noclip${otherIsSticky ? " col-sticky-right" : ""}" style="text-align:right">
            <div class="other-actions">
              ${!isRecycle && lat ? `<span class="${lat.ok ? "lat-ok" : "lat-err"}">${esc(lat.label)}</span>` : ""}
              ${!isRecycle ? `<button class="micro-btn" data-act="test-proxy" data-id="${pid}" title="测试代理 IP">
                <svg class="${pxTesting ? "spinning" : ""}" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="${lat ? (lat.ok ? "var(--green)" : "var(--red)") : "currentColor"}" stroke-width="1.9"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/></svg>
              </button>` : ""}
              <button class="micro-btn" data-act="ctx" data-id="${pid}" title="更多操作（或直接右键此行）">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="12" cy="19" r="1.2"/></svg>
              </button>
            </div>
          </td>`,
      });

      const cls = state.flashIds.has(p.id) ? "is-flash" : "";
      return `
        <tr data-row-id="${pid}" class="${cls}">
          <td style="text-align:center"><input type="checkbox" class="cb row-cb" data-id="${pid}" data-idx="${idx}" /></td>
          ${cols.map((c) => hasOwn(cellMap, c.key) ? cellMap[c.key]() : "<td>-</td>").join("")}
        </tr>`;
    }).join("");

    const hasInlineInput = Boolean($(".name-inline-input", tb));
    if (hasInlineInput || nextTbodyHtml !== state.lastTbodyHtml || tb.children.length !== pageItems.length) {
      tb.innerHTML = nextTbodyHtml;
      state.lastTbodyHtml = nextTbodyHtml;
      if (state.ttAnchor && !state.ttAnchor.isConnected) hideTooltip();
    }
    syncRowSelectedClasses();

    syncCbAll(pageItems);
    renderBatchBar();
  }

  function syncCbAll(pageItems) {
    const cbAll = $("#cb-all");
    if (!cbAll) return;
    cbAll.checked = pageItems.length > 0 && pageItems.every((p) => state.selected.has(p.id));
    cbAll.indeterminate = !cbAll.checked && pageItems.some((p) => state.selected.has(p.id));
  }

  function syncRowSelectedClasses() {
    $$("#profiles-tbody tr").forEach((tr) => {
      const isSel = state.selected.has(tr.dataset.rowId);
      tr.classList.toggle("is-selected", isSel);
      const rcb = $(".row-cb", tr);
      if (rcb && rcb.checked !== isSel) rcb.checked = isSel;
    });
  }

  function renderBatchBar() {
    const cnt = state.selected.size;
    const isRec = state.activeTab === "recycle";
    const hasNormal = cnt > 0 && !isRec;
    $("#batch-cnt").textContent = String(cnt);
    $("#batch-bar").classList.toggle("open", cnt > 0);
    $("#batch-normal-1").classList.toggle("hidden", isRec);
    $("#batch-normal-2").classList.toggle("hidden", isRec);
    $("#batch-danger-grp").classList.toggle("hidden", isRec);
    $("#batch-recycle-grp").classList.toggle("hidden", !isRec);
    $("#btn-batch-start").classList.toggle("hidden", !hasNormal);
    $("#btn-batch-stop").classList.toggle("hidden", !hasNormal);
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
  function openProxyQuickMenu(anchor, id) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    closeAllMenus();
    state.pxMenuId = id;
    anchor.classList.add("is-open");

    const hasPx = hasValidProxy(p);
    const meta = safeGet(A.getExtras().proxyMeta, id, {});
    const hasRefresh = hasPx && Boolean(meta.refreshUrl);
    $("#pxm-refresh-btn").disabled = !hasRefresh;
    $("#pxm-refresh-btn").title = hasRefresh ? `动态刷新 URL：${meta.refreshUrl}` : "静态代理无需刷新，可在「编辑代理 IP」配置刷新 URL";
    $("#pxm-delete-btn").disabled = !hasPx && !hasIncompleteProxy(p);

    placeFloating($("#pop-proxy-menu"), anchor);
  }

  function openAccountQuickMenu(anchor, id) {
    closeAllMenus();
    state.acctMenuId = id;
    anchor.classList.add("is-open");
    const acct = (A.getExtras().accounts || []).find((a) => a.profileId === id);
    const has = Boolean(acct);
    $("#acm-bound-sep").classList.toggle("hidden", !has);
    $("#acm-copy-user").classList.toggle("hidden", !has);
    $("#acm-copy-2fa").classList.toggle("hidden", !has || !acct?.secret2fa);
    $("#acm-unbind").classList.toggle("hidden", !has);
    placeFloating($("#pop-acct-menu"), anchor);
  }

  // --------------------------------------------------------------------------
  // Roxy Authentic Row Right-Click Menu (Top 3 + Submenus + 8 Color Dots)
  // --------------------------------------------------------------------------
  function openContextMenu(e, id) {
    e.preventDefault(); e.stopPropagation();
    closeAllMenus();
    state.ctxId = id;
    const isRec = state.activeTab === "recycle";
    const p = (isRec ? state.recycleBin : state.profiles).find((x) => x.id === id);
    if (!p) return;
    const ex = A.getExtras();
    const isFav = (ex.favorites || []).includes(id);
    const curColor = safeCssColor(safeGet(ex.windowColors, id, ""), "");
    const running = p.status?.state === "Running";
    const hasRefresh = hasValidProxy(p) && Boolean(safeGet(ex.proxyMeta, id, {})?.refreshUrl);

    $("#ctx-normal-zone").classList.toggle("hidden", isRec);
    $("#ctx-recycle-zone").classList.toggle("hidden", !isRec);
    $("#ctx-fav-btn").classList.toggle("is-active", isFav);
    $("#ctx-fav-lbl").textContent = isFav ? "已收藏" : "收藏";
    $("#ctx-run-lbl").textContent = running ? "关闭窗口" : "打开窗口";
    $("#ctx-px-refresh").disabled = !hasRefresh;

    $("#ctx-color-dots").innerHTML = WIN_COLORS.map((c) => {
      const selected = curColor === c.val;
      if (!c.val) {
        return `<button type="button" class="ctx-color-dot none-dot" data-set-wcolor="" title="清除窗口标记色">${selected ? "✓" : ""}</button>`;
      }
      const safeCol = safeCssColor(c.val, "#11a3fd");
      return `<button type="button" class="ctx-color-dot" style="background:${esc(safeCol)}" data-set-wcolor="${esc(safeCol)}" title="标记为${esc(c.label)}">${selected ? "✓" : ""}</button>`;
    }).join("");

    const menu = $("#ctx-menu");
    placeFloating(menu, { x: e.clientX, y: e.clientY });
    const rect = menu.getBoundingClientRect();
    const flip = rect.right + 206 > window.innerWidth;
    $$(".ctx-submenu", menu).forEach((sub) => sub.classList.toggle("flip-left", flip));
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
    $("#ep-title").textContent = running ? `为[${shortName}]编辑代理 IP（运行中·只读）` : `为[${shortName}]编辑代理 IP`;
    $("#btn-ep-save").disabled = running;
    $("#btn-ep-save").textContent = running ? "请先关闭窗口" : "保存";
    if (running) toast("窗口运行中，请先关闭窗口再保存代理修改", "warn");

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
    $("#ep-refresh-url").value = asStr(meta.refreshUrl);
    $("#ep-tunnel").checked = px.useLocalTunnel !== false;
    $("#ep-udp").checked = px.webrtcSocks5Udp !== false;
    $("#ep-quic").checked = px.quicSocks5Udp !== false;
    $("#btn-ep-sync-geo").classList.add("hidden");

    const geo = getProfileGeo(p);
    $("#ep-test-out").innerHTML = geo
      ? `${flagSvg(inferRegion(p), 15)} <strong>${esc(asStr(geo.countryCode))}/${esc(asStr(geo.city))}</strong> · IP: <code>${esc(asStr(geo.ip))}</code> (${esc(fmtRelTime(geo.checkedAt))})`
      : "点击检测可实时获取出口 IP、地区、时区与延迟。";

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
    const pool = A.getExtras().proxyPool || [];
    openActionModal(`选择已有代理 IP (${profileIds.length} 个窗口)`, `
      <div style="display:flex;flex-direction:column;gap:8px;max-height:360px;overflow-y:auto">
        ${pool.length ? pool.map((px) => {
          const hasChecked = Boolean(px.checked) || px.ok === false || (Number(px.latency) > 0);
          const statusHtml = hasChecked
            ? (px.ok !== false
              ? `<span class="lat-ok">${px.latency ? esc(px.latency) + "ms" : "连通"}</span>`
              : `<span class="lat-err">失败</span>`)
            : `<span style="color:var(--text-4);font-size:11.5px">待测</span>`;
          return `
          <button type="button" class="s-card" data-pick-pool-id="${esc(px.id)}" style="text-align:left;cursor:pointer;padding:10px 12px;gap:4px">
            <div style="display:flex;justify-content:space-between;align-items:center">
              <strong class="mono" style="font-size:12.5px">[${esc(asStr(px.scheme, "socks5").toUpperCase())}] ${esc(asStr(px.host))}:${esc(asStr(px.port))}${px.username ? ` (${esc(asStr(px.username))})` : ""}</strong>
              ${statusHtml}
            </div>
            <div style="font-size:12px;color:var(--text-3)">${esc(asStr(px.region) || "未检测")} · ${esc(asStr(px.ip))} · ${esc(asStr(px.notes))}</div>
          </button>`;
        }).join("") : `<div style="color:var(--text-3);padding:20px;text-align:center">代理池为空，请先在「代理 IP」页面批量添加代理。</div>`}
      </div>
    `, () => closeMask("#modal-action"));

    $("#ma-body").onclick = async (e) => {
      const btn = e.target.closest("[data-pick-pool-id]");
      if (!btn) return;
      const px = pool.find((x) => x.id === btn.dataset.pickPoolId);
      if (!px) return;
      const check = validateProxyFields(px.scheme, px.host, px.port);
      if (!check.ok) return toast(check.error, "err");
      const ex = A.getExtras();
      let okCnt = 0;
      let failCnt = 0;
      let firstErr = "";
      for (const id of profileIds) {
        try {
          await A.patchProfileQuick(id, {
            proxy: {
              scheme: check.scheme, host: check.host, port: check.port,
              username: px.username || "", password: px.password || "",
              useLocalTunnel: true, webrtcSocks5Udp: true, quicSocks5Udp: true,
            },
          });
          ex.proxyMeta = ex.proxyMeta || Object.create(null);
          const ipVer = px.ipVersion || (check.host.includes(":") ? "ipv6" : "ipv4");
          safeSet(ex.proxyMeta, id, { ipVersion: ipVer, refreshUrl: px.refreshUrl || "" });
          if (px.ip) {
            A.cacheProxyGeo(id, {
              countryCode: asStr(px.region, "US").split("/")[0],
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
          failCnt++;
          if (!firstErr) firstErr = err.message;
        }
      }
      A.saveExtras();
      closeMask("#modal-action");
      if (okCnt && !failCnt) toast(`已为 ${okCnt} 个窗口绑定代理：${check.host}:${check.port}`);
      else if (okCnt && failCnt) toast(`成功绑定 ${okCnt} 个，失败 ${failCnt} 个（${firstErr}）`, "warn");
      else if (failCnt) toast(`绑定代理失败 (${failCnt} 个)：${firstErr}`, "err");
      await refreshAll(true);
    };
  }

  function openPickAccountModal(profileId) {
    const accts = A.getExtras().accounts || [];
    openActionModal("选择已有平台账号", `
      <div style="display:flex;flex-direction:column;gap:8px;max-height:340px;overflow-y:auto">
        ${accts.length ? accts.map((ac) => `
          <button type="button" class="s-card" data-pick-acct-id="${esc(ac.id)}" style="text-align:left;cursor:pointer;padding:10px 12px;gap:4px">
            <strong>🔑 ${esc(asStr(ac.platform))}</strong>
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

  async function startProf(id) {
    if (state.busyIds.has(id)) return false;
    state.busyIds.add(id);
    renderWindowsTable();
    const prof = state.profiles.find((x) => x.id === id);
    const bp = asLow(prof?.fingerprint?.browser?.product, "chrome");
    let ok = false;
    try {
      toast(bp === "firefox" ? "正在初始化 Juggler 通道并启动 Junglefox 内核..." : "正在加密写入 --kpp/opts 并启动 Chroma 内核...");
      await A.startProfile(id);
      toast(`浏览器窗口已打开：${asStr(prof?.name, id)}`);
      ok = true;
    } catch (e) {
      toast("启动失败: " + e.message, "err");
    } finally {
      state.busyIds.delete(id);
      await refreshAll(true);
    }
    return ok;
  }

  async function stopProf(id) {
    if (state.busyIds.has(id)) return false;
    state.busyIds.add(id);
    renderWindowsTable();
    let ok = false;
    try {
      await A.stopProfile(id);
      toast("已发送 Browser.close 并关闭窗口");
      ok = true;
    } catch (e) {
      toast("关闭失败: " + e.message, "err");
    } finally {
      state.busyIds.delete(id);
      await refreshAll(true);
    }
    return ok;
  }

  async function testOneProxy(id, silent = false) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return { ok: false, skipped: true };
    const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
    const pxScheme = asLow(px.scheme, "none") || "none";
    const pxHost = asStr(px.host).trim();
    const safeName = asStr(p.name, "Profile");
    if (pxScheme === "none") {
      safeSet(state.proxyLatency, id, { ok: true, label: "直连" });
      renderWindowsTable();
      if (!silent) toast(`${safeName}: Direct 直连模式`);
      return { ok: true, direct: true };
    }
    const v = validateProxyFields(pxScheme, pxHost, px.port);
    if (!v.ok) {
      safeSet(state.proxyLatency, id, { ok: false, label: "配置错误" });
      renderWindowsTable();
      if (!silent) toast(`✕ ${safeName}: ${v.error}`, "err");
      return { ok: false };
    }
    const testedSig = proxySig({
      scheme: v.scheme, host: v.host, port: v.port,
      username: asStr(px.username), password: asStr(px.password),
    });
    state.testingProxyIds.add(id);
    renderWindowsTable();
    try {
      const t0 = performance.now();
      const res = await A.testProxy({
        scheme: v.scheme, host: v.host, port: v.port,
        username: asStr(px.username), password: asStr(px.password), checkGeoip: true,
      });
      const cur = state.profiles.find((x) => x.id === id);
      if (!cur || proxySig(cur.proxy) !== testedSig) return { ok: false, stale: true };
      const ms = res.geo?.latencyMs || Math.max(1, Math.round(performance.now() - t0));
      safeSet(state.proxyLatency, id, { ok: Boolean(res.ok), label: res.ok ? `${ms}ms` : "失败" });
      if (res.ok && res.geo) A.cacheProxyGeo(id, res.geo);
      const last = (res.steps || []).slice(-1)[0];
      if (!silent) {
        toast(
          res.ok
            ? (res.geo ? `✓ ${safeName}: ${res.geo.countryCode || ""}/${res.geo.city || ""} (${res.geo.ip || ""}) · ${ms}ms` : `✓ ${safeName}: ${last ? last.detail : ms + "ms"}`)
            : `✕ ${safeName}: ${last ? last.detail : "代理连接失败"}`,
          res.ok ? "ok" : "err"
        );
      }
      return { ok: Boolean(res.ok) };
    } catch (e) {
      const cur = state.profiles.find((x) => x.id === id);
      if (cur && proxySig(cur.proxy) === testedSig) {
        safeSet(state.proxyLatency, id, { ok: false, label: "异常" });
      }
      if (!silent) toast("测速失败: " + e.message, "err");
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

  async function refreshDynamicProxyForProfile(id) {
    const meta = safeGet(A.getExtras().proxyMeta, id, {});
    if (!meta.refreshUrl) return toast("该代理为静态代理，未配置刷新 URL", "warn");
    await copyText(meta.refreshUrl, "刷新 URL");
    toast("已复制动态刷新 URL，正在重新检测当前出口 IP...");
    await testOneProxy(id);
  }

  async function testAllProxies() {
    if (!state.profiles.length) return toast("当前暂无窗口", "warn");
    if (state.testingAllProxies) return toast("批量代理检测正在进行中...", "warn");
    state.testingAllProxies = true;
    try {
      toast(`正在并发检测 ${state.profiles.length} 个窗口的代理节点...`);
      const results = await runBoundedPool(state.profiles, 4, (p) => testOneProxy(p.id, true));
      const okCnt = results.filter((r) => r?.ok).length;
      const failCnt = results.filter((r) => r && !r.ok && !r.skipped).length;
      toast(
        failCnt ? `代理检测完成：成功 ${okCnt} 个，失败 ${failCnt} 个` : `全部 ${okCnt} 个窗口代理检测通过`,
        failCnt ? "warn" : "ok"
      );
    } finally {
      state.testingAllProxies = false;
    }
  }

  async function quickCreateWindow() {
    if (state.quickCreating) return;
    const qp = A.getExtras().quickPrefs || {};
    let os = qp.os || "windows";
    let bp = qp.browser || "chrome";
    if (bp === "safari" && os !== "macos") os = "macos";
    if (bp === "firefox" && os === "android") {
      return toast("快速创建偏好冲突：Android 移动端不支持 Firefox (Junglefox)，请调整偏好", "err");
    }
    const folder = $("#flt-folder").value !== ALL_FOLDER ? $("#flt-folder").value : (qp.folder || "Default");
    let parsedPx = null;
    if (asStr(qp.proxy).trim()) {
      const det = A.parseProxyStringDetailed(qp.proxy);
      if (!det.ok) {
        return toast("快速创建已中止（拒绝静默直连）：" + det.error, "err");
      }
      parsedPx = det.value;
    }
    state.quickCreating = true;
    try {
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
      toast(`已快速创建 ${created.name} (${os})`);
      resetToAllWindowsTab();
      await refreshAll(true);
      if (qp.autoOpen) await startProf(created.id);
    } catch (e) {
      toast("快速创建失败: " + e.message, "err");
    } finally {
      state.quickCreating = false;
    }
  }

  async function deleteProfiles(ids) {
    if (!ids.length) return;
    if (!A.getExtras().skipRecycleConfirm && !confirm(`确认删除选中的 ${ids.length} 个窗口及其隔离缓存数据？（配置快照将保留在回收站）`)) return;
    let ok = 0;
    let fail = 0;
    let firstErr = "";
    for (const id of ids) {
      try {
        await A.moveToRecycle(id);
        state.selected.delete(id);
        ok++;
      } catch (e) {
        fail++;
        if (!firstErr) firstErr = e.message;
      }
    }
    if (ok && !fail) toast(`已删除 ${ok} 个窗口`, "warn");
    else if (ok && fail) toast(`已删除 ${ok} 个，失败 ${fail} 个（${firstErr}）`, "warn");
    else if (fail) toast(`删除失败 (${fail} 个)：${firstErr}`, "err");
    await refreshAll(true);
  }

  // --------------------------------------------------------------------------
  // Inline Rename, Quick Note, Quick Tag, Column Config
  // --------------------------------------------------------------------------
  function startInlineRename(id, span) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    if (p.status?.state === "Running") return toast("窗口运行中，请先关闭窗口再重命名", "warn");
    const origName = asStr(p.name, "Profile");
    const inp = document.createElement("input");
    inp.className = "name-inline-input";
    inp.value = origName;
    span.replaceWith(inp);
    inp.focus(); inp.select();
    let done = false;
    const commit = async (save) => {
      if (done) return; done = true;
      const next = inp.value.trim();
      if (save && next && next !== origName) {
        try {
          await A.patchProfileQuick(id, { name: next });
          toast(`已重命名为「${next}」`);
          return await refreshAll(true);
        } catch (e) {
          toast("重命名失败: " + e.message, "err");
        }
      }
      state.lastTbodyHtml = "";
      renderWindowsTable();
    };
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); commit(true); } else if (e.key === "Escape") commit(false); });
    inp.addEventListener("blur", () => commit(true));
  }

  function openQuickNote(id, anchor) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    if (p.status?.state === "Running") return toast("窗口运行中，请先关闭窗口再修改备注", "warn");
    closeAllMenus();
    state.popNoteId = id;
    $("#pop-note-input").value = asStr(p.notes);
    placeFloating($("#pop-note"), anchor);
    setTimeout(() => $("#pop-note-input").focus(), 30);
  }

  function openQuickTag(id, anchor) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    if (p.status?.state === "Running") return toast("窗口运行中，请先关闭窗口再修改标签", "warn");
    closeAllMenus();
    state.popTagId = id;
    renderQuickTagPopover(p);
    placeFloating($("#pop-tag"), anchor);
    setTimeout(() => $("#pop-tag-input").focus(), 30);
  }

  function renderQuickTagPopover(p) {
    const ex = A.getExtras();
    const cur = new Set(safeTagsList(p));
    const pool = Array.from(new Set([...Object.keys(ex.tagColors || {}), ...state.profiles.flatMap(safeTagsList)]));
    $("#pop-tag-existing").innerHTML = pool.map((t) => `
      <button type="button" class="rx-tag" data-toggle-tag="${esc(t)}" style="cursor:pointer;${cur.has(t) ? "border-color:var(--brand);background:var(--brand-soft)" : ""}">
        <span class="rx-tag-dot" style="background:${esc(tagColor(t))}"></span>${esc(t)}${cur.has(t) ? " ✓" : ""}
      </button>
    `).join("") || `<span style="font-size:12px;color:var(--text-4)">输入标签名按回车添加</span>`;
    $("#pop-tag-colors").innerHTML = TAG_PALETTE.map((c) => {
      const sc = safeCssColor(c, TAG_PALETTE[0]);
      return `<button type="button" class="swatch ${state.popTagColor === sc ? "active" : ""}" style="background:${esc(sc)}" data-pick-color="${esc(sc)}"></button>`;
    }).join("");
  }

  async function toggleTagOnProfile(id, tagName) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    const set = new Set(safeTagsList(p));
    if (set.has(tagName)) set.delete(tagName); else set.add(tagName);
    try {
      await A.patchProfileQuick(id, { tags: Array.from(set) });
      await refreshAll(true);
      const up = state.profiles.find((x) => x.id === id);
      if (up && $("#pop-tag").classList.contains("open")) renderQuickTagPopover(up);
    } catch (e) {
      toast("更新标签失败: " + e.message, "err");
    }
  }

  async function addTagToProfile(id, tagName) {
    const p = state.profiles.find((x) => x.id === id);
    if (!p) return;
    const set = new Set(safeTagsList(p));
    if (set.has(tagName)) {
      renderWindowsTable();
      if ($("#pop-tag").classList.contains("open")) renderQuickTagPopover(p);
      return toast(`标签「${tagName}」已存在，已保留并同步颜色`);
    }
    set.add(tagName);
    try {
      await A.patchProfileQuick(id, { tags: Array.from(set) });
      await refreshAll(true);
      const up = state.profiles.find((x) => x.id === id);
      if (up && $("#pop-tag").classList.contains("open")) renderQuickTagPopover(up);
    } catch (e) {
      toast("添加标签失败: " + e.message, "err");
    }
  }

  function renderColumnConfigPopover() {
    const ex = A.getExtras();
    applyDensity(ex.density || "normal");
    $("#col-cfg-list").innerHTML = ex.columns.map((c, idx) => `
      <div class="col-cfg-row">
        <label><input type="checkbox" class="cb" data-col-vis="${esc(c.key)}" ${c.visible ? "checked" : ""} ${c.key === "name" || c.key === "action" ? "disabled" : ""} /><span>${esc(c.label)}</span></label>
        <div style="display:inline-flex;gap:2px">
          <button class="micro-btn" data-col-move="${idx}:-1" ${idx === 0 ? "disabled" : ""}>↑</button>
          <button class="micro-btn" data-col-move="${idx}:1" ${idx === ex.columns.length - 1 ? "disabled" : ""}>↓</button>
        </div>
      </div>
    `).join("");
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

  function renderFingerprintOverview() {
    const fp = state.editingFp || {};
    const bp = $("#f-browser-product").value, os = $("#f-os").value;
    const sc = $("#f-px-scheme").value, h = $("#f-px-host").value.trim(), pt = $("#f-px-port").value;
    const pxCheck = validateProxyFields(sc, h, pt);
    const pxOverviewTxt = sc === "none"
      ? "Direct 直连"
      : pxCheck.ok
        ? `${sc.toUpperCase()} ${pxCheck.host}:${pxCheck.port}`
        : `⚠ ${sc.toUpperCase()} 配置不完整`;
    const rows = [
      ["浏览器内核", `${bp.toUpperCase()} ${asStr(fp.browser?.major)} (${bp === "firefox" ? "Junglefox" : "Chroma"})`],
      ["操作系统", `${os} · ${$("#f-platform").value || asStr(fp.os?.platform, "-")}`],
      ["代理通道", pxOverviewTxt],
      ["屏幕分辨率", `${$("#f-scr-w").value} × ${$("#f-scr-h").value}`],
      ["CPU / 内存", `${$("#f-hw").value} 核 / ${$("#f-mem").value || "隐藏"} GB`],
      ["WebRTC", $("#f-webrtc-mode").value.toUpperCase()],
      ["Canvas / WebGL", `${$("#f-canvas").value} / ${$("#f-webgl").value}`],
      ["GPU 渲染器", $("#f-gpu-renderer").value.trim() || asStr(fp.webglMeta?.renderer, "-")],
    ];
    $("#fp-overview-list").innerHTML = rows.map(([k, v]) => `<div class="fp-ov-row"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join("");

    const box = $("#fp-consistency-box");
    const warns = [];
    if (bp === "firefox" && calcFirefoxProxyRoutesLocalSocks(bp, sc, $("#f-px-tunnel").checked, $("#f-px-user").value, $("#f-px-pass").value)) {
      warns.push("Junglefox 中继代理下已自动阻断 WebRTC 防漏");
    }
    if ($("#f-webgl").value === "noise") warns.push("WebGL 噪声模式部分检测站可能提示加噪");
    if (warns.length) {
      box.style.color = "var(--amber-text)";
      box.textContent = "⚠ " + warns.join("；");
    } else {
      box.style.color = "var(--green)";
      box.textContent = "✓ 参数与内核完全对齐";
    }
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
        $("#f-ua").value = asStr(fp.userAgent?.full);
      } else if (preserveManualUa && !$("#f-ua").value.trim()) {
        $("#f-ua").value = manualUaSnapshot;
      }
      $("#f-platform").value = asStr(fp.os?.platform, "Win32");
      $("#f-scr-w").value = fp.screen?.width || 1920;
      $("#f-scr-h").value = fp.screen?.height || 1080;
      $("#f-hw").value = fp.hardwareConcurrency || 8;
      $("#f-mem").value = fp.deviceMemory ?? "";
      $("#f-touch").value = fp.maxTouchPoints ?? 0;
      snapshotEditorInitial();
      renderFingerprintOverview();
      if (!silent) toast(`已同步生成 ${osFamily} · ${browserProduct} 真实硬件指纹`);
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

  async function openEditor(id = null, presetFp = null, tab = "basic") {
    closeAllMenus();
    const openSeq = ++state.editorOpenSeq;
    state.fpReqSeq++;
    state.edTestSeq++;
    state.pendingFpPromise = null;
    state.pendingFpKey = "";
    state.lastProxyGeo = null;
    state.lastProxyGeoKey = "";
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
        $("#f-folder").value = $("#flt-folder").value !== ALL_FOLDER ? $("#flt-folder").value : "Default";
        $("#f-tags").value = "";
        $("#f-notes").value = "";
        $("#f-os").value = initOs;
        $("#f-browser-product").value = initBp;
        $("#f-kernel").value = "";

        $("#f-ua").value = asStr(fp.userAgent?.full);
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
        $("#f-mem").value = fp.deviceMemory ?? "";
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
        $("#f-px-refresh-url").value = "";
        $("#f-px-tunnel").checked = true; $("#f-px-udp").checked = true; $("#f-px-quic-udp").checked = true;
        $("#f-start-page").value = "about:blank";
        $("#f-pwd-mgr").value = "enabled";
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
        if (isRunning) toast("该窗口正在运行中（当前为只读预览，请先关闭窗口再保存修改）", "warn");

        $("#f-id").value = asStr(p.id);
        $("#f-name").value = safeName;
        $("#f-folder").value = asStr(p.folder, "Default") || "Default";
        $("#f-tags").value = safeTagsList(p).join(", ");
        $("#f-notes").value = asStr(p.notes);
        $("#f-os").value = asLow(fp.os?.family, "windows") || "windows";
        $("#f-browser-product").value = asLow(fp.browser?.product, "chrome") || "chrome";
        $("#f-kernel").value = asStr(bs.kernelId);
        $("#f-ua").value = asStr(fp.userAgent?.full);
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
        $("#f-mem").value = sp.deviceMemory?.value ?? fp.deviceMemory ?? "";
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
        $("#f-px-refresh-url").value = asStr(safeGet(ex.proxyMeta, id, {})?.refreshUrl);
        $("#f-px-tunnel").checked = px.useLocalTunnel !== false;
        $("#f-px-udp").checked = px.webrtcSocks5Udp !== false;
        $("#f-px-quic-udp").checked = px.quicSocks5Udp !== false;
        $("#f-start-page").value = asStr(bs.startPage, "about:blank") || "about:blank";
        $("#f-pwd-mgr").value = asStr(bs.passwordManager, "enabled") || "enabled";
        $("#f-args").value = (Array.isArray(bs.arguments) ? bs.arguments.map((a) => asStr(a)).filter(Boolean) : []).join("\n");
        $("#f-headless").checked = Boolean(bs.headless);
        const bound = (ex.accounts || []).find((a) => a.profileId === id);
        $("#f-account-id").value = bound?.id || "";
      }
      snapshotEditorInitial();
      syncKernelSelectionForBrowser();
      syncEditorSegRadios();
      renderFingerprintOverview();
      $$("#drawer-editor .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.ftab === tab));
      $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === tab));
      openMask("#drawer-editor");
    } catch (e) {
      if (openSeq !== state.editorOpenSeq) return;
      toast("加载配置失败: " + e.message, "err");
    }
  }

  async function saveEditorProfile() {
    if (state.savingEditor) return;
    const id = $("#f-id").value;
    if (id && state.editingProfile?.status?.state === "Running") {
      return toast("窗口运行中，请先关闭窗口再保存配置修改", "warn");
    }

    // Fail-Closed proxy validation BEFORE any API call or fingerprint wait!
    const pxVal = validateProxyFields($("#f-px-scheme").value, $("#f-px-host").value, $("#f-px-port").value);
    if (!pxVal.ok) {
      toast(pxVal.error, "err");
      $$("#drawer-editor .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.ftab === "proxy"));
      $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === "proxy"));
      if (pxVal.field === "host") $("#f-px-host")?.focus();
      else if (pxVal.field === "port") $("#f-px-port")?.focus();
      return;
    }

    const openSeq = state.editorOpenSeq;
    state.savingEditor = true;
    const saveBtn = $("#btn-save-profile");
    if (saveBtn) saveBtn.disabled = true;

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
        catch (e) { return toast("生成匹配指纹失败: " + e.message, "err"); }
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
      folder: $("#f-folder").value.trim() || "Default",
      tags: $("#f-tags").value.split(/[,，]/).map((s) => s.trim()).filter(Boolean),
      notes: $("#f-notes").value,
      fingerprint: fp,
      spoofing: {
        canvas: $("#f-canvas").value,
        webgl: $("#f-webgl").value,
        audio: $("#f-audio").value,
        webglMeta: { mode: $("#f-webgl-meta-mode").value, vendor: $("#f-gpu-vendor").value.trim() || null, renderer: $("#f-gpu-renderer").value.trim() || null },
        webgpu: { mode: $("#f-wgpu-block").checked ? "block" : "automatic", block: $("#f-wgpu-block").checked },
        webrtc: { mode: $("#f-webrtc-mode").value, publicIp: $("#f-webrtc-ip").value.trim() },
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

    const saved = id ? await A.updateProfile(id, payload) : await A.createProfile(payload);
      const ex = A.getExtras();
      ex.proxyMeta = ex.proxyMeta || Object.create(null);
      if (pxVal.scheme === "none") {
        safeDel(ex.proxyMeta, saved.id);
        safeDel(state.proxyLatency, saved.id);
        A.cacheProxyGeo(saved.id, null);
      } else {
        const ipVer = pxVal.host.includes(":") ? "ipv6" : "ipv4";
        const refUrl = $("#f-px-refresh-url").value.trim();
        if (refUrl || ipVer === "ipv6") {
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
      toast(id ? "已保存配置修改" : `新窗口创建成功：${asStr(saved.name)}`);
      await refreshAll(true);
    } catch (e) {
      toast("保存失败: " + e.message, "err");
    } finally {
      state.savingEditor = false;
      const isStillRunning = Boolean($("#f-id").value && state.editingProfile?.status?.state === "Running");
      if (saveBtn) saveBtn.disabled = isStillRunning;
    }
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
      const circ = 2 * Math.PI * 13;
      const period = t.period || 30;
      const codeDisp = t.valid ? `${t.code.slice(0, Math.ceil(t.code.length / 2))} ${t.code.slice(Math.ceil(t.code.length / 2))}` : t.code;
      acctHtml = `
        <div class="sec-card">
          <div class="sec-title"><span>平台账号 · ${esc(asStr(acct.platform))}</span></div>
          <div class="kv-list">
            <div class="kv-row"><span>账号</span><strong style="cursor:pointer" data-insp-copy="${esc(asStr(acct.username))}" data-insp-label="登录账号">${esc(asStr(acct.username))} 📋</strong></div>
            <div class="kv-row"><span>密码</span><strong style="cursor:pointer" data-insp-copy="${esc(asStr(acct.password))}" data-insp-label="密码">•••••••• 📋</strong></div>
          </div>
          ${acct.secret2fa ? `
            <div class="totp-card" data-totp-secret="${esc(asStr(acct.secret2fa))}">
              <div><div style="font-size:11px;color:var(--text-3)">动态 2FA 验证码（点击复制）</div><div class="totp-code" style="cursor:pointer" data-insp-copy-totp="1">${esc(codeDisp)}</div></div>
              <div style="display:flex;align-items:center;gap:6px"><span class="mono totp-rem" style="font-size:12px;color:var(--text-3)">${t.remaining}s</span><svg class="totp-ring" viewBox="0 0 32 32"><circle class="totp-ring-bg" cx="16" cy="16" r="13"/><circle class="totp-ring-fg" cx="16" cy="16" r="13" stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${(circ * (1 - t.remaining / period)).toFixed(1)}"/></svg></div>
            </div>` : ""}
        </div>`;
    }

    if (seq !== state.inspReqSeq || state.inspId !== id) return;

    $("#insp-title").innerHTML = esc(asStr(p.name, "Profile"));
    $("#btn-insp-launch").textContent = running ? "⏹ 关闭窗口" : "▶ 打开窗口";
    $("#btn-insp-launch").className = running ? "btn danger sm" : "btn primary sm";

    // Proxy status: never report "Direct 直连" when a proxy is configured!
    const pxTitle = badPx
      ? `⚠ ${esc(pxScheme.toUpperCase())} 代理配置不完整`
      : !hasPx
        ? "Direct 直连"
        : geo
          ? `${esc(asStr(geo.countryCode))}/${esc(asStr(geo.city))}`
          : `${esc(pxScheme.toUpperCase())} 代理（未检测）`;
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

    $("#insp-body").innerHTML = `
      <div class="insp-hero">
        <div style="display:flex;align-items:center;justify-content:space-between">
          <div style="display:flex;align-items:center;gap:10px">${flagSvg(inferRegion(p), 34)}<div><strong${badPx ? ' style="color:var(--red)"' : ""}>${pxTitle}</strong><div class="mono" style="font-size:11.5px;color:var(--text-3)">${pxSub}</div></div></div>
          <button class="btn xs" id="btn-insp-edit-px">编辑代理</button>
        </div>
        <div class="insp-ip">${esc(pxIpMain)}</div>
      </div>
      ${acctHtml}
      <div class="sec-card">
        <div class="sec-title"><span>硬件与反检测指纹（生效配置）</span></div>
        <div class="kv-list">
          <div class="kv-row"><span>浏览器 / 内核</span><strong>${esc(asStr(fp.browser?.product, "chrome"))} ${esc(asStr(fp.browser?.major))}</strong></div>
          <div class="kv-row"><span>操作系统</span><strong>${esc(asStr(fp.os?.family, "windows"))} · ${esc(asStr(fp.os?.platform))}</strong></div>
          <div class="kv-row"><span>分辨率 / CPU</span><strong>${esc(effScr)} · ${esc(effHw)}</strong></div>
          <div class="kv-row"><span>时区 / 语言</span><strong>${esc(effTz)} · ${esc(effLang)}</strong></div>
          <div class="kv-row"><span>GPU</span><strong style="max-width:260px">${esc(effGpu)}</strong></div>
          <div class="kv-row"><span>Canvas / WebGL / Audio</span><strong>${esc(asStr(sp.canvas, "-"))} / ${esc(asStr(sp.webgl, "-"))} / ${esc(asStr(sp.audio, "-"))}</strong></div>
        </div>
      </div>`;
    openMask("#drawer-inspector");
  }

  // --------------------------------------------------------------------------
  // Secondary Sub-Views & Action Modals (Filter-Isolated & XSS-Hardened)
  // --------------------------------------------------------------------------
  function openActionModal(title, html, onConfirm) {
    $("#ma-title").textContent = title;
    $("#ma-body").innerHTML = html;
    $("#ma-body").onclick = null;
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
        <div style="display:flex;justify-content:space-between;align-items:center"><strong>📚 ${esc(name)}</strong><span class="nav-tag">${counts[name]} 个窗口</span></div>
        <div style="font-size:12px;color:var(--text-3)">独立浏览器数据目录隔离，支持按项目快速筛选</div>
        <div style="display:flex;gap:6px;margin-top:4px">
          <button class="btn sm soft" style="flex:1" data-act="filter-proj" data-val="${esc(name)}">查看该项目窗口</button>
          ${name !== "Default" && counts[name] === 0 ? `<button class="btn sm danger" data-del-proj="${esc(name)}">删除</button>` : ""}
        </div>
      </div>`).join("") || `<div class="empty-state">暂无项目分组</div>`;
  }

  function renderProxiesView() {
    const pool = A.getExtras().proxyPool || [];
    const seen = new Set();
    const rows = [];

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
      const statusCell = hasChecked
        ? (px.ok !== false
          ? `<span class="lat-ok">${px.latency ? esc(px.latency) + "ms" : "连通"}</span>`
          : `<span class="lat-err">失败</span>`)
        : `<span style="color:var(--text-4)">待测</span>`;
      const hostDisp = cleanH.includes(":") ? `[${cleanH}]:${pt}` : `${cleanH}:${pt}`;
      rows.push(`
        <tr>
          <td><span class="nav-tag">${esc(sc.toUpperCase())}</span></td>
          <td class="mono" style="font-size:12px" title="${esc(u ? `${u}@${hostDisp}` : hostDisp)}">${esc(hostDisp)}${u ? ` <span style="color:var(--text-3);font-size:11px">(${esc(u)})</span>` : ""}</td>
          <td>${esc(asStr(px.region) || "-")} <span class="mono" style="color:var(--text-3);font-size:11px">${esc(asStr(px.ip))}</span></td>
          <td>${statusCell}</td>
          <td>${bound.length ? bound.map((b) => `<span class="rx-tag">${esc(asStr(b.name, "Profile"))}</span>`).join(" ") : `<span style="color:var(--text-4)">未绑定</span>`}</td>
          <td style="color:var(--text-3)">${esc(asStr(px.notes) || "-")}</td>
          <td class="col-sticky-right" style="text-align:right">
            <button class="btn xs" data-px-test="${esc(px.id)}">测活</button>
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
      const hostDisp = cleanH.includes(":") ? `[${cleanH}]:${pt}` : `${cleanH}:${pt}`;
      const statusHtml = badRow
        ? `<span class="lat-err">配置异常</span>`
        : lat
          ? `<span class="${lat.ok ? "lat-ok" : "lat-err"}">${esc(lat.label)}</span>`
          : `<span style="color:var(--text-4)">待测</span>`;
      rows.push(`
        <tr>
          <td><span class="nav-tag">${esc(sc.toUpperCase())}</span></td>
          <td class="mono" style="font-size:12px" title="${esc(u ? `${u}@${hostDisp}` : hostDisp)}">${esc(hostDisp)}${u ? ` <span style="color:var(--text-3);font-size:11px">(${esc(u)})</span>` : ""}</td>
          <td>${geo ? `${esc(asStr(geo.countryCode))}/${esc(asStr(geo.city))}` : "-"} <span class="mono" style="color:var(--text-3);font-size:11px">${esc(asStr(geo?.ip))}</span></td>
          <td>${statusHtml}</td>
          <td>${boundProfs.map((b) => `<span class="rx-tag">${esc(asStr(b.name, "Profile"))}</span>`).join(" ")}</td>
          <td style="color:var(--text-3)">${esc(asStr(p.folder, "Default"))}</td>
          <td class="col-sticky-right" style="text-align:right">
            <button class="btn xs" data-px-prof-test="${esc(asStr(p.id))}">测活</button>
            <button class="btn xs ghost" data-px-prof-edit="${esc(asStr(p.id))}">编辑</button>
          </td>
        </tr>`);
    }

    $("#proxies-tbody").innerHTML = rows.join("") || `<tr><td colspan="7" style="text-align:center;color:var(--text-3);padding:40px">暂无已配置代理 IP，点击右上角「批量添加代理 IP」或在窗口国旗菜单中配置。</td></tr>`;
  }

  async function renderAccountsView() {
    const seq = ++state.acctRenderSeq;
    const accts = A.getExtras().accounts || [];
    const cards = await Promise.all(accts.map(async (ac) => {
      const t = await A.computeTotp(ac.secret2fa);
      const prof = state.profiles.find((p) => p.id === ac.profileId);
      const circ = 2 * Math.PI * 13;
      const period = t.period || 30;
      const codeDisp = t.valid ? `${t.code.slice(0, Math.ceil(t.code.length / 2))} ${t.code.slice(Math.ceil(t.code.length / 2))}` : t.code;
      return `
        <div class="s-card">
          <div style="display:flex;justify-content:space-between;align-items:center"><strong>🔑 ${esc(asStr(ac.platform))}</strong>${prof ? `<span class="proj-pill">${esc(asStr(prof.name))}</span>` : `<span style="font-size:11.5px;color:var(--text-4)">未绑定</span>`}</div>
          <div style="font-size:12px;color:var(--text-2)" class="truncate">${esc(asStr(ac.username))}</div>
          <div class="totp-card" data-totp-secret="${esc(asStr(ac.secret2fa))}">
            <div><div style="font-size:10.5px;color:var(--text-3)">实时 2FA 验证码</div><div class="totp-code" style="font-size:19px">${esc(codeDisp)}</div></div>
            <div style="display:flex;align-items:center;gap:6px"><span class="mono totp-rem" style="font-size:11.5px;color:var(--text-3)">${t.remaining}s</span><svg class="totp-ring" viewBox="0 0 32 32"><circle class="totp-ring-bg" cx="16" cy="16" r="13"/><circle class="totp-ring-fg" cx="16" cy="16" r="13" stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${(circ * (1 - t.remaining / period)).toFixed(1)}"/></svg></div>
          </div>
          <div style="display:flex;gap:6px"><button class="btn xs" data-ac-u="${esc(ac.id)}">复制账号</button><button class="btn xs" data-ac-p="${esc(ac.id)}">复制密码</button><button class="btn xs soft" data-ac-2="${esc(ac.id)}">复制 2FA</button><button class="btn xs danger" style="margin-left:auto" data-ac-d="${esc(ac.id)}">删除</button></div>
        </div>`;
    }));
    if (seq !== state.acctRenderSeq) return;
    $("#accounts-grid").innerHTML = cards.join("") || `<div class="empty-state">暂无平台账号，点击右上角「添加平台账号」管理登录凭证与实时 2FA。</div>`;
  }

  function renderExtensionsView() {
    const ex = A.getExtras();
    $("#bm-tree").innerHTML = (ex.bookmarks || []).map((b) => `<div class="bm-item"><span>🔖</span><strong class="truncate" style="max-width:160px">${esc(asStr(b.title))}</strong><span class="bm-url">${esc(asStr(b.url))}</span><button class="micro-btn" data-del-bm="${esc(b.id)}">✕</button></div>`).join("");
    $("#ext-list").innerHTML = (ex.extensions || []).map((e) => `<div class="bm-item"><input type="checkbox" class="cb" data-toggle-ext="${esc(e.id)}" ${e.enabled ? "checked" : ""} /><div style="flex:1"><strong>${esc(asStr(e.name))}</strong><div class="mono" style="font-size:11px;color:var(--text-3)">${esc(asStr(e.desc))}</div></div><button class="micro-btn" data-del-ext="${esc(e.id)}">✕</button></div>`).join("") || `<div style="font-size:12px;color:var(--text-4);padding:12px">暂无本地扩展路径预设</div>`;
  }

  function renderSyncView() {
    const sync = A.getExtras().sync || { selectedIds: [] };
    const visIds = new Set(state.profiles.map((p) => p.id));
    sync.selectedIds = (sync.selectedIds || []).filter((id) => visIds.has(id));
    const sel = new Set(sync.selectedIds);
    $("#sync-checked-cnt").textContent = String(sel.size);
    const runSel = state.profiles.filter((p) => sel.has(p.id) && p.status?.state === "Running").length;
    $("#sync-status-pill").textContent = `${runSel} / ${sel.size} 运行中`;
    $("#sync-status-pill").className = runSel > 0 ? "nav-tag live" : "nav-tag";
    $("#sync-win-list").innerHTML = state.profiles.map((p) => `
      <div class="sync-win-row">
        <input type="checkbox" class="cb" data-sync-cb="${esc(p.id)}" ${sel.has(p.id) ? "checked" : ""} />
        <div style="flex:1;min-width:0">
          <div class="truncate" style="font-weight:600;font-size:12.5px">${esc(asStr(p.name, "Profile"))}</div>
          <div style="font-size:11px;color:${p.status?.state === "Running" ? "var(--green)" : "var(--text-4)"}">${p.status?.state === "Running" ? "● 运行中" : "○ 未打开"}</div>
        </div>
      </div>`).join("") || `<div style="padding:18px;text-align:center;color:var(--text-3);font-size:12px">暂无窗口</div>`;
  }

  function renderCdpSnippet() {
    const el = $("#cdp-snippet");
    if (!el) return;
    const origin = location.origin || "http://127.0.0.1:5055";
    el.textContent = `import json, os, urllib.request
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

  function renderCdpView() {
    renderCdpSnippet();
    const run = state.profiles.filter((p) => p.status?.state === "Running");
    $("#cdp-live-list").innerHTML = run.length ? run.map((p) => `
      <div style="display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-radius:8px;border:1px solid var(--border-brand-soft);background:var(--brand-soft)">
        <div><strong>${esc(asStr(p.name))}</strong> <span class="nav-tag">${esc(asStr(p.status?.automationProtocol, "cdp"))}</span><div class="mono" style="font-size:11.5px;color:var(--text-brand);margin-top:2px">${esc(asStr(p.status?.proxyWsEndpoint))}</div></div>
        <div style="display:flex;gap:6px"><button class="btn xs" data-copy-val="${esc(asStr(p.status?.proxyWsEndpoint))}">复制 WS</button><button class="btn xs primary" data-show-auto="${esc(p.id)}">详情 / 代码</button></div>
      </div>`).join("") : `<div style="color:var(--text-3);font-size:12.5px">暂无运行中窗口，请先在「窗口管理」打开至少一个窗口。</div>`;
  }

  let lastFps = [];
  async function renderFingerprintsView() {
    try {
      const res = await A.searchFingerprints({ osFamily: $("#fp-os").value, browserProduct: $("#fp-browser").value, q: $("#fp-query").value.trim() });
      lastFps = res.fingerprints || [];
      $("#fp-grid").innerHTML = lastFps.map((fp, i) => `
        <div class="s-card">
          <div style="display:flex;justify-content:space-between;align-items:center"><strong style="display:inline-flex;align-items:center;gap:6px">${safeGet(OS_SVG, asLow(fp.os?.family), "")} ${esc(asStr(fp.os?.family))} · ${esc(asStr(fp.browser?.product))} ${esc(asStr(fp.browser?.major))}</strong><span class="nav-tag">${esc(asStr(fp.screen?.width))}×${esc(asStr(fp.screen?.height))}</span></div>
          <div class="mono" style="font-size:11px;color:var(--text-2);min-height:28px">${esc(asStr(fp.webglMeta?.renderer, "-"))}</div>
          <div style="font-size:12px;color:var(--text-3)">${esc(asStr(fp.hardwareConcurrency))} 核 · ${fp.deviceMemory ? `${esc(asStr(fp.deviceMemory))}GB · ` : ""}${esc(String(fp.fonts?.length || 0))} 字体</div>
          <button class="btn sm soft" data-use-fp="${i}" data-fp-idx="${i}">用此指纹创建窗口</button>
        </div>`).join("") || `<div class="empty-state">未找到匹配的指纹模板</div>`;
    } catch (e) {
      toast("指纹检索失败: " + e.message, "err");
    }
  }

  function renderKernelsView() {
    $("#kernels-grid").innerHTML = state.kernels.map((k) => {
      const jf = asLow(k.engine) === "junglefox";
      const label = jf ? "Junglefox" : "Chroma";
      return `
        <div class="s-card">
          <div style="display:flex;justify-content:space-between;align-items:center">
            <strong style="display:inline-flex;align-items:center;gap:6px">${browserSvg(jf ? "firefox" : "chrome")} ${label} ${esc(asStr(k.majorVersion))} (${esc(asStr(k.id))})</strong>
            <span class="nav-tag live">${label} · ${esc(asStr(k.sizeMb, "0"))} MB</span>
          </div>
          <div style="font-size:12px;color:var(--text-2)">完整版本：${esc(asStr(k.fullVersion, "-"))} · 引擎：${jf ? "Firefox (Juggler)" : "Chromium (CDP)"}</div>
          <div class="mono" style="font-size:11px;color:var(--text-3);word-break:break-all">${esc(asStr(k.exePath))}</div>
        </div>`;
    }).join("") || `<div class="empty-state">未扫描到 Chroma / Junglefox 内核，请确认程序同级 kernels/ 目录完整或导入 .7z 安装包。</div>`;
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
    $("#auto-http").value = isJuggler ? "(Junglefox 使用 Juggler WebSocket RPC)" : `${location.origin}/cdp/${p.id}`;
    $("#auto-ws").value = asStr(p.status.proxyWsEndpoint);
    $("#auto-pw").value = isJuggler
      ? `import asyncio, json, websockets\n\n# Junglefox (Firefox) Juggler WebSocket RPC\nasync def main():\n    ws_url = "${location.origin.replace(/^http/, "ws")}/cdp/${p.id}"\n    async with websockets.connect(ws_url) as ws:\n        await ws.send(json.dumps({"id": 1, "method": "Browser.getVersion", "params": {}}))\n        print(await ws.recv())\n\nasyncio.run(main())`
      : `from playwright.sync_api import sync_playwright\n\nwith sync_playwright() as p:\n    browser = p.chromium.connect_over_cdp("${location.origin}/cdp/${p.id}")\n    page = browser.contexts[0].pages[0]\n    page.goto("https://example.com")\n    print(page.title())`;
    openMask("#modal-auto");
  }

  function openSettingsModal(tab = "appearance") {
    const ex = A.getExtras();
    applyTheme(ex.theme || "light");
    $("#set-confirm-del").checked = Boolean(ex.skipRecycleConfirm);
    $("#set-show-notes").checked = Boolean(ex.showNotes);
    const h = state.health || {};
    const rows = [
      ["引擎名称", `${h.name || "Kameleo Rust"} v${h.version || "2.1.1"}`, true],
      ["本地服务监听", `${h.host || "127.0.0.1"}:${h.port || 5055}`, true],
      ["本地 API 防护", "零 CORS + Origin/Host 严格校验 + 256-bit 会话 Token", true],
      ["SQLite 持久化", h.sqliteWal ? "WAL 高并发模式 (内联静态)" : "标准模式", true],
      ["c.db 画布与硬件库", h.hasCdb ? "已就绪 (777 硬件 / AES-256-CBC)" : "未检测到 c.db", Boolean(h.hasCdb)],
      ["代理与隧道引擎", h.pureRustSsh ? "100% Pure Rust (SOCKS5 TCP+UDP / QUIC / HTTP+TLS / russh)" : "兼容模式", true],
      ["HTTP/3 QUIC over SOCKS5 UDP", h.quicSocks5Udp ? "已支持 (Chroma 158+ 自动协商)" : "未启用", Boolean(h.quicSocks5Udp)],
      ["内核解压引擎", h.pureRust7z ? "100% Pure Rust (sevenz-rust)" : "7z.exe", true],
      ["内核运行模式", h.embeddedBundle ? "单文件内嵌自释放 (Zstd Overlay)" : "本地独立目录", true],
      ["当前内核目录", asStr(h.kernelsDir, "-"), true],
      ["已安装 Chroma 内核", `${h.chromaKernelCount ?? h.kernelCount ?? 0} 个${h.activeChromaVersion ? ` (v${h.activeChromaVersion})` : ""}`, (h.chromaKernelCount ?? h.kernelCount ?? 0) > 0],
      ["已安装 Junglefox 内核", `${h.junglefoxKernelCount || 0} 个${h.activeJunglefoxVersion ? ` (v${h.activeJunglefoxVersion})` : ""}`, (h.junglefoxKernelCount || 0) > 0],
      ["运行中窗口实例", `${h.runningCount || 0} / ∞`, true],
    ];
    $("#health-kv-list").innerHTML = rows.map(([k, v, ok]) => `<div class="kv-row"><span>${esc(k)}</span><strong class="${ok ? "ok" : ""}">${esc(v)}</strong></div>`).join("");
    $$("#settings-tabs .d-tab").forEach((b) => b.classList.toggle("active", b.dataset.stab === tab));
    $$("#modal-health .fpane").forEach((p) => p.classList.toggle("active", p.dataset.spane === tab));
    openMask("#modal-health");
  }

  function openCommandPalette() {
    closeAllMenus();
    $("#cmd-input").value = ""; state.cmdIndex = 0;
    renderCommandResults("");
    openMask("#modal-cmd");
    setTimeout(() => $("#cmd-input").focus(), 20);
  }

  function renderCommandResults(q) {
    const lq = q.trim().toLowerCase();
    const cmds = [
      { group: "快捷命令", label: "⚡ 快速创建窗口", meta: "Ctrl+Shift+N", run: () => quickCreateWindow() },
      { group: "快捷命令", label: "✨ 标准创建浏览器窗口", meta: "Ctrl+N", run: () => openEditor(null) },
      { group: "快捷命令", label: "📡 测试全部代理 IP", meta: "测活", run: () => testAllProxies() },
      { group: "快捷命令", label: "🔧 引擎状态体检", meta: "Diagnostics", run: () => openSettingsModal("engine") },
      { group: "快捷命令", label: "☀ 浅色 Light / ◐ 护眼 Dim / ☾ 深色 Dark", meta: "切换主题", run: () => $("#btn-theme-toggle").click() },
    ];
    const wins = state.profiles.map((p) => ({
      group: "窗口（回车打开 / 关闭）",
      label: `${p.status?.state === "Running" ? "🟢" : "⚪"} ${asStr(p.name, "Profile")}`,
      meta: asStr(p.folder, "Default"),
      run: () => (p.status?.state === "Running" ? stopProf(p.id) : startProf(p.id)),
    }));
    const all = [...cmds, ...wins].filter((x) => !lq || (x.label + " " + x.meta).toLowerCase().includes(lq)).slice(0, 12);
    state.cmdItems = all;
    if (state.cmdIndex >= all.length) state.cmdIndex = 0;
    let lg = "";
    $("#cmd-results").innerHTML = all.map((it, idx) => {
      const hdr = it.group !== lg ? `<div class="cmd-group-lbl">${esc(it.group)}</div>` : "";
      lg = it.group;
      return `${hdr}<button type="button" class="cmd-item ${idx === state.cmdIndex ? "selected" : ""}" data-cmd-idx="${idx}"><span>${esc(it.label)}</span><span class="cmd-meta">${esc(it.meta)}</span></button>`;
    }).join("") || `<div style="padding:20px;text-align:center;color:var(--text-3)">无匹配结果</div>`;
  }

  function switchNav(nav) {
    state.activeNav = nav;
    $$(".nav-item[data-nav]").forEach((b) => b.classList.toggle("active", b.dataset.nav === nav));
    $$(".page-view").forEach((v) => v.classList.toggle("active", v.id === "pv-" + nav));
    if (nav === "fingerprints") renderFingerprintsView();
    else if (nav === "kernels") renderKernelsView();
    else if (nav === "accounts") renderAccountsView();
    else if (nav === "extensions") renderExtensionsView();
    else if (nav === "sync") renderSyncView();
    else if (nav === "projects") renderProjectsView();
    else if (nav === "proxies") renderProxiesView();
    else if (nav === "cdp") renderCdpView();
    else if (nav === "cookies") {
      renderCookiesView();
      const selId = $("#ck-page-select")?.value;
      if (selId && state.cookiePageLoadedId !== selId) loadCookiesPageFor(selId);
    }
  }

  async function importLegacyWorkspace() {
    try {
      const res = await A.importLegacy();
      toast(`已从原版 Workspace 导入 ${res.count || 0} 个环境`);
      await refreshAll(true);
    } catch (e) {
      toast("导入失败: " + e.message, "err");
    }
  }

  // 1-second 2FA TOTP countdown updater (paused whenever neither Accounts view nor Inspector is visible)
  setInterval(async () => {
    const inspOpen = Boolean($("#drawer-inspector")?.classList.contains("open"));
    const acctVisible = state.activeNav === "accounts";
    if (!inspOpen && !acctVisible) return;
    const cards = [];
    if (acctVisible) cards.push(...$$("#pv-accounts [data-totp-secret]"));
    if (inspOpen) cards.push(...$$("#drawer-inspector [data-totp-secret]"));
    if (!cards.length) return;
    const circ = 2 * Math.PI * 13;
    for (const card of cards) {
      const secret = card.dataset.totpSecret;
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

  // --------------------------------------------------------------------------
  // Event Bindings (100% Delegated)
  // --------------------------------------------------------------------------
  function bindEvents() {
    document.addEventListener("click", (e) => {
      if (!e.target.closest(".rx-menu, .popover, #btn-ws-switcher, #btn-col-settings, #btn-tabs-settings, [data-act='ctx'], [data-act='proxy-menu'], [data-act='acct-menu'], [data-act='quick-note'], [data-act='quick-tag']")) {
        closeAllMenus();
      }
    });
    document.addEventListener("contextmenu", (e) => {
      if (!e.target.closest("input, textarea, pre, code, tr[data-row-id]")) e.preventDefault();
    });

    // Shell navigation
    $("#btn-brand-home").onclick = () => switchNav("windows");
    $("#btn-sidebar-toggle").onclick = () => applySidebarCollapsed(!$("#sidebar").classList.contains("collapsed"));
    $("#btn-new-profile").onclick = () => openEditor(null);
    $("#btn-banner-kernels").onclick = () => switchNav("kernels");
    $("#btn-health-check").onclick = () => openSettingsModal("engine");
    $("#btn-engine-diag").onclick = () => openSettingsModal("engine");
    $("#btn-nav-settings").onclick = () => openSettingsModal("appearance");
    $("#btn-nav-shortcuts").onclick = () => openSettingsModal("shortcuts");
    $("#btn-top-legacy").onclick = importLegacyWorkspace;
    $("#btn-nav-legacy").onclick = importLegacyWorkspace;
    $("#btn-cmd-palette").onclick = openCommandPalette;
    $("#btn-top-refresh").onclick = () => refreshAll(false);
    $("#btn-tb-refresh").onclick = () => refreshAll(false);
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
        <button class="ctx-item" data-pick-ws="${esc(f)}" style="${cur === f ? "color:var(--brand);font-weight:600" : ""}">
          <span>${f === ALL_FOLDER ? "全部项目" : esc(f)}</span>${cur === f ? `<span class="ctx-chev">✓</span>` : ""}
        </button>`).join("");
      placeFloating(pop, $("#btn-ws-switcher"), true);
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
    });

    $("#btn-tabs-settings").onclick = (e) => { e.stopPropagation(); $("#btn-col-settings").click(); };
    const openTagManagerModal = () => {
      const ex = A.getExtras();
      ex.tagColors = ex.tagColors || Object.create(null);
      const allTagNames = Array.from(new Set([...Object.keys(ex.tagColors), ...state.profiles.flatMap(safeTagsList)]));
      openActionModal("标签管理", `
        <div id="ma-tag-list" style="display:flex;flex-wrap:wrap;gap:7px">
          ${allTagNames.map((name) => {
            const col = safeCssColor(tagColor(name), TAG_PALETTE[0]);
            return `<span class="rx-tag"><span class="rx-tag-dot" style="background:${esc(col)}"></span>${esc(name)} <button type="button" class="tab-close-x" data-del-gtag="${esc(name)}" title="删除标签" style="border:none;background:transparent;cursor:pointer;padding:0">×</button></span>`;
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
        if (affected.length && !confirm(`标签「${tagName}」已绑定到 ${affected.length} 个窗口，确认删除该全局标签并从停止态窗口移除？`)) {
          return;
        }
        safeDel(ex.tagColors, tagName);
        A.saveExtras();
        let okCnt = 0;
        let failCnt = 0;
        for (const p of affected) {
          try {
            await A.patchProfileQuick(p.id, { tags: safeTagsList(p).filter((t) => t !== tagName) });
            okCnt++;
          } catch {
            failCnt++;
          }
        }
        if (affected.length) await refreshAll(true);
        else renderWindowsTable();
        toast(failCnt ? `已移除标签「${tagName}」（${okCnt} 个窗口已更新，${failCnt} 个运行中跳过）` : `已删除标签「${tagName}」`, failCnt ? "warn" : "ok");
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
    $("#btn-quick-prefs").onclick = () => {
      const qp = A.getExtras().quickPrefs || {};
      $("#qp-os").value = qp.os || "windows"; $("#qp-browser").value = qp.browser || "chrome";
      $("#qp-folder").value = qp.folder || "Default"; $("#qp-prefix").value = qp.prefix || "Quick";
      $("#qp-proxy").value = qp.proxy || ""; $("#qp-auto-open").checked = Boolean(qp.autoOpen);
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
      if (rawPx) {
        const det = A.parseProxyStringDetailed(rawPx);
        if (!det.ok) {
          $("#qp-proxy").focus();
          return toast("默认代理格式无效（拒绝静默降级直连）：" + det.error, "err");
        }
      }
      A.getExtras().quickPrefs = {
        os, browser,
        folder: $("#qp-folder").value.trim() || "Default", prefix: $("#qp-prefix").value.trim() || "Quick",
        proxy: rawPx, autoOpen: $("#qp-auto-open").checked,
      };
      A.saveExtras(); closeMask("#modal-quick-prefs"); toast("已保存快速创建偏好");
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
      closeAllMenus(); renderColumnConfigPopover(); placeFloating(pop, $("#btn-col-settings"), true);
    };
    $("#pop-columns").addEventListener("click", (e) => {
      const d = e.target.closest("[data-density]");
      if (d) { applyDensity(d.dataset.density); renderWindowsTable(); return; }
      const mv = e.target.closest("[data-col-move]");
      if (mv) {
        const [i, delta] = mv.dataset.colMove.split(":").map(Number);
        const cols = A.getExtras().columns;
        if (i + delta >= 0 && i + delta < cols.length) { [cols[i], cols[i + delta]] = [cols[i + delta], cols[i]]; A.saveExtras(); renderColumnConfigPopover(); renderWindowsTable(); }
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
    $("#btn-recycle-restore-all").onclick = async () => {
      let ok = 0, fail = 0, firstErr = "";
      for (const p of [...state.recycleBin]) {
        try { await A.restoreFromRecycle(p.id); ok++; }
        catch (err) { fail++; if (!firstErr) firstErr = err.message; }
      }
      if (ok && !fail) toast(`已恢复全部 ${ok} 个快照`);
      else if (ok && fail) toast(`已恢复 ${ok} 个，失败 ${fail} 个（${firstErr}）`, "warn");
      else if (fail) toast(`恢复失败 (${fail} 个)：${firstErr}`, "err");
      await refreshAll(true);
    };
    $("#btn-recycle-empty").onclick = async () => {
      if (!confirm("确认清空回收站快照？")) return;
      await A.emptyRecycleBin(); toast("回收站已清空", "warn"); await refreshAll(true);
    };

    // Table Hover Tooltips (Roxy Black Floating Cards)
    $(".table-scroll")?.addEventListener("scroll", hideTooltip, { passive: true });
    const tbody = $("#profiles-tbody");
    tbody.addEventListener("mouseover", async (e) => {
      const node = e.target.closest("[data-hover-node]");
      if (!node || !node.isConnected) return;
      const hoverSeq = ++state.ttHoverSeq;
      const idx = node.dataset.hoverNode.indexOf(":");
      const kind = node.dataset.hoverNode.slice(0, idx);
      const id = node.dataset.hoverNode.slice(idx + 1);
      const p = state.profiles.find((x) => x.id === id);
      if (!p) return;
      if (kind === "proxy") {
        const px = (p.proxy && typeof p.proxy === "object") ? p.proxy : {};
        const pxScheme = asLow(px.scheme, "none");
        const pxHost = asStr(px.host).trim();
        const pxPort = asStr(px.port);
        const geo = getProfileGeo(p);
        if (hasIncompleteProxy(p)) {
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc" style="color:#fca5a5">⚠ 代理配置不完整</span></div><div class="rx-tt-sub">端口或主机缺失，已启用 Fail-Closed 拦截</div>`);
        } else if (!hasValidProxy(p)) {
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">Direct 本机直连</span></div><div class="rx-tt-sub">点击可配置或选用代理 IP</div>`);
        } else {
          const region = inferRegion(p);
          const loc = geo ? `${esc(asStr(geo.countryCode))}/${esc(asStr(geo.city))}` : `${esc(pxScheme.toUpperCase())} 代理`;
          const ipTxt = geo?.ip ? `IP: ${esc(asStr(geo.ip))}` : `${esc(pxHost)}:${esc(pxPort)}`;
          const rel = fmtRelTime(geo?.checkedAt);
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">${flagSvg(region, 16)} ${loc}</span><span class="rx-tt-time">${esc(rel)}</span></div><div class="rx-tt-sub">${ipTxt}</div>`);
        }
      } else if (kind === "os") {
        const effScr = p.spoofing?.screen?.mode === "manual" ? p.spoofing.screen : p.fingerprint?.screen;
        const effRenderer = (p.spoofing?.webglMeta?.mode === "manual" && p.spoofing?.webglMeta?.renderer)
          ? p.spoofing.webglMeta.renderer
          : p.fingerprint?.webglMeta?.renderer;
        showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">${esc(asStr(p.fingerprint?.os?.family, "windows"))} · ${esc(asStr(p.fingerprint?.browser?.product, "chrome"))} ${esc(asStr(p.fingerprint?.browser?.major))}</span></div><div class="rx-tt-sub">${esc(asStr(effScr?.width, "-"))}×${esc(asStr(effScr?.height, "-"))} · ${esc(asStr(effRenderer).slice(0, 36))}</div>`);
      } else if (kind === "acct") {
        const ac = (A.getExtras().accounts || []).find((a) => a.profileId === id);
        if (!ac) showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">未绑定平台账号</span></div><div class="rx-tt-sub">点击快速绑定账号或管理 Cookie</div>`);
        else {
          const t = ac.secret2fa ? await A.computeTotp(ac.secret2fa) : null;
          if (hoverSeq !== state.ttHoverSeq || !node.isConnected) return;
          showTooltip(node, `<div class="rx-tt-top"><span class="rx-tt-loc">🔑 ${esc(asStr(ac.platform))}</span><span class="rx-tt-time">${t ? `2FA: ${esc(t.code)}` : ""}</span></div><div class="rx-tt-sub">${esc(asStr(ac.username))}</div>`);
        }
      }
    });
    tbody.addEventListener("mouseout", (e) => {
      if (e.target.closest("[data-hover-node]") && !e.relatedTarget?.closest?.("[data-hover-node]")) hideTooltip();
    });

    // Table Clicks, Double-Click Rename, Right-Click Context Menu
    tbody.addEventListener("click", async (e) => {
      const cb = e.target.closest(".row-cb");
      if (cb) {
        const idx = Number(cb.dataset.idx);
        const rows = $$(".row-cb", tbody);
        if (e.shiftKey && state.lastCheckedIdx >= 0 && state.lastCheckedIdx !== idx) {
          for (let i = Math.min(state.lastCheckedIdx, idx); i <= Math.max(state.lastCheckedIdx, idx); i++) {
            rows[i].checked = cb.checked;
            if (cb.checked) state.selected.add(rows[i].dataset.id); else state.selected.delete(rows[i].dataset.id);
          }
        } else {
          if (cb.checked) state.selected.add(cb.dataset.id); else state.selected.delete(cb.dataset.id);
        }
        state.lastCheckedIdx = idx;
        syncRowSelectedClasses(); renderBatchBar(); syncCbAll(rows.map((r) => ({ id: r.dataset.id })));
        return;
      }

      const actEl = e.target.closest("[data-act]");
      if (!actEl) return;
      const act = actEl.dataset.act, id = actEl.dataset.id || "";
      if (state.activeTab === "recycle" && !["restore", "ctx", "copy-id"].includes(act)) return;
      if (act === "proxy-menu") { e.stopPropagation(); openProxyQuickMenu(actEl, id); }
      else if (act === "acct-menu") { e.stopPropagation(); openAccountQuickMenu(actEl, id); }
      else if (act === "start") await startProf(id);
      else if (act === "stop") await stopProf(id);
      else if (act === "edit") await openEditor(id);
      else if (act === "inspect") await openInspector(id);
      else if (act === "copy-id") copyText(id, "窗口 ID");
      else if (act === "test-proxy") await testOneProxy(id);
      else if (act === "auto") showAutoModal(id);
      else if (act === "ctx") openContextMenu(e, id);
      else if (act === "quick-note") { e.stopPropagation(); openQuickNote(id, actEl); }
      else if (act === "quick-tag") { e.stopPropagation(); openQuickTag(id, actEl); }
      else if (act === "restore") { try { await A.restoreFromRecycle(id); toast("已按快照重建窗口"); await refreshAll(true); } catch (err) { toast("恢复失败: " + err.message, "err"); } }
      else if (act === "filter-proj") {
        $("#flt-folder").value = actEl.dataset.val;
        resetToAllWindowsTab();
        renderShellStatus();
        renderWindowsTable();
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

    // Proxy Quick Menu Actions
    $("#pop-proxy-menu").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-pxm]");
      if (!btn || btn.disabled) return;
      const id = state.pxMenuId;
      const act = btn.dataset.pxm;
      closeAllMenus();
      if (!id) return;
      if (act === "test") await testOneProxy(id);
      else if (act === "refresh") await refreshDynamicProxyForProfile(id);
      else if (act === "edit") openEditProxyDrawer(id);
      else if (act === "pick") openPickPoolProxyModal([id]);
      else if (act === "delete") {
        try {
          await A.patchProfileQuick(id, { proxy: { scheme: "none", host: "", port: 0, username: "", password: "", useLocalTunnel: true, webrtcSocks5Udp: true, quicSocks5Udp: true } });
          A.cacheProxyGeo(id, null);
          safeDel(state.proxyLatency, id);
          safeDel(A.getExtras().proxyMeta, id);
          A.saveExtras();
          toast("已删除代理 IP，切换为直连");
          await refreshAll(true);
        } catch (err) { toast("删除代理失败: " + err.message, "err"); }
      }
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
        const t = await A.computeTotp(ac.secret2fa);
        if (!t.valid) return toast("2FA 密钥无效：" + (t.error || "无法生成验证码"), "err");
        copyText(t.code, "2FA 验证码");
      }
      else if (act === "cookies") await openCookiesModal(id);
      else if (act === "unbind" && ac) { ac.profileId = ""; A.saveExtras(); toast("已解绑平台账号"); renderWindowsTable(); }
    });

    // Row Context Menu Actions + 8 Color Dots
    $("#ctx-menu").addEventListener("click", async (e) => {
      const colorBtn = e.target.closest("[data-set-wcolor]");
      if (colorBtn && state.ctxId) {
        const col = safeCssColor(colorBtn.dataset.setWcolor, "");
        const ex = A.getExtras();
        ex.windowColors = ex.windowColors || Object.create(null);
        if (col) safeSet(ex.windowColors, state.ctxId, col); else safeDel(ex.windowColors, state.ctxId);
        A.saveExtras();
        closeAllMenus();
        renderWindowsTable();
        return toast(col ? "已更新窗口颜色标记" : "已清除窗口颜色标记");
      }

      const btn = e.target.closest("[data-ctx]");
      if (!btn || btn.disabled) return;
      const id = state.ctxId, act = btn.dataset.ctx;
      closeAllMenus();
      if (!id) return;
      if (state.activeTab === "recycle" && !["restore", "purge", "copy-id"].includes(act)) return;
      const p = state.profiles.find((x) => x.id === id) || state.recycleBin.find((x) => x.id === id);
      if (!p) return;

      if (act === "quick-note") openQuickNote(id, $(`tr[data-row-id="${CSS.escape(id)}"]`) || { x: 400, y: 200 });
      else if (act === "quick-tag") openQuickTag(id, $(`tr[data-row-id="${CSS.escape(id)}"]`) || { x: 400, y: 200 });
      else if (act === "fav") toggleFav(id);
      else if (act === "edit") await openEditor(id);
      else if (act === "test-proxy") await testOneProxy(id);
      else if (act === "refresh-proxy") await refreshDynamicProxyForProfile(id);
      else if (act === "edit-proxy") openEditProxyDrawer(id);
      else if (act === "pick-proxy") openPickPoolProxyModal([id]);
      else if (act === "copy-proxy") {
        const formatted = A.formatProxyString(p.proxy);
        if (!formatted) return toast(hasIncompleteProxy(p) ? "代理配置不完整，无法生成连接串" : "当前为直连模式", "warn");
        copyText(formatted, "代理连接串");
      } else if (act === "unbind-proxy") {
        try {
          await A.patchProfileQuick(id, { proxy: { scheme: "none", host: "", port: 0, username: "", password: "", useLocalTunnel: true, webrtcSocks5Udp: true, quicSocks5Udp: true } });
          A.cacheProxyGeo(id, null);
          safeDel(state.proxyLatency, id);
          safeDel(A.getExtras().proxyMeta, id);
          A.saveExtras();
          toast("已删除代理 IP"); await refreshAll(true);
        } catch (err) { toast("操作失败: " + err.message, "err"); }
      } else if (act === "toggle-run") { if (p.status?.state === "Running") await stopProf(id); else await startProf(id); }
      else if (act === "inspect") await openInspector(id);
      else if (act === "clone") {
        try { const c = await A.duplicateProfile(id); flashProfile(c.id); toast(`已克隆：${asStr(c.name)}`); await refreshAll(true); }
        catch (err) { toast("克隆失败: " + err.message, "err"); }
      } else if (act === "upgrade-kernel") {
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
      } else if (act === "clear-cookies") {
        if (!confirm(`确认清空窗口「${asStr(p.name)}」的全部 Cookies？`)) return;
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
        (ex.accounts || []).forEach((a) => { if (a.profileId === id) a.profileId = ""; });
        A.saveExtras(); toast("已解绑平台账号"); renderWindowsTable();
      } else if (act === "cookies") await openCookiesModal(id);
      else if (act === "cdp") showAutoModal(id);
      else if (act === "move-folder") {
        openActionModal("移动窗口到项目", `<div class="field"><label>目标项目</label><input id="ma-mv-f" class="input" list="folder-datalist" value="${esc(asStr(p.folder, "Default"))}" /></div>`, async () => {
          try {
            await A.patchProfileQuick(id, { folder: $("#ma-mv-f").value.trim() || "Default" });
            closeMask("#modal-action"); toast("已移到目标项目"); await refreshAll(true);
          } catch (err) { toast("移动失败: " + err.message, "err"); }
        });
      } else if (act === "delete") await deleteProfiles([id]);
      else if (act === "restore") { try { await A.restoreFromRecycle(id); toast("已恢复窗口"); await refreshAll(true); } catch (err) { toast("恢复失败: " + err.message, "err"); } }
      else if (act === "purge") { if (!confirm("确认彻底移除该快照？")) return; await A.purgeFromRecycle(id); toast("已彻底移除", "warn"); await refreshAll(true); }
    });

    // Dedicated Edit Proxy Drawer Interactions (debounced smart input + Fail-Closed save + race guards)
    let epSmartTimer = null;
    let epLastSmartSig = "";
    let epLastSmartErr = "";
    const applySmartEditProxy = (showErrorToast = false) => {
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
      $("#ep-scheme").value = parsed.scheme;
      $("#ep-host").value = parsed.host;
      $("#ep-port").value = parsed.port;
      $("#ep-user").value = parsed.username;
      $("#ep-pass").value = parsed.password;
      if (parsed.refreshUrl) $("#ep-refresh-url").value = parsed.refreshUrl;
      state.epIpVer = parsed.ipVersion || "ipv4";
      syncEditProxyUi(state.profiles.find((x) => x.id === $("#ep-profile-id").value));
      if (sig !== epLastSmartSig) {
        epLastSmartSig = sig;
        toast(`✓ 智能识别：${parsed.scheme.toUpperCase()} ${parsed.host}:${parsed.port}`);
      }
    };
    $("#ep-smart-input").addEventListener("input", () => {
      clearTimeout(epSmartTimer);
      epSmartTimer = setTimeout(() => applySmartEditProxy(false), 350);
    });
    $("#ep-smart-input").addEventListener("paste", () => {
      clearTimeout(epSmartTimer);
      epSmartTimer = setTimeout(() => applySmartEditProxy(true), 20);
    });
    $("#ep-smart-input").addEventListener("change", () => {
      clearTimeout(epSmartTimer);
      applySmartEditProxy(true);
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
        if (s === "#ep-scheme" && $("#ep-scheme").value === "none") $("#ep-refresh-url").value = "";
        invalidateStaleEpGeo();
        syncEditProxyUi(state.profiles.find((x) => x.id === $("#ep-profile-id").value));
      });
    });
    $("#btn-ep-toggle-pass").onclick = () => { const inp = $("#ep-pass"); inp.type = inp.type === "password" ? "text" : "password"; };
    $("#btn-ep-do-refresh").onclick = async () => {
      const url = $("#ep-refresh-url").value.trim();
      if (!url) return toast("请先填写动态代理刷新 URL", "warn");
      await copyText(url, "刷新 URL");
      $("#btn-ep-test").click();
    };
    $("#btn-ep-test").onclick = async () => {
      const targetId = $("#ep-profile-id").value;
      const v = validateProxyFields($("#ep-scheme").value, $("#ep-host").value, $("#ep-port").value);
      if (!v.ok) {
        $("#ep-test-out").textContent = "✕ " + v.error;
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
          $("#ep-test-out").innerHTML = `✓ 出口 IP: <strong>${esc(asStr(res.geo.ip))}</strong> | ${esc(asStr(res.geo.countryCode))}/${esc(asStr(res.geo.city))} | ${esc(asStr(res.geo.timezone))} | <span class="lat-ok">${esc(asStr(res.geo.latencyMs))}ms</span>`;
        } else {
          $("#ep-test-out").textContent = `${res.ok ? "✓ " : "✕ "}${(res.steps || []).slice(-1)[0]?.detail || "连接失败"}`;
        }
      } catch (e) {
        if (seq !== state.epTestSeq || $("#ep-profile-id").value !== targetId) return;
        $("#ep-test-out").textContent = "✕ " + e.message;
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

      state.savingEditProxy = true;
      const epBtn = $("#btn-ep-save");
      if (epBtn) epBtn.disabled = true;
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
          safeSet(ex.proxyMeta, id, { ipVersion: ipVer, refreshUrl: $("#ep-refresh-url").value.trim() });
        }
        A.saveExtras();
        flashProfile(id);
        if ($("#ep-profile-id").value === id) closeMask("#drawer-edit-proxy");
        toast("代理 IP 配置已保存");
        await refreshAll(true);
      } catch (e) {
        toast("保存失败: " + e.message, "err");
      } finally {
        state.savingEditProxy = false;
        const curProf = state.profiles.find((x) => x.id === $("#ep-profile-id").value);
        if (epBtn) epBtn.disabled = Boolean(curProf?.status?.state === "Running");
      }
    };

    // Quick Note & Quick Tag Popovers
    const savePopNote = async () => {
      if (!state.popNoteId) return;
      try {
        await A.patchProfileQuick(state.popNoteId, { notes: $("#pop-note-input").value });
        closeAllMenus(); toast("备注已保存"); await refreshAll(true);
      } catch (e) { toast("保存失败: " + e.message, "err"); }
    };
    $("#btn-pop-note-save").onclick = savePopNote;
    $("#btn-pop-note-cancel").onclick = closeAllMenus;
    $("#pop-note-input").addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") savePopNote(); });

    $("#pop-tag").addEventListener("click", async (e) => {
      const t = e.target.closest("[data-toggle-tag]");
      if (t && state.popTagId) return await toggleTagOnProfile(state.popTagId, t.dataset.toggleTag);
      const sw = e.target.closest("[data-pick-color]");
      if (sw) { state.popTagColor = safeCssColor(sw.dataset.pickColor, TAG_PALETTE[0]); $$("#pop-tag-colors .swatch").forEach((x) => x.classList.toggle("active", x === sw)); }
    });
    const addPopTag = async () => {
      const name = $("#pop-tag-input").value.trim();
      if (!name || !state.popTagId) return;
      const ex = A.getExtras();
      ex.tagColors = ex.tagColors || Object.create(null);
      safeSet(ex.tagColors, name, safeCssColor(state.popTagColor, TAG_PALETTE[0]));
      A.saveExtras();
      $("#pop-tag-input").value = "";
      await addTagToProfile(state.popTagId, name);
    };
    $("#btn-pop-tag-add").onclick = addPopTag;
    $("#pop-tag-input").addEventListener("keydown", (e) => { if (e.key === "Enter") addPopTag(); });

    // Bottom Floating Batch Action Bar (report actual success/failure counts!)
    $("#btn-batch-clear").onclick = () => { state.selected.clear(); renderWindowsTable(); };
    $("#batch-bar").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-batch]");
      if (!btn) return;
      const ids = Array.from(state.selected);
      if (!ids.length) return;
      const act = btn.dataset.batch;
      if (act === "start") {
        let ok = 0, fail = 0;
        for (const id of ids) { if (await startProf(id)) ok++; else fail++; }
        if (ids.length > 1) toast(fail ? `批量打开完成：成功 ${ok} 个，失败 ${fail} 个` : `已批量打开 ${ok} 个窗口`, fail ? "warn" : "ok");
      } else if (act === "stop") {
        let ok = 0, fail = 0;
        for (const id of ids) { if (await stopProf(id)) ok++; else fail++; }
        if (ids.length > 1) toast(fail ? `批量关闭完成：成功 ${ok} 个，失败 ${fail} 个` : `已批量关闭 ${ok} 个窗口`, fail ? "warn" : "ok");
      } else if (act === "proxy") openPickPoolProxyModal(ids);
      else if (act === "tag") {
        openActionModal(`批量打标签 (${ids.length} 个窗口)`, `<div class="field"><label>输入标签（逗号分隔）</label><input id="ma-btags" class="input" placeholder="美区主力, 重点" /></div>`, async () => {
          const add = $("#ma-btags").value.split(/[,，]/).map((s) => s.trim()).filter(Boolean);
          if (!add.length) return toast("请输入至少一个标签", "warn");
          let ok = 0, fail = 0, firstErr = "";
          for (const id of ids) {
            const p = state.profiles.find((x) => x.id === id);
            try { await A.patchProfileQuick(id, { tags: Array.from(new Set([...safeTagsList(p), ...add])) }); ok++; }
            catch (err) { fail++; if (!firstErr) firstErr = err.message; }
          }
          closeMask("#modal-action");
          if (ok && !fail) toast(`已为 ${ok} 个窗口打标签`);
          else if (ok && fail) toast(`成功 ${ok} 个，失败 ${fail} 个（${firstErr}）`, "warn");
          else toast(`批量打标签失败 (${fail} 个)：${firstErr}`, "err");
          await refreshAll(true);
        });
      } else if (act === "folder") {
        openActionModal(`批量移到项目 (${ids.length} 个窗口)`, `<div class="field"><label>目标项目</label><input id="ma-bfolder" class="input" list="folder-datalist" value="Default" /></div>`, async () => {
          const f = $("#ma-bfolder").value.trim() || "Default";
          let ok = 0, fail = 0, firstErr = "";
          for (const id of ids) {
            try { await A.patchProfileQuick(id, { folder: f }); ok++; }
            catch (err) { fail++; if (!firstErr) firstErr = err.message; }
          }
          closeMask("#modal-action");
          if (ok && !fail) toast(`已移动 ${ok} 个窗口至「${f}」`);
          else if (ok && fail) toast(`成功移动 ${ok} 个，失败 ${fail} 个（${firstErr}）`, "warn");
          else toast(`批量移动失败 (${fail} 个)：${firstErr}`, "err");
          await refreshAll(true);
        });
      } else if (act === "note") {
        openActionModal(`批量设置备注 (${ids.length} 个窗口)`, `<div class="field"><label>备注内容</label><textarea id="ma-bnote" class="input" rows="3"></textarea></div>`, async () => {
          const n = $("#ma-bnote").value;
          let ok = 0, fail = 0, firstErr = "";
          for (const id of ids) {
            try { await A.patchProfileQuick(id, { notes: n }); ok++; }
            catch (err) { fail++; if (!firstErr) firstErr = err.message; }
          }
          closeMask("#modal-action");
          if (ok && !fail) toast(`已为 ${ok} 个窗口设置备注`);
          else if (ok && fail) toast(`成功 ${ok} 个，失败 ${fail} 个（${firstErr}）`, "warn");
          else toast(`批量备注失败 (${fail} 个)：${firstErr}`, "err");
          await refreshAll(true);
        });
      } else if (act === "sync") {
        const ex = A.getExtras();
        ex.sync = ex.sync || { selectedIds: [] };
        ex.sync.selectedIds = Array.from(new Set([...ex.sync.selectedIds, ...ids]));
        A.saveExtras(); switchNav("sync"); toast(`已将 ${ids.length} 窗加入多窗编排`);
      } else if (act === "delete") await deleteProfiles(ids);
      else if (act === "restore") {
        let ok = 0, fail = 0, firstErr = "";
        for (const id of ids) {
          try { await A.restoreFromRecycle(id); ok++; state.selected.delete(id); }
          catch (err) { fail++; if (!firstErr) firstErr = err.message; }
        }
        if (ok && !fail) toast(`已批量恢复 ${ok} 个窗口`);
        else if (ok && fail) toast(`已恢复 ${ok} 个，失败 ${fail} 个（${firstErr}）`, "warn");
        else toast(`批量恢复失败 (${fail} 个)：${firstErr}`, "err");
        await refreshAll(true);
      } else if (act === "purge") {
        if (!confirm("确认彻底移除选中快照？")) return;
        for (const id of ids) await A.purgeFromRecycle(id);
        state.selected.clear(); toast("已彻底移除", "warn"); await refreshAll(true);
      }
    });

    // Pagination + Direct Jump Input (supports both Enter and change!)
    const applyPageJump = () => {
      const maxP = Math.max(1, Math.ceil(getFilteredRows().length / state.pageSize));
      const target = Math.max(1, Math.min(maxP, Math.round(Number($("#pg-jump").value) || 1)));
      state.page = target;
      renderWindowsTable();
    };
    $("#pg-size").onchange = (e) => { state.pageSize = Number(e.target.value) || 20; state.page = 1; renderWindowsTable(); };
    $("#pg-prev").onclick = () => { if (state.page > 1) { state.page--; renderWindowsTable(); } };
    $("#pg-next").onclick = () => {
      const maxP = Math.max(1, Math.ceil(getFilteredRows().length / state.pageSize));
      if (state.page < maxP) { state.page++; renderWindowsTable(); }
    };
    $("#pg-jump").addEventListener("keydown", (e) => { if (e.key === "Enter") applyPageJump(); });
    $("#pg-jump").addEventListener("change", applyPageJump);
    $("#pg-numbers").addEventListener("click", (e) => { const b = e.target.closest("[data-pg]"); if (b) { state.page = Number(b.dataset.pg); renderWindowsTable(); } });

    // Dual-pane full editor (Bidirectional sync between native <select> and Roxy segmented radio buttons!)
    $$("#drawer-editor .d-tab").forEach((b) => {
      b.onclick = () => {
        $$("#drawer-editor .d-tab").forEach((x) => x.classList.toggle("active", x === b));
        $$("#drawer-editor .fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === b.dataset.ftab));
      };
    });

    const handleOsChanged = () => {
      const os = $("#f-os").value;
      const bp = $("#f-browser-product").value;
      if (bp === "safari" && os !== "macos") $("#f-browser-product").value = "chrome";
      else if (bp === "firefox" && os === "android") $("#f-browser-product").value = "chrome";
      syncKernelSelectionForBrowser();
      syncEditorSegRadios();
      regenerateEditingFp().catch((e) => toast("指纹同步失败: " + e.message, "err"));
    };
    const handleBrowserChanged = () => {
      const bp = $("#f-browser-product").value;
      if (bp === "safari") $("#f-os").value = "macos";
      else if (bp === "firefox" && $("#f-os").value === "android") $("#f-os").value = "windows";
      syncKernelSelectionForBrowser();
      syncEditorSegRadios();
      regenerateEditingFp().catch((e) => toast("指纹同步失败: " + e.message, "err"));
    };

    $("#f-os").onchange = handleOsChanged;
    $("#f-browser-product").onchange = handleBrowserChanged;
    $("#f-ua").addEventListener("input", () => { state.editingUaDirty = true; });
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

    $("#btn-reroll-fp").onclick = () => regenerateEditingFp(false, { forceOverwriteUa: true }).catch((e) => toast("抽样失败: " + e.message, "err"));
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
      if (e.target === $("#f-px-scheme") && $("#f-px-scheme").value === "none") $("#f-px-refresh-url").value = "";
      invalidateStaleEdGeo();
      updateFirefoxProxyWarning();
      renderFingerprintOverview();
    });

    let edSmartTimer = null;
    let edLastSmartErr = "";
    const applySmartEditorProxy = (showErrorToast = false) => {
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
      $("#f-px-scheme").value = parsed.scheme; $("#f-px-host").value = parsed.host; $("#f-px-port").value = parsed.port;
      $("#f-px-user").value = parsed.username; $("#f-px-pass").value = parsed.password;
      if (parsed.refreshUrl) $("#f-px-refresh-url").value = parsed.refreshUrl;
      updateFirefoxProxyWarning(); renderFingerprintOverview();
    };
    $("#f-px-smart").addEventListener("input", () => {
      clearTimeout(edSmartTimer);
      edSmartTimer = setTimeout(() => applySmartEditorProxy(false), 350);
    });
    $("#f-px-smart").addEventListener("paste", () => {
      clearTimeout(edSmartTimer);
      edSmartTimer = setTimeout(() => applySmartEditorProxy(true), 20);
    });
    $("#f-px-smart").addEventListener("change", () => {
      clearTimeout(edSmartTimer);
      applySmartEditorProxy(true);
    });
    $("#f-px-pool-pick").onchange = (e) => {
      const px = (A.getExtras().proxyPool || []).find((x) => x.id === e.target.value);
      if (!px) return;
      $("#f-px-scheme").value = px.scheme; $("#f-px-host").value = px.host; $("#f-px-port").value = px.port;
      $("#f-px-user").value = px.username || ""; $("#f-px-pass").value = px.password || ""; $("#f-px-refresh-url").value = px.refreshUrl || "";
      updateFirefoxProxyWarning(); renderFingerprintOverview();
    };
    $("#btn-test-proxy").onclick = async () => {
      const v = validateProxyFields($("#f-px-scheme").value, $("#f-px-host").value, $("#f-px-port").value);
      if (!v.ok) {
        $("#proxy-test-res").textContent = "✕ " + v.error;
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
          $("#proxy-test-res").textContent = `✓ 出口 IP: ${res.geo.ip} | ${res.geo.country} ${res.geo.city} | 时区: ${res.geo.timezone} | 延迟: ${res.geo.latencyMs}ms`;
        } else {
          const last = (res.steps || []).slice(-1)[0];
          $("#proxy-test-res").textContent = (res.ok ? "✓ " : "✕ ") + (last ? last.detail : "连接失败");
        }
      } catch (e) {
        if (seq !== state.edTestSeq || openSeq !== state.editorOpenSeq) return;
        $("#proxy-test-res").textContent = "✕ " + e.message;
      }
    };
    $("#btn-sync-geoip").onclick = () => {
      const g = state.lastProxyGeo; if (!g) return;
      $("#f-tz-mode").value = "manual"; $("#f-timezone").value = g.timezone;
      $("#f-geo-mode").value = "manual"; $("#f-geo-lat").value = g.latitude; $("#f-geo-lng").value = g.longitude;
      $("#f-webrtc-mode").value = "manual"; $("#f-webrtc-ip").value = g.ip;
      $("#f-lang-mode").value = "manual"; $("#f-language").value = g.language; $("#f-languages").value = g.languages;
      renderFingerprintOverview();
      toast(`已按代理出口 (${g.ip} · ${g.timezone}) 同步时区/定位/WebRTC/语言`);
    };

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
      const c = e.target.closest("[data-insp-copy]"); if (c) return copyText(c.dataset.inspCopy, c.dataset.inspLabel || "内容");
      const t = e.target.closest("[data-insp-copy-totp]");
      if (t) {
        const code = t.textContent.replace(/\s+/g, "");
        if (!/^\d{6,8}$/.test(code)) return toast("2FA 密钥无效，无法复制验证码", "err");
        copyText(code, "2FA 验证码");
      }
    });

    // Subviews bindings + Enter key support on #modal-action
    $("#btn-ma-confirm").onclick = () => { if (state.actionModalSubmit) state.actionModalSubmit(); };
    $("#modal-action").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && e.target.tagName === "INPUT" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        $("#btn-ma-confirm").click();
      }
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
        if (det.ok) parsed.push(det.value);
        else { badCnt++; if (!firstErr) firstErr = det.error; }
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
          await runBoundedPool(pool, 4, async (px) => {
            const t0 = performance.now();
            try {
              const res = await A.testProxy({ ...px, checkGeoip: true });
              px.checked = true;
              px.ok = Boolean(res.ok);
              px.latency = res.ok ? (res.geo?.latencyMs || Math.max(1, Math.round(performance.now() - t0))) : 0;
              if (res.ok && res.geo) { px.region = `${res.geo.countryCode}/${res.geo.city}`; px.ip = res.geo.ip; }
            } catch {
              px.checked = true;
              px.ok = false;
              px.latency = 0;
            }
          });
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
        if (!px) return;
        const t0 = performance.now();
        try {
          const res = await A.testProxy({ ...px, checkGeoip: true });
          px.checked = true;
          px.ok = Boolean(res.ok);
          px.latency = res.ok ? (res.geo?.latencyMs || Math.max(1, Math.round(performance.now() - t0))) : 0;
          if (res.ok && res.geo) { px.region = `${res.geo.countryCode}/${res.geo.city}`; px.ip = res.geo.ip; }
          A.saveExtras(); renderProxiesView(); toast(res.ok ? "代理连通正常" : "代理连接失败", res.ok ? "ok" : "err");
        } catch (err) {
          px.checked = true; px.ok = false; px.latency = 0;
          A.saveExtras(); renderProxiesView();
          toast("测活失败: " + err.message, "err");
        }
        return;
      }
      const c = e.target.closest("[data-px-copy]");
      if (c) {
        const px = ex.proxyPool.find((x) => x.id === c.dataset.pxCopy);
        if (px) {
          const fmt = A.formatProxyString(px);
          if (fmt) copyText(fmt, "代理连接串");
          else toast("代理配置不完整，无法复制", "warn");
        }
        return;
      }
      const d = e.target.closest("[data-px-del]");
      if (d) { ex.proxyPool = ex.proxyPool.filter((x) => x.id !== d.dataset.pxDel); A.saveExtras(); renderProxiesView(); toast("已删除"); return; }
      const pt = e.target.closest("[data-px-prof-test]");
      if (pt) return await testOneProxy(pt.dataset.pxProfTest);
      const pe = e.target.closest("[data-px-prof-edit]");
      if (pe) return openEditProxyDrawer(pe.dataset.pxProfEdit);
    });

    $("#btn-add-account").onclick = () => openAddAccountModal("");
    $("#accounts-grid").addEventListener("click", async (e) => {
      const ex = A.getExtras();
      const u = e.target.closest("[data-ac-u]"); if (u) return copyText(ex.accounts.find((x) => x.id === u.dataset.acU)?.username, "账号");
      const p = e.target.closest("[data-ac-p]"); if (p) return copyText(ex.accounts.find((x) => x.id === p.dataset.acP)?.password, "密码");
      const a2 = e.target.closest("[data-ac-2]"); if (a2) {
        const ac = ex.accounts.find((x) => x.id === a2.dataset.ac2);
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
          if (!confirm(`书签与已启用扩展均为空，确认清空 ${stopped.length} 个已停止窗口的书签和扩展配置？`)) {
            return;
          }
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
      for (const id of ids) { if (await startProf(id)) ok++; else fail++; }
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
    $("#sync-win-list").addEventListener("change", (e) => {
      const c = e.target.closest("[data-sync-cb]"); if (!c) return;
      const ex = A.getExtras(); ex.sync = ex.sync || { selectedIds: [] };
      const id = c.dataset.syncCb;
      if (c.checked && !ex.sync.selectedIds.includes(id)) ex.sync.selectedIds.push(id);
      if (!c.checked) ex.sync.selectedIds = ex.sync.selectedIds.filter((x) => x !== id);
      A.saveExtras(); renderSyncView(); renderShellStatus();
    });
    $("#pv-sync").addEventListener("click", async (e) => {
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
    $("#btn-sync-copy-ws").onclick = () => {
      const ids = new Set(getSyncIds());
      const urls = state.profiles.filter((p) => ids.has(p.id) && p.status?.state === "Running" && p.status?.proxyWsEndpoint).map((p) => p.status.proxyWsEndpoint);
      if (!urls.length) return toast("选中窗口中暂无运行中的 WS 地址", "warn");
      copyText(urls.join("\n"), `${urls.length} 条 WS 地址`);
    };
    $("#btn-sync-goto-cdp").onclick = () => switchNav("cdp");

    // CDP, Fingerprints, Kernels, Cookies
    $("#cdp-live-list").addEventListener("click", (e) => {
      const c = e.target.closest("[data-copy-val]"); if (c) return copyText(c.dataset.copyVal, "WS");
      const s = e.target.closest("[data-show-auto]"); if (s) showAutoModal(s.dataset.showAuto);
    });
    $("#btn-copy-cdp-snippet").onclick = () => copyText($("#cdp-snippet").textContent, "示例");
    $("#btn-copy-ws").onclick = () => copyText($("#auto-ws").value, "WS");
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
      if (!confirm("确认清空选中窗口的全部 Cookies？此操作不可撤销。")) return;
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
      try { const r = await A.importZipFile(f); toast(`已导入窗口：${asStr(r.name)}`); await refreshAll(true); }
      catch (err) { toast("导入失败: " + err.message, "err"); }
      e.target.value = "";
    };

    // Settings / Health Modal
    $$("#settings-tabs .d-tab").forEach((b) => { b.onclick = () => { $$("#settings-tabs .d-tab").forEach((x) => x.classList.toggle("active", x === b)); $$("#modal-health .fpane").forEach((p) => p.classList.toggle("active", p.dataset.spane === b.dataset.stab)); }; });
    $$("[data-set-theme]").forEach((b) => { b.onclick = () => { applyTheme(b.dataset.setTheme); toast(`已切换主题：${b.dataset.setTheme}`); }; });
    $("#set-confirm-del").onchange = () => { A.getExtras().skipRecycleConfirm = $("#set-confirm-del").checked; A.saveExtras(); };
    $("#set-show-notes").onchange = () => { A.getExtras().showNotes = $("#set-show-notes").checked; A.saveExtras(); renderWindowsTable(); };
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
      else if (e.key === "Enter" && state.cmdItems[state.cmdIndex]) { e.preventDefault(); closeMask("#modal-cmd"); state.cmdItems[state.cmdIndex].run(); }
    });
    $("#cmd-results").addEventListener("click", (e) => { const it = e.target.closest("[data-cmd-idx]"); if (!it) return; const fn = state.cmdItems[Number(it.dataset.cmdIdx)]?.run; closeMask("#modal-cmd"); if (fn) fn(); });

    // Close drawers / modals (layer-aware cleanup)
    $$(".close-drawer").forEach((b) => { b.onclick = () => closeMask(`#${b.dataset.close}`); });
    $$(".drawer-mask").forEach((m) => { m.onclick = (e) => { if (e.target === m) closeMask(m); }; });

    // Shortcuts (Escape closes menus first, then topmost modal/drawer layer by layer!)
    document.addEventListener("keydown", (e) => {
      const mod = e.ctrlKey || e.metaKey, k = e.key.toLowerCase();
      if (mod && k === "k") { e.preventDefault(); openCommandPalette(); }
      else if (mod && k === "f") { e.preventDefault(); switchNav("windows"); $("#search-input").focus(); $("#search-input").select(); }
      else if (mod && e.shiftKey && k === "n") { e.preventDefault(); quickCreateWindow(); }
      else if (mod && k === "n") { e.preventDefault(); openEditor(null); }
      else if (e.key === "?" && !e.target.closest("input, textarea, select")) openSettingsModal("shortcuts");
      else if (e.key === "Escape") {
        if ($(".rx-menu.open, .popover.open")) closeAllMenus();
        else if (closeTopMask()) { /* closed topmost modal/drawer layer */ }
        else if (state.selected.size) { state.selected.clear(); renderWindowsTable(); }
      }
    });
  }

  (async function start() {
    const ex = A.getExtras();
    applyTheme(ex.theme || "light");
    applyDensity(ex.density || "normal");
    applySidebarCollapsed(Boolean(ex.sidebarCollapsed));
    renderCdpSnippet();
    bindEvents();
    try {
      const u = new URL(window.location.href);
      if (u.searchParams.get("portFallback") === "1") {
        const defPort = u.searchParams.get("defaultPort") || "5055";
        toast(`默认端口 ${defPort} 已被占用，当前运行在备用端口 ${location.port}（本地代理池/账号库按端口隔离，释放端口 ${defPort} 后重启即可恢复）`, "warn");
        u.searchParams.delete("portFallback");
        u.searchParams.delete("defaultPort");
        window.history.replaceState(null, "", u.pathname + (u.search ? u.search : "") + u.hash);
      }
    } catch {
      // ignore
    }
    await A.init();
    await refreshAll(true, false);
    setInterval(() => refreshAll(true, true), 5000);
  })();
})();
