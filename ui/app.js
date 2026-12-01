const state = {
  profiles: [],
  folders: [],
  kernels: [],
  health: null,
  activeTab: "all",
  activeNav: "windows",
  showNotes: false,
  quickOs: "windows",
  page: 1,
  pageSize: 20,
  selected: new Set(),
  busyIds: new Set(),
  favorites: new Set(JSON.parse(localStorage.getItem("km_favorites") || "[]")),
  proxyLatency: {},
  editingFp: null,
  editingProfile: null,
  editingInitial: null,
  editingFpRerolled: false,
  fpReqSeq: 0,
  pendingFpPromise: null,
  pendingFpKey: "",
  cookieProfileId: null,
  ctxId: null,
};

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function toast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove("show"), 2600);
}

const API_TOKEN = document.querySelector('meta[name="kameleo-token"]')?.content || "";

async function api(path, opts = {}) {
  const headers = opts.headers ? { ...opts.headers } : {};
  if (API_TOKEN) {
    headers["X-Kameleo-Token"] = API_TOKEN;
  }
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.json);
  }
  const resp = await fetch(path, { ...opts, headers });
  const text = await resp.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  if (!resp.ok) throw new Error((data && data.error) || resp.statusText);
  return data;
}

const OS_SVG = {
  windows: `<svg width="14" height="14" viewBox="0 0 24 24" fill="#1684fc"><path d="M2 3.8l8.8-1.2v8.6H2V3.8zm9.8-1.3L22 1v10.2h-10.2V2.5zM2 12.2h8.8v8.6L2 19.6v-7.4zm9.8 0H22V23l-10.2-1.5v-9.3z"/></svg>`,
  macos: `<svg width="14" height="14" viewBox="0 0 24 24" fill="#334155"><path d="M18.7 19.5c-.8 1.2-1.7 2.4-3 2.4-1.3 0-1.7-.8-3.2-.8-1.5 0-2 .8-3.2.8-1.3 0-2.3-1.3-3.1-2.5-1.7-2.5-3-7-1.2-10.1.9-1.5 2.4-2.5 4.1-2.5 1.3 0 2.5.9 3.3.9.8 0 2.2-1.1 3.8-.9.6 0 2.5.3 3.7 2-3.2 1.9-2.7 6.1.6 7.3-.5 1.3-1.1 2.5-1.8 3.4zM15.4 5.4c.7-.8 1.1-2 1-3.1-1 .1-2.2.7-2.9 1.5-.6.7-1.2 1.9-1 3 1.1.1 2.2-.6 2.9-1.4z"/></svg>`,
  android: `<svg width="14" height="14" viewBox="0 0 24 24" fill="#16a34a"><path d="M6 18c0 .55.45 1 1 1h1v3.5c0 .83.67 1.5 1.5 1.5s1.5-.67 1.5-1.5V19h2v3.5c0 .83.67 1.5 1.5 1.5s1.5-.67 1.5-1.5V19h1c.55 0 1-.45 1-1V8H6v10zM16.6 5.1l1.3-2.2c.1-.2 0-.5-.2-.6-.2-.1-.5 0-.6.2l-1.4 2.3C14.6 4.3 13.3 4 12 4s-2.6.3-3.7.8L6.9 2.5c-.1-.2-.4-.3-.6-.2-.2.1-.3.4-.2.6l1.3 2.2C5.9 6 5 7.4 5 9h14c0-1.6-.9-3-2.4-3.9z"/></svg>`,
  linux: `<svg width="14" height="14" viewBox="0 0 24 24" fill="#475569"><circle cx="12" cy="12" r="9"/><circle cx="9.5" cy="10" r="1.4" fill="#fff"/><circle cx="14.5" cy="10" r="1.4" fill="#fff"/><path d="M9 14.5c1 .9 5 .9 6 0" stroke="#fff" stroke-width="1.6" fill="none" stroke-linecap="round"/></svg>`,
};

function inferRegion(p) {
  const cc = (p.status?.resolvedGeo?.countryCode || "").trim().toLowerCase();
  if (cc) {
    if (cc === "gb" || cc === "uk") return "uk";
    if (cc === "us" || cc === "ca") return "us";
    if (cc === "de" || cc === "at" || cc === "ch") return "de";
    if (cc === "jp") return "jp";
    if (cc === "cn" || cc === "hk" || cc === "tw") return "cn";
  }
  const tz = (p.status?.effectiveTimezone || p.spoofing?.timezone?.value || p.fingerprint?.timezone || "").toLowerCase();
  const lang = (p.spoofing?.language || p.fingerprint?.language || "").toLowerCase();
  const px = (p.proxy?.host || "").toLowerCase();
  const s = `${tz} ${lang} ${px}`;
  if (p.proxy?.scheme === "none" || !p.proxy?.host) {
    if (s.includes("shanghai") || s.includes("zh-cn")) return "cn";
    if (s.includes("tokyo") || s.includes("ja")) return "jp";
    if (s.includes("berlin") || s.includes("de-")) return "de";
    if (s.includes("london") || s.includes("en-gb")) return "uk";
    if (s.includes("america") || s.includes("en-us")) return "us";
    return "direct";
  }
  if (s.includes("jp") || s.includes("tokyo")) return "jp";
  if (s.includes("de") || s.includes("berlin") || s.includes("fra")) return "de";
  if (s.includes("uk") || s.includes("gb") || s.includes("lon")) return "uk";
  if (s.includes("cn") || s.includes("hk") || s.includes("shanghai")) return "cn";
  return "us";
}

function flagSvg(code) {
  const uid = Math.random().toString(36).slice(2, 7);
  if (code === "us") return `<svg width="20" height="20" viewBox="0 0 24 24"><clipPath id="u${uid}"><circle cx="12" cy="12" r="10"/></clipPath><g clip-path="url(#u${uid})"><rect width="24" height="24" fill="#fff"/><rect y="2" width="24" height="2.4" fill="#dc2626"/><rect y="6.8" width="24" height="2.4" fill="#dc2626"/><rect y="11.6" width="24" height="2.4" fill="#dc2626"/><rect y="16.4" width="24" height="2.4" fill="#dc2626"/><rect y="21.2" width="24" height="2.4" fill="#dc2626"/><rect width="12" height="12" fill="#1d4ed8"/></g></svg>`;
  if (code === "cn") return `<svg width="20" height="20" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#dc2626"/><polygon points="9,7 9.9,9.6 12.6,9.6 10.4,11.2 11.2,13.8 9,12.2 6.8,13.8 7.6,11.2 5.4,9.6 8.1,9.6" fill="#facc15"/></svg>`;
  if (code === "de") return `<svg width="20" height="20" viewBox="0 0 24 24"><clipPath id="d${uid}"><circle cx="12" cy="12" r="10"/></clipPath><g clip-path="url(#d${uid})"><rect y="2" width="24" height="6.7" fill="#111827"/><rect y="8.7" width="24" height="6.7" fill="#dc2626"/><rect y="15.4" width="24" height="6.7" fill="#facc15"/></g></svg>`;
  if (code === "jp") return `<svg width="20" height="20" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#fff" stroke="#e2e8f0"/><circle cx="12" cy="12" r="4.5" fill="#dc2626"/></svg>`;
  if (code === "uk") return `<svg width="20" height="20" viewBox="0 0 24 24"><clipPath id="k${uid}"><circle cx="12" cy="12" r="10"/></clipPath><g clip-path="url(#k${uid})"><rect width="24" height="24" fill="#1e3a8a"/><path d="M0 0L24 24M24 0L0 24" stroke="#fff" stroke-width="3.6"/><path d="M12 0V24M0 12H24" stroke="#fff" stroke-width="5"/><path d="M12 0V24M0 12H24" stroke="#dc2626" stroke-width="2.6"/></g></svg>`;
  return `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#64748b" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M3.5 9h17M3.5 15h17M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>`;
}

const CHROMA_SVG = `<svg width="15" height="15" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" fill="#e6f2ff"/><circle cx="12" cy="12" r="8.5" fill="none" stroke="#1684fc" stroke-width="2.6"/><circle cx="12" cy="12" r="3.4" fill="#1684fc"/></svg>`;

function fmtTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso).slice(0, 19);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

async function refreshHealth() {
  try {
    const h = await api("/api/health");
    state.health = h;
    $("#st-addr").textContent = `${h.host}:${h.port}`;
    $("#st-cdb").textContent = h.hasCdb ? "已就绪" : "缺失";
    $("#st-cdb").style.color = h.hasCdb ? "var(--green)" : "var(--red)";
    $("#st-running").textContent = `${h.runningCount} / ∞`;
    $("#nav-kernel-cnt").textContent = String(h.kernelCount || 0);
    $("#legacy-dot").classList.toggle("hidden", !h.hasLegacyWorkspace);
    $$("#seg-bar .seg-cell").forEach((c, i) => c.classList.toggle("on", i < Math.min(5, h.runningCount || 0)));
    if (h.name && h.name.toLowerCase().includes("rust")) $("#hdr-engine-tag").textContent = "Rust";
  } catch (e) {
    toast("引擎连接异常: " + e.message);
  }
}

async function refreshProfiles() {
  try {
    const data = await api("/api/profiles");
    state.profiles = data.profiles || [];
    state.folders = data.folders || [];
    renderFilterFolders();
    renderWindowsTable();
    renderSecondaryDynamic();
    await refreshHealth();
  } catch (e) {
    toast("读取窗口列表失败: " + e.message);
  }
}

function renderFilterFolders() {
  const sel = $("#flt-folder");
  const all = ["ALL", ...state.folders];
  const sig = JSON.stringify(all);
  if (sel.dataset.sig !== sig) {
    const cur = sel.value || "ALL";
    sel.innerHTML = all.map((f) => `<option value="${escapeHtml(f)}">${f === "ALL" ? "全部项目" : escapeHtml(f)}</option>`).join("");
    sel.value = all.includes(cur) ? cur : "ALL";
    sel.dataset.sig = sig;
  }
  $("#nav-folder-cnt").textContent = String(state.folders.length);
}

function matchesSearchAndFolder(p) {
  const folderF = $("#flt-folder").value || "ALL";
  if (folderF !== "ALL" && (p.folder || "Default") !== folderF) return false;
  const q = $("#search-input").value.trim().toLowerCase();
  if (!q) return true;
  const hay = [
    p.name || "",
    p.folder || "Default",
    p.notes || "",
    p.id || "",
    ...(Array.isArray(p.tags) ? p.tags : []),
    p.proxy?.host || "",
  ].join(" ").toLowerCase();
  return hay.includes(q);
}

function getFilteredProfiles() {
  const osF = $("#flt-os").value;
  return state.profiles.filter((p) => {
    if (!matchesSearchAndFolder(p)) return false;
    const running = p.status?.state === "Running";
    const osFam = (p.fingerprint?.os?.family || "windows").toLowerCase();
    const isMob = p.fingerprint?.device?.type === "mobile" || osFam === "android";
    if (state.activeTab === "fav" && !state.favorites.has(p.id)) return false;
    if (state.activeTab === "open" && !running) return false;
    if (state.activeTab === "mobile" && !isMob) return false;
    if (osF && osFam !== osF) return false;
    return true;
  });
}

function updateBatchBar() {
  const has = state.selected.size > 0;
  $("#btn-batch-start").classList.toggle("hidden", !has);
  $("#btn-batch-stop").classList.toggle("hidden", !has);
}

function syncSelectionUi(pageItems = []) {
  const cbAll = $("#cb-all");
  if (cbAll) {
    cbAll.checked = pageItems.length > 0 && pageItems.every((p) => state.selected.has(p.id));
    cbAll.indeterminate = !cbAll.checked && pageItems.some((p) => state.selected.has(p.id));
  }
  updateBatchBar();
}

function renderWindowsTable() {
  const all = state.profiles.filter(matchesSearchAndFolder);
  $("#t-all").textContent = String(all.length);
  $("#t-fav").textContent = String(all.filter((p) => state.favorites.has(p.id)).length);
  $("#t-open").textContent = String(all.filter((p) => p.status?.state === "Running").length);
  $("#t-mobile").textContent = String(all.filter((p) => p.fingerprint?.device?.type === "mobile" || p.fingerprint?.os?.family === "android").length);

  const list = getFilteredProfiles();
  // Prune selections no longer visible in the active tab/filter so batch actions never target hidden windows
  const visibleIds = new Set(list.map((p) => p.id));
  for (const sid of Array.from(state.selected)) {
    if (!visibleIds.has(sid)) state.selected.delete(sid);
  }
  const totalPages = Math.max(1, Math.ceil(list.length / state.pageSize));
  if (state.page > totalPages) state.page = totalPages;
  const pageItems = list.slice((state.page - 1) * state.pageSize, state.page * state.pageSize);

  $("#pg-total").textContent = `总计 ${list.length} 个`;
  $("#pg-cur").textContent = String(state.page);

  const tb = $("#profiles-tbody");
  const empty = $("#profiles-empty");
  if (!pageItems.length) {
    tb.innerHTML = "";
    empty.classList.remove("hidden");
    syncSelectionUi([]);
    return;
  }
  empty.classList.add("hidden");

  tb.innerHTML = pageItems.map((p, idx) => {
    const running = p.status?.state === "Running";
    const busy = state.busyIds.has(p.id);
    const osFam = (p.fingerprint?.os?.family || "windows").toLowerCase();
    const gpu = p.fingerprint?.webglMeta?.renderer || "-";
    const px = p.proxy || {};
    const pxLabel = px.scheme && px.scheme !== "none" && px.host ? `${px.scheme.toUpperCase()} ${px.host}:${px.port}` : "Direct (直连)";
    const region = inferRegion(p);
    const shortCode = `KM-${list.length - ((state.page - 1) * state.pageSize + idx)}`;
    const isFav = state.favorites.has(p.id);
    const lat = state.proxyLatency[p.id];
    const pidAttr = escapeHtml(p.id);
    const safeTags = Array.isArray(p.tags) ? p.tags : [];
    const tagsHtml = safeTags.length
      ? safeTags.slice(0, 2).map((t) => `<span class="tag-pill">${escapeHtml(t)}</span>`).join("")
      : `<button class="tag-circle" data-act="edit" data-id="${pidAttr}" title="添加标签"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/></svg></button>`;

    const launchLabel = busy
      ? (running ? "关闭中..." : "启动中...")
      : (running
        ? `<span style="width:7px;height:7px;border-radius:50%;background:#16a34a"></span> 关闭窗口`
        : `${CHROMA_SVG} 打开窗口`);

    return `
      <tr>
        <td style="text-align:center"><input type="checkbox" class="cb row-cb" data-id="${pidAttr}" ${state.selected.has(p.id) ? "checked" : ""} /></td>
        <td>
          <div class="chain-cell">
            <span class="code-id" title="${pidAttr}">${shortCode}</span>
            <div class="chain">
              <span class="chain-node" title="${escapeHtml(osFam)} · ${escapeHtml(gpu)}" data-act="edit" data-id="${pidAttr}">${OS_SVG[osFam] || OS_SVG.windows}</span>
              <span class="chain-line"></span>
              <span class="chain-node flag" title="代理: ${escapeHtml(pxLabel)}" data-act="test-proxy" data-id="${pidAttr}">${flagSvg(region)}</span>
              <span class="chain-line"></span>
              <span class="chain-node plus" title="管理 Cookies / 账号" data-act="cookies" data-id="${pidAttr}">+</span>
            </div>
          </div>
        </td>
        <td>
          <div class="win-name">
            <button class="star-btn ${isFav ? "on" : ""}" data-act="fav" data-id="${pidAttr}" title="收藏">★</button>
            <span title="${escapeHtml(p.name)}">${escapeHtml(p.name)}</span>
          </div>
        </td>
        <td>
          <button class="launch-btn ${running ? "running" : ""}" data-act="${running ? "stop" : "start"}" data-id="${pidAttr}" ${busy ? "disabled" : ""}>
            ${launchLabel}
          </button>
        </td>
        <td>
          ${state.showNotes
            ? `<span style="font-size:12px;color:var(--text-2)" title="${escapeHtml(p.notes)}">${escapeHtml((p.notes || "-").slice(0, 16))}</span>`
            : `<button class="icon-action" title="${escapeHtml(p.notes || "点击编辑备注")}" data-act="edit" data-id="${pidAttr}">
                 <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.12 2.12 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>
               </button>`}
        </td>
        <td>${tagsHtml}</td>
        <td>
          <span class="proj-pill">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 12 12 17 22 12"/></svg>
            ${escapeHtml(p.folder || "Default")}
          </span>
        </td>
        <td class="ts-cell">${fmtTime(p.updatedAt || p.createdAt)}</td>
        <td style="text-align:right">
          ${lat ? `<span class="${lat.ok ? "lat-ok" : "lat-err"}">${escapeHtml(lat.label)}</span>` : ""}
          <button class="icon-action" title="测试代理连通性 (${escapeHtml(pxLabel)})" data-act="test-proxy" data-id="${pidAttr}">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="${lat ? (lat.ok ? "#00b42a" : "#f53f3f") : "currentColor"}" stroke-width="1.9"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><circle cx="12" cy="20" r="1"/></svg>
          </button>
          <button class="icon-action" title="更多操作" data-act="ctx" data-id="${pidAttr}">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="5" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="12" cy="19" r="1.2"/></svg>
          </button>
        </td>
      </tr>
    `;
  }).join("");

  $$(".row-cb").forEach((cb) => {
    cb.onchange = () => {
      if (cb.checked) state.selected.add(cb.dataset.id);
      else state.selected.delete(cb.dataset.id);
      syncSelectionUi(pageItems);
    };
  });
  syncSelectionUi(pageItems);
}

function renderSecondaryDynamic() {
  // Projects
  const counts = {};
  state.profiles.forEach((p) => { const f = p.folder || "Default"; counts[f] = (counts[f] || 0) + 1; });
  $("#projects-grid").innerHTML = Object.entries(counts).map(([name, cnt]) => `
    <div class="s-card">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <strong>${escapeHtml(name)}</strong>
        <span class="tag-pill">${cnt} 个窗口</span>
      </div>
      <div style="font-size:12px;color:var(--text-2)">独立浏览器数据目录隔离，支持按项目快速筛选</div>
      <button class="tb-btn" style="height:29px;margin-top:4px;justify-content:center" data-act="filter-proj" data-val="${escapeHtml(name)}">查看该项目窗口</button>
    </div>
  `).join("") || `<div class="empty-state">暂无项目分组</div>`;

  // Proxies
  const withPx = state.profiles.filter((p) => p.proxy?.scheme && p.proxy.scheme !== "none" && p.proxy.host);
  $("#proxies-grid").innerHTML = withPx.map((p) => {
    const lat = state.proxyLatency[p.id];
    return `
      <div class="s-card">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <strong>${escapeHtml(p.proxy.scheme.toUpperCase())} · ${escapeHtml(p.proxy.host)}:${p.proxy.port}</strong>
          <span class="${lat ? (lat.ok ? "lat-ok" : "lat-err") : "ts-cell"}">${lat ? escapeHtml(lat.label) : "待检测"}</span>
        </div>
        <div style="font-size:12px;color:var(--text-2)">绑定窗口：${escapeHtml(p.name)} (${escapeHtml(p.folder || "Default")})</div>
        <button class="tb-btn" style="height:28px;font-size:12px;justify-content:center" data-act="test-proxy" data-id="${escapeHtml(p.id)}">执行协议握手测试</button>
      </div>
    `;
  }).join("") || `<div class="empty-state">当前窗口均为 Direct 直连，在编辑窗口的「代理与网络」中配置代理后将在此集中管理。</div>`;

  // Live CDP list
  const running = state.profiles.filter((p) => p.status?.state === "Running");
  $("#cdp-live-list").innerHTML = running.length
    ? running.map((p) => `
        <div class="cdp-live-row">
          <div>
            <strong>${escapeHtml(p.name)}</strong>
            <div style="font-family:var(--font-mono);font-size:11.5px;color:var(--primary)">${escapeHtml(p.status.proxyWsEndpoint || "")}</div>
          </div>
          <div style="display:flex;gap:6px">
            <button class="tb-btn" style="height:28px;font-size:12px" data-act="copy" data-val="${escapeHtml(p.status.proxyWsEndpoint || "")}">复制 WS</button>
            <button class="tb-btn" style="height:28px;font-size:12px" data-act="auto" data-id="${escapeHtml(p.id)}">详情 / 代码</button>
          </div>
        </div>
      `).join("")
    : "暂无运行中窗口，请先在「窗口管理」打开至少一个窗口。";

  // Cookies subpage selector (only rebuild options when list/status changed so open dropdowns stay open)
  const ckSel = $("#ck-page-select");
  const ckItems = state.profiles.map((p) => [p.id, `${p.name} (${p.status?.state === "Running" ? "运行中" : "已停止"})`]);
  const ckSig = JSON.stringify(ckItems);
  if (ckSel.dataset.sig !== ckSig) {
    const prev = ckSel.value;
    ckSel.innerHTML = ckItems.map(([id, label]) => `<option value="${escapeHtml(id)}">${escapeHtml(label)}</option>`).join("");
    if (prev && state.profiles.some((p) => p.id === prev)) ckSel.value = prev;
    ckSel.dataset.sig = ckSig;
  }
}

window.filterByProject = (folder) => {
  $("#flt-folder").value = folder;
  state.page = 1;
  switchNav("windows");
  renderWindowsTable();
};

window.toggleFav = (id) => {
  if (state.favorites.has(id)) state.favorites.delete(id);
  else state.favorites.add(id);
  localStorage.setItem("km_favorites", JSON.stringify(Array.from(state.favorites)));
  renderWindowsTable();
};

window.startProf = async (id) => {
  if (state.busyIds.has(id)) return;
  state.busyIds.add(id);
  renderWindowsTable();
  try {
    toast("正在加密写入 --kpp/opts 并启动 Chroma 内核...");
    await api(`/api/profiles/${id}/start`, { method: "POST" });
    toast("浏览器窗口已打开");
  } catch (e) {
    toast("启动失败: " + e.message);
  } finally {
    state.busyIds.delete(id);
    await refreshProfiles();
  }
};

window.stopProf = async (id) => {
  if (state.busyIds.has(id)) return;
  state.busyIds.add(id);
  renderWindowsTable();
  try {
    await api(`/api/profiles/${id}/stop`, { method: "POST" });
    toast("已发送 Browser.close 并关闭窗口");
  } catch (e) {
    toast("关闭失败: " + e.message);
  } finally {
    state.busyIds.delete(id);
    await refreshProfiles();
  }
};

// Delegated event listener for all dynamically rendered action controls (zero inline onclick -> DOM XSS immune)
function bindDelegatedActions(containerSel) {
  const el = $(containerSel);
  if (!el) return;
  el.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-act]");
    if (!btn || !el.contains(btn)) return;
    const act = btn.dataset.act;
    const id = btn.dataset.id || "";
    const val = btn.dataset.val || "";
    if (act === "edit") window.editProf(id);
    else if (act === "test-proxy") window.testOneProxy(id);
    else if (act === "cookies") window.openCookies(id);
    else if (act === "fav") window.toggleFav(id);
    else if (act === "start") window.startProf(id);
    else if (act === "stop") window.stopProf(id);
    else if (act === "ctx") window.openCtx(e, id);
    else if (act === "filter-proj") window.filterByProject(val);
    else if (act === "copy") window.copyText(val);
    else if (act === "auto") window.showAuto(id);
  });
}
bindDelegatedActions("#profiles-tbody");
bindDelegatedActions("#projects-grid");
bindDelegatedActions("#proxies-grid");
bindDelegatedActions("#cdp-live-list");

window.testOneProxy = async (id) => {
  const p = state.profiles.find((x) => x.id === id);
  if (!p) return;
  const px = p.proxy || {};
  if (!px.scheme || px.scheme === "none" || !px.host) {
    state.proxyLatency[id] = { ok: true, label: "直连" };
    renderWindowsTable();
    return toast(`${p.name}: Direct 直连模式`);
  }
  try {
    const t0 = performance.now();
    const res = await api("/api/tools/test-proxy", {
      method: "POST",
      json: { scheme: px.scheme, host: px.host, port: Number(px.port) || 0, username: px.username || "", password: px.password || "" },
    });
    const ms = Math.round(performance.now() - t0);
    state.proxyLatency[id] = { ok: Boolean(res.ok), label: res.ok ? `${ms}ms` : "失败" };
    renderWindowsTable();
    renderSecondaryDynamic();
    const last = (res.steps || []).slice(-1)[0];
    toast(`${p.name}: ${res.ok ? "✓" : "✕"} ${last ? last.detail : ""}`);
  } catch (e) {
    state.proxyLatency[id] = { ok: false, label: "异常" };
    renderWindowsTable();
    toast("测速失败: " + e.message);
  }
};

async function testAllProxies() {
  if (!state.profiles.length) return toast("当前暂无窗口");
  toast(`正在并发检测 ${state.profiles.length} 个窗口的代理节点...`);
  await Promise.all(state.profiles.map((p) => window.testOneProxy(p.id)));
  toast("全部代理节点检测完成");
}

window.openCtx = (e, id) => {
  e.stopPropagation();
  state.ctxId = id;
  const m = $("#ctx-menu");
  m.style.left = Math.min(window.innerWidth - 180, e.clientX - 130) + "px";
  m.style.top = Math.min(window.innerHeight - 230, e.clientY + 8) + "px";
  m.classList.add("open");
};

async function exportProfileZip(id) {
  try {
    const headers = API_TOKEN ? { "X-Kameleo-Token": API_TOKEN } : {};
    const resp = await fetch(`/api/profiles/${encodeURIComponent(id)}/export`, { headers });
    if (!resp.ok) {
      const text = await resp.text();
      let errMsg = resp.statusText;
      try {
        const parsed = JSON.parse(text);
        if (parsed && parsed.error) errMsg = parsed.error;
      } catch {}
      throw new Error(errMsg || `HTTP ${resp.status}`);
    }
    const blob = await resp.blob();
    const cd = resp.headers.get("content-disposition") || "";
    let filename = `kameleo-profile-${id.slice(0, 8)}.kprofile.zip`;
    const utf8Match = cd.match(/filename\*=UTF-8''([^;]+)/i);
    const asciiMatch = cd.match(/filename="([^"]+)"/i) || cd.match(/filename=([^;]+)/i);
    if (utf8Match && utf8Match[1]) {
      try { filename = decodeURIComponent(utf8Match[1].trim()); } catch {}
    } else if (asciiMatch && asciiMatch[1]) {
      filename = asciiMatch[1].trim();
    }
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(blobUrl), 15000);
    toast(`已导出配置包：${filename}`);
  } catch (e) {
    toast("导出失败: " + e.message);
  }
}

document.addEventListener("click", () => $("#ctx-menu").classList.remove("open"));
$$("#ctx-menu .ctx-item").forEach((btn) => {
  btn.onclick = async () => {
    const id = state.ctxId;
    if (!id) return;
    const act = btn.dataset.act;
    if (act === "edit") await editProf(id);
    else if (act === "cdp") showAuto(id);
    else if (act === "cookies") await openCookies(id);
    else if (act === "clone") {
      try {
        await api(`/api/profiles/${id}/duplicate`, { method: "POST", json: {} });
        toast("已克隆窗口");
        await refreshProfiles();
      } catch (e) { toast("克隆失败: " + e.message); }
    } else if (act === "export") {
      await exportProfileZip(id);
    } else if (act === "delete") {
      if (!confirm("确认永久删除该窗口及其隔离缓存数据？")) return;
      try {
        await api(`/api/profiles/${id}`, { method: "DELETE" });
        state.selected.delete(id);
        toast("已删除窗口");
        await refreshProfiles();
      } catch (e) { toast("删除失败: " + e.message); }
    }
  };
});

function updateFpBanner() {
  const fp = state.editingFp;
  if (!fp) return;
  $("#f-fp-summary").textContent = `${fp.os?.family || "-"} · ${fp.browser?.product || "chrome"} ${fp.browser?.major || ""} · ${fp.screen?.width || 1920}×${fp.screen?.height || 1080}`;
  $("#f-fp-gpu").textContent = `${fp.webglMeta?.vendor || ""} | ${fp.webglMeta?.renderer || ""}`;
  $("#f-ua").value = fp.userAgent?.full || "";
  $("#f-platform").value = fp.os?.platform || "Win32";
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

async function regenerateEditingFp(silent = false) {
  const osFamily = $("#f-os").value || "windows";
  const browserProduct = $("#f-browser-product").value || "chrome";
  const deviceType = osFamily === "android" ? "mobile" : "desktop";
  const seq = ++state.fpReqSeq;
  const reqKey = `${osFamily.toLowerCase()}|${browserProduct.toLowerCase()}`;
  const reqPromise = (async () => {
    const fp = await api("/api/fingerprints/generate", {
      method: "POST",
      json: {
        deviceType,
        osFamily,
        browserProduct,
        language: $("#f-language").value || "en-US",
        timezone: $("#f-timezone").value || "America/New_York",
      },
    });
    if (seq !== state.fpReqSeq) {
      return state.editingFp;
    }
    state.editingFp = fp;
    state.editingFpRerolled = true;
    updateFpBanner();
    $("#f-scr-w").value = fp.screen.width;
    $("#f-scr-h").value = fp.screen.height;
    $("#f-hw").value = fp.hardwareConcurrency;
    $("#f-mem").value = fp.deviceMemory;
    $("#f-touch").value = fp.maxTouchPoints;
    snapshotEditorInitial();
    if (!silent) {
      toast(`已同步生成 ${osFamily} · ${browserProduct} 真实硬件指纹`);
    }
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
  saveBtn.style.opacity = isRunning ? "0.55" : "";
  saveBtn.style.cursor = isRunning ? "not-allowed" : "";
  saveBtn.textContent = isRunning ? "运行中（请先关闭窗口）" : "确认保存";
  saveBtn.title = isRunning ? "窗口运行中，请先关闭窗口再修改配置" : "";
}

async function openNewProfileModal(presetFp = null) {
  $("#ed-title").textContent = "创建浏览器窗口";
  setEditorSaveReadOnly(false);
  $("#f-id").value = "";
  $("#f-name").value = `Profile-${Math.random().toString(36).slice(2, 6).toUpperCase()}`;
  $("#f-folder").value = $("#flt-folder").value !== "ALL" ? $("#flt-folder").value : "Default";
  $("#f-tags").value = "";
  $("#f-notes").value = "";
  $("#f-os").value = presetFp?.os?.family || state.quickOs;
  $("#f-browser-product").value = presetFp?.browser?.product || "chrome";
  $("#f-kernel").value = "";

  if (!presetFp) {
    const osFamily = $("#f-os").value;
    presetFp = await api("/api/fingerprints/generate", {
      method: "POST",
      json: {
        deviceType: osFamily === "android" ? "mobile" : "desktop",
        osFamily,
        browserProduct: $("#f-browser-product").value,
      },
    });
  }
  state.fpReqSeq++;
  state.pendingFpPromise = null;
  state.pendingFpKey = "";
  state.editingProfile = null;
  state.editingFpRerolled = false;
  state.editingFp = presetFp;
  updateFpBanner();

  $("#f-canvas").value = "intelligent";
  $("#f-webgl").value = "noise";
  $("#f-audio").value = "noise";
  $("#f-webgl-meta-mode").value = "automatic";
  $("#f-gpu-vendor").value = "";
  $("#f-gpu-renderer").value = "";
  $("#f-webrtc-mode").value = "automatic";
  $("#f-webrtc-ip").value = "";
  $("#f-fonts").value = "automatic";
  $("#f-tz-mode").value = "automatic";
  $("#f-timezone").value = presetFp.timezone || "America/New_York";
  $("#f-lang-mode").value = "automatic";
  $("#f-language").value = presetFp.language || "en-US";
  $("#f-languages").value = "";
  $("#f-scr-w").value = presetFp.screen?.width || 1920;
  $("#f-scr-h").value = presetFp.screen?.height || 1080;
  $("#f-hw").value = presetFp.hardwareConcurrency || 8;
  $("#f-mem").value = presetFp.deviceMemory || 8;
  $("#f-touch").value = presetFp.maxTouchPoints || 0;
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
  $("#f-px-tunnel").checked = true; $("#f-px-udp").checked = true;
  $("#f-start-page").value = "about:blank";
  $("#f-pwd-mgr").value = "enabled";
  $("#f-args").value = "";
  $("#f-headless").checked = false;
  $("#proxy-test-res").textContent = "";
  state.lastProxyGeo = null;
  $("#btn-sync-geoip").style.display = "none";
  snapshotEditorInitial();

  switchDrawerTab("basic");
  $("#drawer-editor").classList.add("open");
}

window.editProf = async (id) => {
  try {
    const p = await api(`/api/profiles/${id}`);
    const fp = p.fingerprint;
    const sp = p.spoofing || {};
    const px = p.proxy || {};
    const bs = p.browserSettings || {};
    state.fpReqSeq++;
    state.pendingFpPromise = null;
    state.pendingFpKey = "";
    state.editingProfile = p;
    state.editingFpRerolled = false;
    state.editingFp = fp;

    const isRunning = p.status?.state === "Running";
    $("#ed-title").textContent = isRunning ? `编辑窗口 · ${p.name}（运行中·只读）` : `编辑窗口 · ${p.name}`;
    setEditorSaveReadOnly(isRunning);
    if (isRunning) {
      toast("该窗口正在运行中（当前为只读预览，请先关闭窗口再保存修改）");
    }
    $("#f-id").value = p.id;
    $("#f-name").value = p.name;
    $("#f-folder").value = p.folder || "Default";
    $("#f-tags").value = (p.tags || []).join(", ");
    $("#f-notes").value = p.notes || "";
    $("#f-os").value = fp.os?.family || "windows";
    $("#f-browser-product").value = fp.browser?.product || "chrome";
    $("#f-kernel").value = bs.kernelId || "";
    updateFpBanner();

    $("#f-canvas").value = sp.canvas || "intelligent";
    $("#f-webgl").value = sp.webgl || "noise";
    $("#f-audio").value = sp.audio || "noise";
    $("#f-webgl-meta-mode").value = sp.webglMeta?.mode || "automatic";
    $("#f-gpu-vendor").value = sp.webglMeta?.vendor || "";
    $("#f-gpu-renderer").value = sp.webglMeta?.renderer || "";
    $("#f-webrtc-mode").value = sp.webrtc?.mode || "automatic";
    $("#f-webrtc-ip").value = sp.webrtc?.publicIp || "";
    $("#f-fonts").value = sp.fonts || "automatic";
    $("#f-tz-mode").value = sp.timezone?.mode || "automatic";
    $("#f-timezone").value = sp.timezone?.value || fp.timezone || "America/New_York";
    const isAutoLang = sp.language === "automatic";
    $("#f-lang-mode").value = isAutoLang ? "automatic" : "manual";
    $("#f-language").value = isAutoLang ? (fp.language || "en-US") : (sp.language || fp.language || "en-US");
    $("#f-languages").value = sp.languages ?? "";
    $("#f-scr-w").value = sp.screen?.width || fp.screen?.width || 1920;
    $("#f-scr-h").value = sp.screen?.height || fp.screen?.height || 1080;
    $("#f-hw").value = sp.hardwareConcurrency?.value || fp.hardwareConcurrency || 8;
    $("#f-mem").value = sp.deviceMemory?.value || fp.deviceMemory || 8;
    $("#f-touch").value = sp.maxTouchPoints?.value ?? fp.maxTouchPoints ?? 0;
    $("#f-geo-mode").value = sp.geolocation?.mode || "automatic";
    $("#f-geo-lat").value = sp.geolocation?.mode === "manual" ? sp.geolocation.latitude : "";
    $("#f-geo-lng").value = sp.geolocation?.mode === "manual" ? sp.geolocation.longitude : "";
    $("#f-md-ai").value = sp.mediaDevices?.audioIn ?? 1;
    $("#f-md-ao").value = sp.mediaDevices?.audioOut ?? 1;
    $("#f-md-vi").value = sp.mediaDevices?.videoIn ?? 1;
    $("#f-wgpu-block").checked = Boolean(sp.webgpu?.block || sp.webgpu?.mode === "block");
    $("#f-battery").checked = sp.battery !== false;
    $("#f-bluetooth").checked = sp.bluetooth !== false;
    $("#f-shadow").checked = Boolean(sp.forceOpenShadowRoot);

    $("#f-px-scheme").value = px.scheme || "none";
    $("#f-px-host").value = px.host || "";
    $("#f-px-port").value = px.port || 0;
    $("#f-px-user").value = px.username || "";
    $("#f-px-pass").value = px.password || "";
    $("#f-px-tunnel").checked = px.useLocalTunnel !== false;
    $("#f-px-udp").checked = px.webrtcSocks5Udp !== false;
    $("#f-start-page").value = bs.startPage || "about:blank";
    $("#f-pwd-mgr").value = bs.passwordManager || "enabled";
    $("#f-args").value = (bs.arguments || []).join("\n");
    $("#f-headless").checked = Boolean(bs.headless);
    $("#proxy-test-res").textContent = "";
    state.lastProxyGeo = null;
    $("#btn-sync-geoip").style.display = "none";
    snapshotEditorInitial();

    switchDrawerTab("basic");
    $("#drawer-editor").classList.add("open");
  } catch (e) {
    toast("加载配置失败: " + e.message);
  }
};

window.showAuto = (id) => {
  const p = state.profiles.find((x) => x.id === id);
  if (!p || p.status?.state !== "Running") return toast("请先打开该窗口，再查看 CDP 接入点");
  $("#auto-http").value = p.status.cdpHttpUrl || "";
  $("#auto-ws").value = p.status.proxyWsEndpoint || "";
  $("#auto-pw").value = `from playwright.sync_api import sync_playwright\n\nwith sync_playwright() as p:\n    browser = p.chromium.connect_over_cdp("${location.origin}/cdp/${p.id}")\n    page = browser.contexts[0].pages[0]\n    page.goto("https://example.com")\n    print(page.title())`;
  $("#modal-auto").classList.add("open");
};

window.openCookies = async (id) => {
  const p = state.profiles.find((x) => x.id === id);
  state.cookieProfileId = id;
  $("#ck-profile-name").textContent = p ? p.name : id;
  $("#ck-json").value = "加载中...";
  $("#ck-status").textContent = "";
  $("#modal-cookies").classList.add("open");
  try {
    const res = await api(`/api/profiles/${id}/cookies`);
    $("#ck-json").value = JSON.stringify(res.cookies || [], null, 2);
    $("#ck-status").textContent = `共读取 ${(res.cookies || []).length} 条 Cookie`;
  } catch (e) {
    $("#ck-json").value = "[]";
    $("#ck-status").textContent = "提示: " + e.message;
  }
};

window.copyText = (txt) => {
  if (!txt) return;
  navigator.clipboard?.writeText(txt);
  toast("已复制: " + txt);
};

async function searchFingerprints() {
  const params = new URLSearchParams({ limit: "24" });
  if ($("#fp-os").value) params.set("osFamily", $("#fp-os").value);
  if ($("#fp-browser").value) params.set("browserProduct", $("#fp-browser").value);
  if ($("#fp-query").value.trim()) params.set("q", $("#fp-query").value.trim());
  const data = await api(`/api/fingerprints/search?${params.toString()}`);
  $("#fp-grid").innerHTML = (data.fingerprints || []).map((fp, i) => `
    <div class="s-card">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <strong>${escapeHtml(fp.os?.family)} · ${escapeHtml(fp.browser?.product)} ${escapeHtml(fp.browser?.major)}</strong>
        <span class="tag-pill">${fp.screen?.width}×${fp.screen?.height}</span>
      </div>
      <div style="font-size:11.5px;font-family:var(--font-mono);color:var(--text-2);min-height:32px">${escapeHtml(fp.webglMeta?.renderer || "-")}</div>
      <div style="font-size:12px;color:var(--text-3)">${fp.hardwareConcurrency} 核 · ${fp.deviceMemory}GB · ${fp.fonts?.length || 0} 字体</div>
      <button class="tb-btn" style="height:29px;justify-content:center;margin-top:4px" data-fp-idx="${i}">用此指纹创建窗口</button>
    </div>
  `).join("");
  $$("[data-fp-idx]").forEach((btn) => {
    btn.onclick = () => openNewProfileModal(data.fingerprints[Number(btn.dataset.fpIdx)]);
  });
}

async function refreshKernels() {
  const data = await api("/api/kernels");
  state.kernels = data.kernels || [];
  if (state.kernels.length) {
    $("#hdr-kernel-summary").textContent = `离线 Chroma ${state.kernels[0].majorVersion || ""} · 无限窗口 →`;
  }
  $("#f-kernel").innerHTML = `<option value="">自动选用最新 Chroma</option>` +
    state.kernels.map((k) => `<option value="${escapeHtml(k.id)}">${escapeHtml(k.id)} (${escapeHtml(k.fullVersion)})</option>`).join("");
  $("#kernels-grid").innerHTML = state.kernels.map((k) => `
    <div class="s-card">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <strong>Chroma ${k.majorVersion || ""} (${escapeHtml(k.id)})</strong>
        <span class="tag-pill">已安装 · ${k.sizeMb} MB</span>
      </div>
      <div style="font-size:12px;color:var(--text-2)">完整版本：${escapeHtml(k.fullVersion || "-")}</div>
      <div style="font-size:11.5px;font-family:var(--font-mono);color:var(--text-3);word-break:break-all">${escapeHtml(k.exePath)}</div>
    </div>
  `).join("") || `<div class="empty-state">未扫描到 Chroma 内核，请确认程序同级 kernels/ 目录完整或导入 .7z 安装包。</div>`;
}

function switchNav(nav) {
  state.activeNav = nav;
  $$(".nav-item[data-nav]").forEach((b) => b.classList.toggle("active", b.dataset.nav === nav));
  $$(".page-view").forEach((v) => v.classList.toggle("active", v.id === "pv-" + nav));
  if (nav === "fingerprints") searchFingerprints();
  if (nav === "kernels") refreshKernels();
}

function switchDrawerTab(ft) {
  $$(".d-tab").forEach((b) => b.classList.toggle("active", b.dataset.ftab === ft));
  $$(".fpane").forEach((p) => p.classList.toggle("active", p.dataset.fpane === ft));
}

// Event bindings
$$(".nav-item[data-nav]").forEach((b) => { b.onclick = () => switchNav(b.dataset.nav); });
$$(".tab-btn[data-wt]").forEach((b) => {
  b.onclick = () => {
    $$(".tab-btn[data-wt]").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    state.activeTab = b.dataset.wt;
    state.page = 1;
    renderWindowsTable();
  };
});
$$(".d-tab").forEach((b) => { b.onclick = () => switchDrawerTab(b.dataset.ftab); });
$$(".close-drawer").forEach((b) => { b.onclick = () => $(`#${b.dataset.close}`).classList.remove("open"); });
$$(".drawer-mask").forEach((m) => { m.onclick = (e) => { if (e.target === m) m.classList.remove("open"); }; });

$("#btn-new-profile").onclick = () => openNewProfileModal();
$("#btn-quick-create").onclick = async () => {
  try {
    const created = await api("/api/profiles", {
      method: "POST",
      json: { name: `Quick-${Math.random().toString(36).slice(2, 6).toUpperCase()}`, osFamily: state.quickOs, folder: $("#flt-folder").value !== "ALL" ? $("#flt-folder").value : "Default" },
    });
    toast(`已快速创建 ${created.name} (${state.quickOs})`);
    await refreshProfiles();
  } catch (e) { toast("快速创建失败: " + e.message); }
};
$("#btn-quick-tpl").onclick = () => {
  const seq = ["windows", "macos", "linux", "android"];
  state.quickOs = seq[(seq.indexOf(state.quickOs) + 1) % seq.length];
  toast(`快速创建默认系统已切换为：${state.quickOs}`);
};
$("#btn-toggle-filter").onclick = () => $("#filter-strip").classList.toggle("open");
$("#btn-flt-reset").onclick = () => { $("#flt-os").value = ""; $("#flt-folder").value = "ALL"; $("#search-input").value = ""; state.page = 1; renderWindowsTable(); };
$("#flt-os").onchange = () => { state.page = 1; renderWindowsTable(); };
$("#flt-folder").onchange = () => { state.page = 1; renderWindowsTable(); };
$("#search-input").oninput = () => { state.page = 1; renderWindowsTable(); };
$("#btn-eye-notes").onclick = () => { state.showNotes = !state.showNotes; renderWindowsTable(); };
$("#btn-toggle-notes-top").onclick = () => { state.showNotes = !state.showNotes; renderWindowsTable(); };
$("#btn-goto-cdp").onclick = () => switchNav("cdp");
$("#btn-banner-kernels").onclick = () => switchNav("kernels");
$("#btn-test-all-proxy").onclick = testAllProxies;
$("#btn-px-retest-all").onclick = testAllProxies;
$("#btn-tb-refresh").onclick = () => { toast("列表已刷新"); refreshProfiles(); };
$("#btn-top-refresh").onclick = () => { toast("状态已刷新"); refreshProfiles(); };
$("#btn-fp-search").onclick = searchFingerprints;
$("#btn-copy-ws").onclick = () => copyText($("#auto-ws").value);

$("#cb-all").onchange = (e) => {
  const checked = e.target.checked;
  e.target.indeterminate = false;
  $$(".row-cb").forEach((cb) => {
    cb.checked = checked;
    if (checked) state.selected.add(cb.dataset.id);
    else state.selected.delete(cb.dataset.id);
  });
  updateBatchBar();
};
$("#btn-batch-start").onclick = async () => {
  for (const id of Array.from(state.selected)) await window.startProf(id);
};
$("#btn-batch-stop").onclick = async () => {
  for (const id of Array.from(state.selected)) await window.stopProf(id);
};

$("#pg-size").onchange = (e) => { state.pageSize = Number(e.target.value) || 20; state.page = 1; renderWindowsTable(); };
$("#pg-prev").onclick = () => { if (state.page > 1) { state.page--; renderWindowsTable(); } };
$("#pg-next").onclick = () => {
  const maxP = Math.max(1, Math.ceil(getFilteredProfiles().length / state.pageSize));
  if (state.page < maxP) { state.page++; renderWindowsTable(); }
};

$("#f-os").onchange = () => { regenerateEditingFp().catch((e) => toast("指纹同步失败: " + e.message)); };
$("#f-browser-product").onchange = () => { regenerateEditingFp().catch((e) => toast("指纹同步失败: " + e.message)); };
$("#btn-reroll-fp").onclick = () => { regenerateEditingFp().catch((e) => toast("抽样失败: " + e.message)); };

$("#btn-save-profile").onclick = async () => {
  const id = $("#f-id").value;
  if (id && state.editingProfile?.status?.state === "Running") {
    return toast("窗口运行中，请先关闭窗口再保存配置修改");
  }
  const selOs = $("#f-os").value || "windows";
  const selBrowser = $("#f-browser-product").value || "chrome";
  const selKey = `${selOs.toLowerCase()}|${selBrowser.toLowerCase()}`;
  // Wait for any in-flight OS/browser onchange fingerprint request instead of racing it
  if (state.pendingFpPromise && state.pendingFpKey === selKey) {
    try {
      await state.pendingFpPromise;
    } catch (e) {
      return toast("生成匹配指纹失败: " + e.message);
    }
  }
  // Reconcile OS/browser selectors with state.editingFp if changed without clicking reroll
  if (
    !state.editingFp ||
    (state.editingFp.os?.family || "").toLowerCase() !== selOs.toLowerCase() ||
    (state.editingFp.browser?.product || "").toLowerCase() !== selBrowser.toLowerCase()
  ) {
    try {
      await regenerateEditingFp(true);
    } catch (e) {
      return toast("生成匹配指纹失败: " + e.message);
    }
  }
  const fp = state.editingFp;
  const prevProf = state.editingProfile;
  const prevSp = prevProf?.spoofing || {};
  const init = state.editingInitial;

  const uaInput = $("#f-ua").value.trim();
  if (uaInput && uaInput !== fp.userAgent.full && uaInput !== fp.userAgent.reduced) {
    fp.userAgent.full = uaInput;
    fp.userAgent.reduced = uaInput;
  }
  fp.os.platform = $("#f-platform").value.trim() || fp.os.platform;

  const scrW = Number($("#f-scr-w").value) || fp.screen?.width || 1920;
  const scrH = Number($("#f-scr-h").value) || fp.screen?.height || 1080;
  const hwVal = Number($("#f-hw").value) || fp.hardwareConcurrency || 8;
  const memVal = Number($("#f-mem").value) || fp.deviceMemory || 8;
  const touchVal = Number($("#f-touch").value) || 0;

  const scrChanged = !init || scrW !== init.scrW || scrH !== init.scrH;
  const hwChanged = !init || hwVal !== init.hw;
  const memChanged = !init || memVal !== init.mem;
  const touchChanged = !init || touchVal !== init.touch;

  // Preserve macOS Retina colorDepth/devicePixelRatio AND existing `off`/`automatic` modes when untouched!
  const prevScr = prevSp.screen || {};
  const screenObj = state.editingFpRerolled
    ? {
        mode: scrChanged ? "manual" : "automatic",
        width: scrW,
        height: scrH,
        colorDepth: fp.screen?.colorDepth ?? 24,
        devicePixelRatio: fp.screen?.devicePixelRatio ?? 1.0,
      }
    : (prevProf && !scrChanged)
      ? {
          ...prevScr,
          mode: prevScr.mode || "automatic",
          width: scrW,
          height: scrH,
          colorDepth: prevScr.colorDepth ?? fp.screen?.colorDepth ?? 24,
          devicePixelRatio: prevScr.devicePixelRatio ?? fp.screen?.devicePixelRatio ?? 1.0,
        }
      : {
          mode: scrChanged ? "manual" : (prevScr.mode || "automatic"),
          width: scrW,
          height: scrH,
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
  const langsVal = langMode === "automatic" ? ($("#f-languages").value.trim() || "") : $("#f-languages").value.trim();

  // Preserve bookmarks, preferences, extensions, and startupUrls from existing profile on edit
  const prevBs = prevProf?.browserSettings || {};
  const browserSettings = {
    kernelId: $("#f-kernel").value,
    startPage: $("#f-start-page").value.trim() || "about:blank",
    passwordManager: $("#f-pwd-mgr").value,
    headless: $("#f-headless").checked,
    arguments: $("#f-args").value.split("\n").map((s) => s.trim()).filter(Boolean),
  };
  if (prevBs.bookmarks !== undefined) browserSettings.bookmarks = prevBs.bookmarks;
  if (prevBs.preferences !== undefined) browserSettings.preferences = prevBs.preferences;
  if (prevBs.extensions !== undefined) browserSettings.extensions = prevBs.extensions;
  if (prevBs.startupUrls !== undefined) browserSettings.startupUrls = prevBs.startupUrls;

  const payload = {
    name: $("#f-name").value.trim() || "Profile",
    folder: $("#f-folder").value.trim() || "Default",
    tags: $("#f-tags").value.split(",").map((s) => s.trim()).filter(Boolean),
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
      scheme: $("#f-px-scheme").value,
      host: $("#f-px-host").value.trim(),
      port: Number($("#f-px-port").value) || 0,
      username: $("#f-px-user").value,
      password: $("#f-px-pass").value,
      useLocalTunnel: $("#f-px-tunnel").checked,
      webrtcSocks5Udp: $("#f-px-udp").checked,
    },
    browserSettings,
  };
  try {
    if (id) { await api(`/api/profiles/${id}`, { method: "PUT", json: payload }); toast("已保存配置修改"); }
    else { await api("/api/profiles", { method: "POST", json: payload }); toast("新窗口创建成功"); }
    $("#drawer-editor").classList.remove("open");
    await refreshProfiles();
  } catch (e) { toast("保存失败: " + e.message); }
};

$("#btn-test-proxy").onclick = async () => {
  $("#proxy-test-res").textContent = "纯 Rust 握手与出口 GeoIP 探测中...";
  $("#btn-sync-geoip").style.display = "none";
  state.lastProxyGeo = null;
  try {
    const res = await api("/api/tools/test-proxy", {
      method: "POST",
      json: { scheme: $("#f-px-scheme").value, host: $("#f-px-host").value.trim(), port: Number($("#f-px-port").value) || 0, username: $("#f-px-user").value, password: $("#f-px-pass").value, checkGeoip: true },
    });
    if (res.ok && res.geo) {
      state.lastProxyGeo = res.geo;
      $("#btn-sync-geoip").style.display = "inline-flex";
      $("#proxy-test-res").textContent = `✓ 出口 IP: ${res.geo.ip} | ${res.geo.country} ${res.geo.city} | 时区: ${res.geo.timezone} | 延迟: ${res.geo.latencyMs}ms`;
    } else {
      const last = (res.steps || []).slice(-1)[0];
      $("#proxy-test-res").textContent = (res.ok ? "✓ " : "✕ ") + (last ? last.detail : "");
    }
  } catch (e) { $("#proxy-test-res").textContent = "✕ " + e.message; }
};

$("#btn-sync-geoip").onclick = () => {
  const g = state.lastProxyGeo;
  if (!g) return;
  $("#f-tz-mode").value = "manual";
  $("#f-timezone").value = g.timezone;
  $("#f-geo-mode").value = "manual";
  $("#f-geo-lat").value = g.latitude;
  $("#f-geo-lng").value = g.longitude;
  $("#f-webrtc-mode").value = "manual";
  $("#f-webrtc-ip").value = g.ip;
  $("#f-lang-mode").value = "manual";
  $("#f-language").value = g.language;
  $("#f-languages").value = g.languages;
  toast(`已按代理出口 (${g.ip} · ${g.timezone}) 同步时区/定位/WebRTC/语言`);
};

$("#btn-ck-save").onclick = async () => {
  try {
    const arr = JSON.parse($("#ck-json").value);
    const res = await api(`/api/profiles/${state.cookieProfileId}/cookies`, { method: "POST", json: { cookies: arr } });
    toast(`已写入 ${res.added} 条 Cookie`);
    $("#modal-cookies").classList.remove("open");
  } catch (e) { toast("写入失败: " + e.message); }
};
$("#btn-ck-clear").onclick = async () => {
  try {
    await api(`/api/profiles/${state.cookieProfileId}/cookies`, { method: "DELETE" });
    $("#ck-json").value = "[]";
    toast("已清空全部 Cookie");
  } catch (e) { toast("清空失败: " + e.message); }
};

$("#btn-ck-page-load").onclick = async () => {
  const id = $("#ck-page-select").value;
  if (!id) return;
  try {
    const res = await api(`/api/profiles/${id}/cookies`);
    $("#ck-page-json").value = JSON.stringify(res.cookies || [], null, 2);
    $("#ck-page-status").textContent = `共 ${(res.cookies || []).length} 条`;
  } catch (e) { $("#ck-page-status").textContent = e.message; }
};
$("#btn-ck-page-save").onclick = async () => {
  const id = $("#ck-page-select").value;
  if (!id) return;
  try {
    const res = await api(`/api/profiles/${id}/cookies`, { method: "POST", json: { cookies: JSON.parse($("#ck-page-json").value) } });
    toast(`已写入 ${res.added} 条 Cookie`);
  } catch (e) { toast("写入失败: " + e.message); }
};
$("#btn-ck-page-clear").onclick = async () => {
  const id = $("#ck-page-select").value;
  if (!id) return;
  try {
    await api(`/api/profiles/${id}/cookies`, { method: "DELETE" });
    $("#ck-page-json").value = "[]";
    toast("已清空 Cookie");
  } catch (e) { toast("清空失败: " + e.message); }
};

$("#import-zip-input").onchange = async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  try {
    const hdrs = API_TOKEN ? { "X-Kameleo-Token": API_TOKEN } : {};
    const resp = await fetch("/api/profiles/import", { method: "POST", headers: hdrs, body: await file.arrayBuffer() });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "导入失败");
    toast("已导入窗口: " + data.name);
    await refreshProfiles();
  } catch (err) { toast("导入失败: " + err.message); }
  e.target.value = "";
};

async function importLegacy() {
  try {
    const res = await api("/api/profiles/import-legacy", { method: "POST" });
    toast(`已从原版 Workspace 导入 ${res.count} 个环境`);
    await refreshProfiles();
  } catch (e) { toast("导入失败: " + e.message); }
}
$("#btn-top-legacy").onclick = importLegacy;
$("#btn-nav-legacy").onclick = importLegacy;

function showHealthDiag() {
  const h = state.health;
  if (!h) return toast("引擎状态未知");
  const rows = [
    ["引擎名称", `${h.name || "Kameleo Rust"} v${h.version || "2.0.0"}`, true],
    ["本地服务监听", `${h.host}:${h.port}`, true],
    ["本地 API 防护", "零 CORS + Origin/Host 严格校验 + 256-bit 会话 Token", true],
    ["SQLite 持久化", h.sqliteWal ? "WAL 高并发模式 (内联静态)" : "标准模式", true],
    ["c.db 画布与硬件库", h.hasCdb ? "已就绪 (777 硬件 / AES-256-CBC)" : "未检测到 c.db", Boolean(h.hasCdb)],
    ["代理与隧道引擎", h.pureRustSsh ? "100% Pure Rust (SOCKS5 TCP+UDP / HTTP+TLS / russh)" : "兼容模式", true],
    ["内核解压引擎", h.pureRust7z ? "100% Pure Rust (sevenz-rust)" : "7z.exe", true],
    ["内核运行模式", h.embeddedBundle ? "单文件内嵌自释放 (Zstd Overlay)" : "本地独立目录", true],
    ["当前内核目录", h.kernelsDir || "-", true],
    ["已安装 Chroma 内核", `${h.kernelCount || 0} 个`, (h.kernelCount || 0) > 0],
    ["运行中窗口实例", `${h.runningCount || 0} / ∞`, true],
  ];
  $("#health-kv-list").innerHTML = rows.map(([k, v, ok]) =>
    `<div class="h-kv"><span>${escapeHtml(k)}</span><strong class="${ok ? "ok" : ""}">${escapeHtml(v)}</strong></div>`
  ).join("");
  $("#modal-health").classList.add("open");
}
$("#btn-engine-diag").onclick = showHealthDiag;
$("#btn-health-check").onclick = showHealthDiag;
$("#btn-nav-health").onclick = showHealthDiag;
$("#btn-health-import-leg").onclick = () => { $("#modal-health").classList.remove("open"); importLegacy(); };
$("#btn-health-stop-all").onclick = async () => {
  try {
    await api("/api/profiles/stop-all", { method: "POST" });
    toast("已优雅关闭全部运行中的浏览器窗口");
    $("#modal-health").classList.remove("open");
    await refreshProfiles();
  } catch (e) { toast("操作失败: " + e.message); }
};

function applyTheme(t) {
  document.documentElement.setAttribute("data-theme", t);
  localStorage.setItem("km_theme", t);
}
if (localStorage.getItem("km_theme") === "dark") applyTheme("dark");
$("#btn-theme-toggle").onclick = () => {
  const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
  applyTheme(next);
  toast(next === "dark" ? "已切换至 Roxy 护眼暗色主题" : "已切换至 Roxy 冰川蓝浅色主题");
};

$("#btn-install-kernel").onclick = async () => {
  const path = $("#kernel-archive-path").value.trim();
  if (!path) return toast("请输入 .7z 归档路径");
  try {
    toast("正在使用纯 Rust sevenz 引擎解压内核...");
    await api("/api/kernels/install", { method: "POST", json: { archivePath: path } });
    toast("内核安装完成");
    await refreshKernels();
  } catch (e) { toast("安装失败: " + e.message); }
};

document.addEventListener("contextmenu", (e) => {
  if (!e.target.closest("input, textarea, pre, code")) e.preventDefault();
});

document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
    e.preventDefault();
    $("#search-input").focus();
  } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") {
    e.preventDefault();
    openNewProfileModal();
  } else if (e.key === "Escape") {
    $$(".drawer-mask.open").forEach((m) => m.classList.remove("open"));
    $("#ctx-menu").classList.remove("open");
  }
});

(async () => {
  await refreshKernels();
  await refreshProfiles();
  setInterval(refreshProfiles, 5000);
})();
