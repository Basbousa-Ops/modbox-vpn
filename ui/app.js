/* ModBox VPN frontend controller — customer-ready, EN/AR + RTL, diffed DOM & idle-aware polling */

"use strict";

const MAX_LOG_LINES = 600;
const APP_VERSION = "1.3.18";

const t = (key, fallback) => (window.I18N ? window.I18N.t(key, fallback) : (fallback || key));

const STANDALONE_MODULES = [
  { id: "configs", name: "Servers & Configs", tab_id: "tab-configs", icon: "server", loaded: true },
  { id: "split_tunnel", name: "Split Tunneling", tab_id: "tab-split", icon: "split", loaded: true },
  { id: "traffic_stats", name: "Traffic & App Usage", tab_id: "tab-traffic", icon: "activity", loaded: true },
  { id: "bandwidth_limiter", name: "Bandwidth Limiter", tab_id: "tab-limiter", icon: "gauge", loaded: true },
  { id: "lan_proxy", name: "LAN Proxy Sharing", tab_id: "tab-lan", icon: "share", loaded: true },
  { id: "kill_switch", name: "Kill Switch", tab_id: "tab-killswitch", icon: "shield", loaded: true },
  { id: "live_logs", name: "Live Logs", tab_id: "tab-logs", icon: "terminal", loaded: true },
  { id: "ai_assistant", name: "AI Assistant", tab_id: "tab-ai", icon: "sparkles", loaded: true },
  { id: "windows_integration", name: "Windows Integration", tab_id: null, icon: "monitor", loaded: true },
  { id: "updater", name: "Auto-Updater", tab_id: null, icon: "refresh", loaded: true },
];

const state = {
  standalone: false,
  activeTab: "tab-dashboard",
  activeToolTab: "tool-traffic",
  activeSettingsTab: "set-general",
  appVersion: APP_VERSION,
  coreVersion: "sing-box",
  isAdmin: false,
  helperAvailable: false,
  portableMode: false,
  modules: [],
  profilesData: { profiles: [], subscriptions: [], selected_id: null },
  settings: null,
  status: null,
  localConnecting: false,
  logCategory: "All",
  lastLogId: 0,
  logSearchSeq: 0,
  speedHistory: [],
  procPickerTarget: "split",
  runningProcs: [],
  manualMode: "form",
  editingOutboundMeta: null,
  warpHealth: null,
  warpHealthSeq: 0,
  polling: false,
  pollTimer: null,
  dismissedUpdateVersion: null,
  lastUpdateBannerSig: null,
  // Diffing signatures to avoid unnecessary DOM / canvas mutations
  lastSidebarSig: null,
  lastHeroSig: null,
  lastPillsSig: null,
  lastStatsSig: null,
  lastProfilesSig: null,
  lastTrafficSig: null,
  lastLimiterSig: null,
  lastLanSig: null,
  aiState: {
    config: null,
    messages: [],
    configured: false,
    status_text: "Endpoint Needed",
    sending: false,
    pendingPrompt: "",
    configOpen: false,
    initialized: false,
    fetchedModels: [],
  },
};

function makeSvg(size, body, strokeWidth = 2, extraAttrs = "") {
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${strokeWidth}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"${extraAttrs}>${body}</svg>`;
}

const ICON_MAP = {
  dashboard: makeSvg(16, '<path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>'),
  server: makeSvg(16, '<rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><line x1="6" y1="6.5" x2="6.01" y2="6.5"/><line x1="6" y1="17.5" x2="6.01" y2="17.5"/>'),
  split: makeSvg(16, '<path d="M16 3h5v5"/><path d="M8 3H3v5"/><path d="M12 22v-8.3a4 4 0 0 0-1.17-2.83L3 3"/><path d="m15 9 6-6"/>', 2, ' class="flip-rtl"'),
  tools: makeSvg(16, '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>'),
  settings: makeSvg(16, '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>'),
  sparkles: makeSvg(16, '<path d="m12 3-1.912 5.813a2 2 0 0 1-1.275 1.275L3 12l5.813 1.912a2 2 0 0 1 1.275 1.275L12 21l1.912-5.813a2 2 0 0 1 1.275-1.275L21 12l-5.813-1.912a2 2 0 0 1-1.275-1.275L12 3Z"/>'),
};

const ICON_CLOSE = makeSvg(13, '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>', 2.4);
const ICON_CHECK = makeSvg(12, '<polyline points="20 6 9 17 4 12"/>', 2.6);
const ICON_DOWN = makeSvg(11, '<line x1="12" y1="5" x2="12" y2="19"/><polyline points="19 12 12 19 5 12"/>', 2.4, ' style="vertical-align:-1px;"');
const ICON_UP = makeSvg(11, '<line x1="12" y1="19" x2="12" y2="5"/><polyline points="5 12 12 5 19 12"/>', 2.4, ' style="vertical-align:-1px;"');

function api() {
  return window.pywebview && window.pywebview.api ? window.pywebview.api : null;
}

async function callMod(method, args = []) {
  const bridge = api();
  if (!bridge || typeof bridge.call_api !== "function") {
    return { ok: false, error: t("status.bridge_error", "Backend bridge is not ready yet.") };
  }
  return await bridge.call_api(method, args);
}

async function withBusy(btn, fn, timeoutMs = 35000) {
  if (!btn || btn.disabled) return;
  btn.disabled = true;
  btn.classList.add("busy");
  const watchdog = setTimeout(() => {
    btn.classList.remove("busy");
    btn.disabled = false;
  }, timeoutMs);
  try {
    await fn();
  } catch (err) {
    toast(err?.message || String(err), true);
  } finally {
    clearTimeout(watchdog);
    btn.classList.remove("busy");
    btn.disabled = false;
  }
}

function toast(msg, isError = false) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = msg;
  el.className = "toast show" + (isError ? " error" : "");
  clearTimeout(el._t);
  el._t = setTimeout(() => (el.className = "toast"), 3600);
}

function openModal(id) {
  document.getElementById(id)?.classList.add("open");
}
function closeModal(id) {
  document.getElementById(id)?.classList.remove("open");
}
window.closeModal = closeModal;

function fmtBytes(n) {
  n = Number(n || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(2)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

function fmtSpeed(n) {
  return `${fmtBytes(n)}/s`;
}

function fmtUptime(sec) {
  sec = Math.max(0, Number(sec || 0));
  const h = String(Math.floor(sec / 3600)).padStart(2, "0");
  const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
  const s = String(sec % 60).padStart(2, "0");
  return `${h}:${m}:${s}`;
}

function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function setTextIfChanged(id, text) {
  const el = document.getElementById(id);
  if (el && el.textContent !== text) {
    el.textContent = text;
  }
}

function isModuleLoaded(modId) {
  return state.modules.some((m) => m.id === modId && m.loaded);
}

const TOOL_TABS = [
  { paneId: "tool-traffic", modId: "traffic_stats" },
  { paneId: "tool-limiter", modId: "bandwidth_limiter" },
  { paneId: "tool-lan", modId: "lan_proxy" },
  { paneId: "tool-killswitch", modId: "kill_switch" },
  { paneId: "tool-ai", modId: "ai_assistant" },
];

function hasAnyToolModule() {
  return TOOL_TABS.some((item) => isModuleLoaded(item.modId));
}

function isLogsViewVisible() {
  return (
    !document.hidden &&
    state.activeTab === "tab-settings" &&
    state.activeSettingsTab === "set-logs" &&
    isModuleLoaded("live_logs")
  );
}

/* ---------------- Localization & RTL ---------------- */

function hasPrivilegedAccess() {
  return Boolean(state.isAdmin || state.helperAvailable);
}

function syncPrivilegeUi() {
  const priv = hasPrivilegedAccess();
  document.getElementById("admin-banner")?.classList.toggle("hidden", priv);

  const bannerText = document.getElementById("admin-banner-text");
  const bannerKey = state.portableMode ? "admin.banner" : "admin.banner_helper";
  if (bannerText) {
    bannerText.setAttribute("data-i18n", bannerKey);
    bannerText.textContent = t(bannerKey);
  }

  const installBtn = document.getElementById("btn-install-helper");
  const relaunchBtn = document.getElementById("btn-relaunch-admin");
  if (installBtn) {
    installBtn.classList.toggle("hidden", !!state.portableMode);
    installBtn.classList.add("primary");
  }
  if (relaunchBtn) {
    relaunchBtn.classList.toggle("primary", !!state.portableMode);
  }

  const winInstallBtn = document.getElementById("btn-win-install-helper");
  const winRelaunchBtn = document.getElementById("btn-win-relaunch");
  const winPrivPill = document.getElementById("win-priv-pill");
  if (priv) {
    winInstallBtn?.classList.add("hidden");
    winRelaunchBtn?.classList.add("hidden");
    if (winPrivPill) {
      winPrivPill.classList.remove("hidden");
      const label = state.isAdmin ? t("admin.ok") : t("admin.helper_ok");
      winPrivPill.innerHTML = `${esc(label)} <span class="admin-ok-icon">${ICON_CHECK}</span>`;
    }
  } else {
    winPrivPill?.classList.add("hidden");
    if (state.portableMode) {
      winInstallBtn?.classList.add("hidden");
      if (winRelaunchBtn) {
        winRelaunchBtn.classList.remove("hidden");
        winRelaunchBtn.classList.add("primary");
      }
    } else {
      if (winInstallBtn) {
        winInstallBtn.classList.remove("hidden");
        winInstallBtn.classList.add("primary");
      }
      if (winRelaunchBtn) {
        winRelaunchBtn.classList.remove("hidden");
        winRelaunchBtn.classList.remove("primary");
      }
    }
  }
}

function updateAdminFooterText() {
  const el = document.getElementById("side-admin");
  if (!el) return;
  if (state.isAdmin) {
    el.innerHTML = `${esc(t("admin.privileges"))}: ${esc(t("admin.ok"))} <span class="admin-ok-icon">${ICON_CHECK}</span>`;
  } else if (state.helperAvailable) {
    el.innerHTML = `${esc(t("admin.privileges"))}: ${esc(t("admin.helper_ok"))} <span class="admin-ok-icon">${ICON_CHECK}</span>`;
  } else {
    el.textContent = `${t("admin.privileges")}: ${t("admin.user")}`;
  }
}

function syncLanguageControls() {
  if (!window.I18N) return;
  const pref = window.I18N.preference || "auto";
  const eff = window.I18N.effective || "en";
  document.querySelectorAll("#lang-selector [data-lang-pick]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.langPick === pref);
  });
  const badge = document.getElementById("lang-active-badge");
  if (badge) {
    badge.textContent = eff === "ar" ? "العربية (RTL)" : "English (LTR)";
  }
}

async function applyLanguage(pref, { persist = true, silent = false } = {}) {
  if (!window.I18N) return;
  let serverRes = null;
  if (persist) {
    const bridge = api();
    if (bridge && typeof bridge.set_language === "function") {
      try {
        serverRes = await bridge.set_language(pref);
      } catch (_) {}
    } else if (bridge && typeof bridge.save_ui_settings === "function") {
      try {
        await bridge.save_ui_settings({ language: pref });
      } catch (_) {}
    }
  }
  const resPref = (serverRes && serverRes.preference) || pref;
  const resEff = (serverRes && serverRes.effective) || null;
  const resSys = (serverRes && serverRes.system) || null;
  window.I18N.setState(resPref, resEff, resSys);

  // Invalidate diff caches so all dynamic views re-render in the new language
  state.lastSidebarSig = null;
  state.lastHeroSig = null;
  state.lastPillsSig = null;
  state.lastStatsSig = null;
  state.lastProfilesSig = null;
  state.lastTrafficSig = null;
  state.lastLimiterSig = null;
  state.lastLanSig = null;
  state.lastUpdateBannerSig = null;

  syncPrivilegeUi();
  updateAdminFooterText();
  syncLanguageControls();
  renderUpdateBanner();
  renderSidebar();
  renderDashboard();
  renderToolSubTabs();
  renderSettingsSubTabs();

  if (!state.standalone) {
    if (state.activeTab === "tab-configs") await refreshConfigs();
    if (state.activeTab === "tab-split") await refreshSplit();
    if (state.activeTab === "tab-tools") await refreshActiveToolPane();
    if (state.activeTab === "tab-settings") await refreshSettings();
  } else {
    renderConfigsView();
  }

  if (!silent) toast(t("toast.lang_changed"));
}

/* ---------------- Navigation ---------------- */

function renderSidebar() {
  const nav = document.getElementById("nav-list");
  if (!nav) return;

  const items = [{ id: "tab-dashboard", name: t("nav.home", "Home"), icon: "dashboard" }];
  if (isModuleLoaded("configs")) {
    items.push({ id: "tab-configs", name: t("nav.servers", "Servers"), icon: "server" });
  }
  if (isModuleLoaded("split_tunnel")) {
    items.push({ id: "tab-split", name: t("nav.split", "Split Tunnel"), icon: "split" });
  }
  if (hasAnyToolModule()) {
    items.push({ id: "tab-tools", name: t("nav.tools", "Tools"), icon: "tools" });
  }
  items.push({ id: "tab-settings", name: t("nav.settings", "Settings"), icon: "settings" });

  if (!items.some((it) => it.id === state.activeTab)) {
    state.activeTab = "tab-dashboard";
  }

  const sig = `${state.activeTab}||${window.I18N ? window.I18N.effective : "en"}||` + items.map((i) => `${i.id}:${i.name}`).join("|");
  if (state.lastSidebarSig !== sig) {
    state.lastSidebarSig = sig;
    nav.innerHTML = items
      .map(
        (it) => `
        <button class="nav-item ${it.id === state.activeTab ? "active" : ""}" data-tab="${it.id}" type="button">
          <span class="nav-icon">${ICON_MAP[it.icon] || ICON_MAP.server}</span>
          <span>${esc(it.name)}</span>
        </button>`
      )
      .join("");
    nav.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
  }

  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === state.activeTab);
  });
}

function renderToolSubTabs() {
  const container = document.getElementById("tools-subtabs");
  if (!container) return;
  const available = [];
  container.querySelectorAll("[data-tool-tab]").forEach((btn) => {
    const modId = btn.dataset.modId;
    const ok = !modId || isModuleLoaded(modId);
    btn.classList.toggle("hidden", !ok);
    if (ok) available.push(btn.dataset.toolTab);
  });
  if (available.length && !available.includes(state.activeToolTab)) {
    state.activeToolTab = available[0];
  }
  container.querySelectorAll("[data-tool-tab]").forEach((btn) => {
    btn.classList.toggle("primary", btn.dataset.toolTab === state.activeToolTab);
  });
  document.querySelectorAll(".tools-pane").forEach((pane) => {
    pane.classList.toggle("hidden", pane.id !== state.activeToolTab);
  });
}

function renderSettingsSubTabs() {
  const container = document.getElementById("settings-subtabs");
  if (!container) return;
  const gating = {
    "set-windows": isModuleLoaded("windows_integration"),
    "set-updates": isModuleLoaded("updater"),
    "set-logs": isModuleLoaded("live_logs"),
  };
  const available = [];
  container.querySelectorAll("[data-set-tab]").forEach((btn) => {
    const tabId = btn.dataset.setTab;
    const ok = Object.prototype.hasOwnProperty.call(gating, tabId) ? gating[tabId] : true;
    btn.classList.toggle("hidden", !ok);
    if (ok) available.push(tabId);
  });
  if (available.length && !available.includes(state.activeSettingsTab)) {
    state.activeSettingsTab = available[0];
  }
  container.querySelectorAll("[data-set-tab]").forEach((btn) => {
    btn.classList.toggle("primary", btn.dataset.setTab === state.activeSettingsTab);
  });
  document.querySelectorAll(".settings-pane").forEach((pane) => {
    pane.classList.toggle("hidden", pane.id !== state.activeSettingsTab);
  });
}

async function refreshActiveToolPane() {
  renderToolSubTabs();
  if (state.standalone) return;
  if (state.activeToolTab === "tool-traffic") await refreshTraffic();
  if (state.activeToolTab === "tool-limiter") await refreshLimiter();
  if (state.activeToolTab === "tool-lan") await refreshLan();
  if (state.activeToolTab === "tool-killswitch") await refreshKillSwitch();
  if (state.activeToolTab === "tool-ai") await refreshAi();
}

async function switchToolTab(paneId) {
  state.activeToolTab = paneId;
  await refreshActiveToolPane();
}

async function switchSettingsTab(paneId) {
  state.activeSettingsTab = paneId;
  renderSettingsSubTabs();
  if (state.standalone) return;
  if (paneId === "set-logs") {
    await refreshLogs(true);
  } else if (paneId === "set-updates") {
    await refreshUpdater();
  }
}

async function switchTab(tabId) {
  state.activeTab = tabId;
  renderSidebar();
  if (tabId === "tab-dashboard") {
    renderDashboard();
    return;
  }
  if (state.standalone) {
    if (tabId === "tab-configs") renderConfigsView();
    if (tabId === "tab-tools") renderToolSubTabs();
    if (tabId === "tab-settings") {
      renderSettingsSubTabs();
      syncLanguageControls();
    }
    return;
  }
  if (tabId === "tab-configs") await refreshConfigs();
  if (tabId === "tab-split") await refreshSplit();
  if (tabId === "tab-tools") await refreshActiveToolPane();
  if (tabId === "tab-settings") await refreshSettings();
}

/* ---------------- Profile Helpers ---------------- */

function isWarpProfile(p) {
  if (!p) return false;
  if (p.is_warp) return true;
  const ob = p.outbound;
  return !!(ob && typeof ob === "object" && ob._warp);
}

function getProfileDetourId(p) {
  if (!p) return "";
  if (typeof p.detour_profile_id === "string" && p.detour_profile_id.trim()) {
    return p.detour_profile_id.trim();
  }
  const ob = p.outbound;
  if (ob && typeof ob === "object" && ob._chain && typeof ob._chain === "object") {
    return String(ob._chain.detour_profile_id || "").trim();
  }
  return "";
}

function resolveProfileById(id) {
  if (!id) return null;
  const profs = (state.profilesData && state.profilesData.profiles) || [];
  return profs.find((p) => p.id === id) || null;
}

function getChainBadgeText(detourId) {
  if (!detourId) return "";
  if (detourId === "__active__") return "via Active";
  const hop = resolveProfileById(detourId);
  return hop ? `via ${hop.name}` : "via Missing hop";
}

function getChainShortTag(detourId) {
  if (!detourId) return "";
  if (detourId === "__active__") return "Active";
  const hop = resolveProfileById(detourId);
  return hop ? hop.name : "Missing";
}

function formatProfileOptionLabel(p) {
  const isWarp = isWarpProfile(p);
  const detourId = getProfileDetourId(p);
  const chainTag = getChainShortTag(detourId);
  const prefix = isWarp ? "\u26A1 " : "";
  const protoPart = isWarp
    ? (p.server && !String(p.name || "").includes(p.server) ? ` (${p.server})` : "")
    : ` [${String(p.protocol || "").toUpperCase()}]`;
  const chainPart = chainTag ? ` [${chainTag}]` : "";
  return `${prefix}${p.name}${protoPart}${chainPart}`;
}

/* ---------------- Dashboard ---------------- */

const RESTRICTED_GOOGLE_REGIONS = new Set(["RU", "BY", "CN", "IR", "KP", "SY", "CU", "HK"]);

function renderDashWarpHealth(health) {
  const el = document.getElementById("dash-warp-health");
  if (!el) return;
  if (!health) {
    el.className = "warp-health-strip hidden";
    el.innerHTML = "";
    return;
  }
  const closeLabel = esc(t("common.close", "Close"));
  const closeBtn = `<button type="button" class="warp-health-close" id="btn-dash-health-close" aria-label="${closeLabel}" title="${closeLabel}">&#10005;</button>`;
  if (health.loading) {
    el.className = "warp-health-strip";
    el.innerHTML =
      `<div class="warp-health-pills"><span class="btn-spinner"></span><span>${esc(health.message || t("health.checking"))}</span></div>` +
      closeBtn;
    return;
  }
  if (health.ok === false) {
    el.className = "warp-health-strip is-dirty";
    el.innerHTML =
      `<div class="warp-health-pills"><span class="pill danger">${esc(t("health.failed"))}</span>` +
      `<span>${esc(health.error || health.summary || t("health.probe_err"))}</span></div>` +
      closeBtn;
    return;
  }

  const isClean = health.is_clean !== false;
  el.className = `warp-health-strip ${isClean ? "is-clean" : "is-dirty"}`;

  const pills = [
    `<span class="pill ${isClean ? "ok" : "danger"}">${esc(isClean ? `\u2713 ${t("health.clean_exit")}` : `\u26A0 ${t("health.check_route")}`)}</span>`,
  ];

  if (health.endpoint_ip) {
    pills.push(`<span class="pill warp-pill mono ltr-val">${esc(t("health.endpoint"))}: ${esc(health.endpoint_ip)}</span>`);
  }

  const grade = String(health.purity_grade || "").trim();
  if (grade) {
    const gradeLow = grade.toLowerCase();
    const gradeCls = (gradeLow.includes("clean residential") || gradeLow.includes("clean warp")) ? "ok" : gradeLow.includes("flagged") ? "danger" : "accent";
    pills.push(`<span class="pill ${gradeCls}">${esc(t("health.grade"))}: ${esc(grade)}</span>`);
  }

  const exitIp = String(health.exit_ip || "").trim();
  const exitIpv4 = String(health.exit_ipv4 || "").trim();
  const exitIpv6 = String(health.exit_ipv6 || "").trim();
  const countryCode = String(health.country_code || health.loc || "").trim().toUpperCase();
  const countryName = String(health.country || "").trim();
  const ccTxt = countryName && countryCode ? `${countryName} (${countryCode})` : countryCode || countryName;
  pills.push(
    `<span class="pill mono ltr-val">${esc(t("health.exit_ipv4"))}: ${esc(exitIpv4 || exitIp || "-")}${ccTxt ? ` • ${esc(ccTxt)}` : ""}</span>`
  );
  if (exitIpv6) {
    pills.push(`<span class="pill ok mono ltr-val">${esc(t("health.exit_ipv6"))}: ${esc(exitIpv6)}</span>`);
  }

  const asnOrg = String(health.asn || health.org || health.isp || "").trim();
  if (asnOrg) {
    pills.push(`<span class="pill">${esc(t("health.asn"))}: ${esc(asnOrg)}</span>`);
  }

  if (health.hosting === true || health.proxy === true) {
    const flags = [];
    if (health.hosting === true) flags.push(t("health.datacenter"));
    if (health.proxy === true) flags.push(t("health.proxy"));
    pills.push(`<span class="pill ${health.proxy === true ? "danger" : "accent"}">${esc(t("health.flag"))}: ${esc(flags.join(" / "))}</span>`);
  } else if (health.hosting === false && health.proxy === false) {
    pills.push(`<span class="pill ok">${esc(t("health.non_datacenter"))} \u2713</span>`);
  }

  const colo = String(health.colo || "").trim().toUpperCase();
  const loc = String(health.loc || "").trim().toUpperCase();
  const badColo = colo === "PRG" || colo === "DME" || colo === "LED" || colo === "KJA";
  pills.push(
    `<span class="pill ${badColo ? "danger" : colo ? "blue" : ""} ltr-val">${esc(t("health.pop"))}: ${esc(colo || "-")}${loc ? ` (${esc(loc)})` : ""}</span>`
  );

  const gl = String(health.google_gl || "").trim().toUpperCase();
  const glBad = gl && RESTRICTED_GOOGLE_REGIONS.has(gl);
  const glGood = gl && !glBad;
  pills.push(
    `<span class="pill ${glBad ? "danger" : glGood ? "ok" : ""}">${esc(t("health.google_region"))}: ${esc(gl || "-")}${glBad ? " \u26A0" : glGood ? " \u2713" : ""}</span>`
  );

  const gem = String(health.gemini_status || "").trim().toLowerCase();
  let gemCls = "";
  let gemTxt = gem || "-";
  if (gem === "clean") {
    gemCls = "ok";
    gemTxt = `${t("health.gemini_clean")} \u2713`;
  } else if (gem === "captcha") {
    gemCls = "accent";
    gemTxt = `${t("health.gemini_captcha")} \u26A0`;
  } else if (gem === "geo_blocked" || gem === "blocked") {
    gemCls = "danger";
    gemTxt = `${t("health.gemini_blocked")} \u26A0`;
  }
  pills.push(`<span class="pill ${gemCls}">${esc(t("health.gemini"))}: ${esc(gemTxt)}</span>`);

  const ipq = health.ip_quality;
  const rawGpt = String(health.chatgpt_status || "").trim().toLowerCase();
  const fallbackGpt = String(ipq?.checks?.chatgpt || "").trim().toLowerCase();
  let gptCls = "";
  let gptTxt = "-";
  if (rawGpt === "clean") {
    gptCls = "ok";
    gptTxt = `${t("health.gemini_clean")} \u2713`;
  } else if (rawGpt === "challenge") {
    gptCls = "accent";
    gptTxt = `${t("health.challenge")} \u26A0`;
  } else if (rawGpt === "blocked") {
    gptCls = "danger";
    gptTxt = `${t("health.gemini_blocked")} \u26A0`;
  } else if (fallbackGpt) {
    if (fallbackGpt === "accessible") {
      gptCls = "ok";
      gptTxt = `${t("health.gemini_clean")} \u2713`;
    } else if (fallbackGpt === "blocked") {
      gptCls = "danger";
      gptTxt = `${t("health.gemini_blocked")} \u26A0`;
    } else if (fallbackGpt === "error") {
      gptCls = "danger";
      gptTxt = "Error";
    } else {
      gptTxt = fallbackGpt;
    }
  } else if (rawGpt === "error") {
    gptCls = "danger";
    gptTxt = "Error";
  } else if (rawGpt) {
    gptTxt = rawGpt;
  }
  pills.push(`<span class="pill ${gptCls}">${esc(t("health.chatgpt"))}: ${esc(gptTxt)}</span>`);

  const pingMs = Number(health.ping_ms || 0);
  if (pingMs > 0) {
    pills.push(`<span class="pill mono ltr-val">${Math.round(pingMs)} ms</span>`);
  }

  // Unified IP Quality & Service Accessibility (merged from ip_quality_check)
  if (ipq && ipq.ok !== false) {
    const lvl = String(ipq.risk_level || "medium").toLowerCase();
    const riskCls = lvl === "low" ? "ok" : lvl === "high" ? "danger" : "accent";
    if (ipq.risk_score !== undefined && ipq.risk_score !== null) {
      pills.push(`<span class="pill ${riskCls} ltr-val">Risk: ${esc(String(ipq.risk_score))}/100 (${esc(lvl.toUpperCase())})</span>`);
    }
    const c = ipq.checks || {};
    const chipCls = (v) => (v === "clean" || v === "accessible" || v === "full" ? "ok" : v === "originals" || v === "captcha" ? "accent" : "danger");
    if (c.google_captcha) {
      pills.push(`<span class="pill ${chipCls(c.google_captcha)}">Google Captcha: ${esc(String(c.google_captcha).toUpperCase())}</span>`);
    }
    if (c.netflix) {
      pills.push(`<span class="pill ${chipCls(c.netflix)}">Netflix: ${esc(String(c.netflix).toUpperCase())}</span>`);
    }
    if (c.youtube) {
      pills.push(`<span class="pill ${chipCls(c.youtube)}">YouTube: ${esc(String(c.youtube).toUpperCase())}</span>`);
    }
  }

  el.innerHTML = `<div class="warp-health-pills">${pills.join("")}</div>${closeBtn}`;
}

function updateSidebarStatusDot(connected, connecting, hasError) {
  const sideDot = document.getElementById("side-dot");
  if (sideDot) {
    const cls = "status-dot" + (connected ? " on" : connecting ? " connecting" : hasError ? " err" : "");
    if (sideDot.className !== cls) sideDot.className = cls;
  }
  const sideText = connected
    ? t("status.connected")
    : connecting
      ? t("status.connecting")
      : t("status.disconnected");
  setTextIfChanged("side-state", sideText);
}

function renderDashboard() {
  const st = state.status || {};
  const connected = !!st.connected;
  const connecting = !connected && (!!state.localConnecting || !!st.connecting || st.state === "connecting");
  const hasError = !connected && !connecting && !!st.last_error;
  const lang = window.I18N ? window.I18N.effective : "en";

  updateSidebarStatusDot(connected, connecting, hasError);

  const active = st.active_profile || resolveProfileById(state.profilesData && state.profilesData.selected_id);
  const heroSig = `${connected}|${connecting}|${hasError}|${active ? `${active.id}:${active.name}:${active.server}:${active.port}` : ""}|${st.last_error || ""}|${lang}`;
  if (state.lastHeroSig !== heroSig) {
    state.lastHeroSig = heroSig;
    const btn = document.getElementById("btn-power");
    if (btn) {
      btn.classList.toggle("connected", connected);
      btn.classList.toggle("connecting", connecting);
      btn.classList.toggle("error-state", hasError);
    }
    setTextIfChanged(
      "power-label",
      connected ? t("home.btn.disconnect") : connecting ? t("home.btn.connecting") : t("home.btn.connect")
    );

    const statusStr = connected
      ? t("status.connected_protected")
      : connecting
        ? t("status.connecting")
        : hasError
          ? t("status.error")
          : t("status.disconnected");
    setTextIfChanged("hero-status", statusStr);

    const heroSrvEl = document.getElementById("hero-server");
    if (heroSrvEl) {
      heroSrvEl.classList.toggle("is-error", hasError);
      if (connected && st.active_profile) {
        const ap = st.active_profile;
        heroSrvEl.innerHTML = `${esc(ap.name)} <span class="ltr-val" style="opacity:0.85;">(${esc(String(ap.protocol || "").toUpperCase())} • ${esc(ap.server)}:${esc(ap.port)})</span>`;
      } else if (connecting && active) {
        heroSrvEl.textContent = `${active.name}...`;
      } else if (hasError) {
        heroSrvEl.textContent = `${t("home.last_error")}: ${st.last_error}`;
      } else {
        heroSrvEl.textContent = t("home.select_server_hint");
      }
    }
  }

  // Targeted timer & throughput updates (only mutate when string changes)
  const uptimeStr = fmtUptime(st.uptime_sec || 0);
  setTextIfChanged("dash-uptime", uptimeStr);
  setTextIfChanged("hero-timer-chip", uptimeStr);
  const timerChip = document.getElementById("hero-timer-chip");
  if (timerChip) timerChip.classList.toggle("active", connected);

  const sp = st.speed || { down: 0, up: 0 };
  const sess = st.session || {};
  const daily = st.daily || {};
  const statsSig = `${sp.down}|${sp.up}|${st.pid || ""}|${connected}|${sess.vpn_down || 0}|${sess.direct_down || 0}|${sess.vpn_up || 0}|${sess.direct_up || 0}|${daily.vpn_down || 0}|${daily.vpn_up || 0}|${st.split_mode || "global"}|${lang}`;
  if (state.lastStatsSig !== statsSig) {
    state.lastStatsSig = statsSig;
    setTextIfChanged("dash-down-speed", fmtSpeed(sp.down));
    setTextIfChanged("dash-up-speed", fmtSpeed(sp.up));
    setTextIfChanged(
      "dash-pid",
      connected && st.pid ? `${t("home.stat.core_pid")} ${st.pid}` : connected ? t("home.stat.core_active") : t("home.stat.core_idle")
    );
    setTextIfChanged("dash-session-down", `${t("home.stat.session")}: ${fmtBytes((sess.vpn_down || 0) + (sess.direct_down || 0))}`);
    setTextIfChanged("dash-session-up", `${t("home.stat.session")}: ${fmtBytes((sess.vpn_up || 0) + (sess.direct_up || 0))}`);
    setTextIfChanged("dash-today-total", fmtBytes((daily.vpn_down || 0) + (daily.vpn_up || 0)));
    setTextIfChanged("dash-split-summary", `${t("home.stat.split_mode")}: ${st.split_mode || "global"}`);
  }

  // Pills diff
  const eng = (state.settings && state.settings.engine) || {};
  const lm = st.limiter || {};
  const pillsSig = `${eng.tun_enabled}|${eng.tun_stack}|${eng.tun_mtu}|${eng.block_quic_udp443}|${eng.dns_strategy}|${st.split_mode}|${st.kill_switch_armed}|${st.lan_running}|${lm.global_enabled}|${lm.global_active}|${lm.global_down_rate}|${lm.global_up_rate}|${lm.global_unit}|${lang}`;
  if (state.lastPillsSig !== pillsSig) {
    state.lastPillsSig = pillsSig;
    const pills = [
      `<span class="pill ${eng.tun_enabled ? "ok" : ""}">${esc(t("home.pill.tun"))}: <span class="ltr-val">${eng.tun_enabled ? esc(`${eng.tun_stack || "mixed"} / MTU ${eng.tun_mtu || 1400}`) : esc(t("home.pill.tun_off"))}</span></span>`,
      `<span class="pill ${eng.block_quic_udp443 !== false ? "ok" : "danger"}">${esc(eng.block_quic_udp443 !== false ? t("home.pill.quic_blocked") : t("home.pill.quic_allowed"))}</span>`,
      `<span class="pill accent">${esc(t("home.pill.split"))}: ${esc(st.split_mode || "global")}</span>`,
    ];
    if (isModuleLoaded("kill_switch")) {
      pills.push(`<span class="pill ${st.kill_switch_armed ? "ok" : ""}">${esc(t("home.pill.ks"))}: ${esc(st.kill_switch_armed ? t("home.pill.ks_armed") : t("home.pill.ks_off"))}</span>`);
    }
    if (isModuleLoaded("lan_proxy") && st.lan_running) {
      pills.push(`<span class="pill blue">${esc(t("home.pill.lan"))}</span>`);
    }
    if (isModuleLoaded("bandwidth_limiter") && lm.global_enabled) {
      const rateTxt = lm.global_down_rate === lm.global_up_rate
        ? `${lm.global_down_rate} ${lm.global_unit}`
        : `D${lm.global_down_rate}/U${lm.global_up_rate} ${lm.global_unit}`;
      pills.push(`<span class="pill ${lm.global_active ? "ok" : "accent"}">${esc(t("home.pill.cap"))}: <span class="ltr-val">${esc(rateTxt)}</span></span>`);
    }
    const pillsEl = document.getElementById("hero-pills");
    if (pillsEl) pillsEl.innerHTML = pills.join("");
  }

  // Sync server dropdown & onboarding empty state only when profiles change
  const sel = document.getElementById("dash-server-select");
  const profs = (state.profilesData && state.profilesData.profiles) || [];
  const curSel = (state.profilesData && state.profilesData.selected_id) || "";
  const profilesSig =
    `${curSel}||${lang}||` +
    profs
      .map((p) => `${p.id}|${p.name}|${p.protocol}|${p.server || ""}|${p.port || ""}|${p.latency_ms ?? ""}|${isWarpProfile(p)}|${getProfileDetourId(p)}`)
      .join(";;");
  if (state.lastProfilesSig !== profilesSig) {
    state.lastProfilesSig = profilesSig;
    const emptyCard = document.getElementById("dash-empty-state");
    if (emptyCard) emptyCard.classList.toggle("hidden", profs.length > 0);

    if (sel && document.activeElement !== sel) {
      if (profs.length === 0) {
        sel.innerHTML = `<option value="">${esc(t("home.no_servers_option"))}</option>`;
      } else {
        sel.innerHTML = profs
          .map(
            (p) =>
              `<option value="${esc(p.id)}" ${p.id === curSel ? "selected" : ""}>${esc(formatProfileOptionLabel(p))}${p.latency_ms > 0 ? ` (${p.latency_ms}ms)` : ""}</option>`
          )
          .join("");
      }
    }
  }

  const history = Array.isArray(st.speed_history) ? st.speed_history : state.speedHistory;
  drawSpeedChart("dash-chart", history, connected);
}

/* ---------------- Chart Drawing (Skips redraw when disconnected or unchanged) ---------------- */

function drawSpeedChart(canvasId, history, connected = true) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || canvas.offsetParent === null) return;

  const w = canvas.clientWidth || 500;
  const h = canvas.clientHeight || 156;
  const lang = window.I18N ? window.I18N.effective : "en";
  const pts = Array.isArray(history) ? history : [];
  const lastPt = pts.length ? pts[pts.length - 1] : null;
  const firstPt = pts.length ? pts[0] : null;
  const chartSig = connected
    ? `on|${w}|${h}|${lang}|${pts.length}|${lastPt ? `${lastPt.ts}:${lastPt.down}:${lastPt.up}` : ""}|${firstPt ? firstPt.ts : ""}`
    : `off|${w}|${h}|${lang}`;

  if (canvas._lastChartSig === chartSig) {
    return;
  }
  canvas._lastChartSig = chartSig;

  const dpr = window.devicePixelRatio || 1;
  const cw = Math.round(w * dpr);
  const ch = Math.round(h * dpr);
  if (canvas.width !== cw || canvas.height !== ch) {
    canvas.width = cw;
    canvas.height = ch;
  }
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  // Subtle horizontal grid
  ctx.strokeStyle = "rgba(255,255,255,0.06)";
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = (h / 4) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  if (!connected) {
    ctx.fillStyle = "#64748b";
    ctx.font = "12px Segoe UI, Tahoma, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(t("home.chart.disconnected"), w / 2, h / 2 + 4);
    ctx.textAlign = "start";
    return;
  }

  const drawPts = pts.length ? pts : [{ down: 0, up: 0 }];
  const maxVal = Math.max(65536, ...drawPts.map((p) => Math.max(p.down || 0, p.up || 0))) * 1.15;

  const drawSeries = (key, stroke, fill) => {
    if (drawPts.length < 2) return;
    ctx.beginPath();
    drawPts.forEach((p, idx) => {
      const x = (idx / Math.max(1, drawPts.length - 1)) * w;
      const y = h - ((p[key] || 0) / maxVal) * (h - 16) - 6;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
  };

  drawSeries("down", "#22c55e", "rgba(34,197,94,0.14)");
  drawSeries("up", "#e5b84b", "rgba(229,184,75,0.10)");

  ctx.fillStyle = "#8b95a7";
  ctx.font = "11px Segoe UI, Tahoma, sans-serif";
  ctx.textAlign = "start";
  const label = `${t("home.chart.peak")}: ${fmtSpeed(maxVal)}`;
  ctx.fillText(label, lang === "ar" ? Math.max(12, w - 160) : 12, 16);
}

/* ---------------- Configs Module ---------------- */

function renderConfigsView() {
  const profs = (state.profilesData && state.profilesData.profiles) || [];
  const subs = (state.profilesData && state.profilesData.subscriptions) || [];
  setTextIfChanged("server-count", String(profs.length));

  const subEl = document.getElementById("sub-list");
  if (subEl) {
    if (!subs.length) {
      subEl.innerHTML = `<div style="color:var(--text-muted); font-size:12px;">${esc(t("servers.no_subs"))}</div>`;
    } else {
      subEl.innerHTML = subs
        .map(
          (s) => `
          <div style="display:flex; align-items:center; justify-content:space-between; background:var(--bg-elev); padding:7px 10px; border-radius:8px; border:1px solid var(--border); gap:8px;">
            <div>
              <strong>${esc(s.name)}</strong>
              <span style="color:var(--text-muted); font-size:11.5px; margin-inline-start:6px;">(<span class="ltr-val">${s.count || 0}</span> ${esc(t("servers.nodes"))})</span>
            </div>
            <div style="display:flex; gap:6px;">
              <button class="btn sm" onclick="refreshSub('${esc(s.id)}')">${esc(t("servers.sync"))}</button>
              <button class="btn sm danger" onclick="deleteSub('${esc(s.id)}')">${esc(t("common.remove"))}</button>
            </div>
          </div>`
        )
        .join("");
    }
  }

  const tbody = document.getElementById("server-tbody");
  if (!tbody) return;
  if (!profs.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:24px;">${esc(t("servers.empty"))}</td></tr>`;
  } else {
    tbody.innerHTML = profs
      .map((p) => {
        const selected = p.id === state.profilesData.selected_id;
        const isWarp = isWarpProfile(p);
        const detourId = getProfileDetourId(p);
        const chainTxt = getChainBadgeText(detourId);
        const badges = [];
        if (selected) badges.push(`<span class="pill accent">${esc(t("servers.selected"))}</span>`);
        if (isWarp) badges.push('<span class="pill warp-pill">&#9889; WARP</span>');
        if (chainTxt) {
          badges.push(`<span class="pill chain-pill">${esc(chainTxt)}</span>`);
        }
        let pingTxt = "\u2014";
        if (p.latency_ms > 0) pingTxt = `<span class="ltr-val" style="color:var(--green);">${p.latency_ms} ms</span>`;
        else if (p.latency_ms === -1) pingTxt = `<span style="color:var(--red);">${esc(t("servers.timeout"))}</span>`;
        return `
          <tr class="${selected ? "selected-row" : ""}" onclick="selectProfile('${esc(p.id)}')" style="cursor:pointer;">
            <td><strong>${esc(p.name)}</strong>${badges.length ? `<span class="inline-pills">${badges.join("")}</span>` : ""}</td>
            <td><span class="pill ltr-val">${esc(p.protocol).toUpperCase()}</span></td>
            <td class="mono"><span class="ltr-val">${esc(p.server)}:${esc(p.port)}</span></td>
            <td><span class="ltr-val">${esc(p.security)} / ${esc(p.network)}</span></td>
            <td>${pingTxt}</td>
            <td class="text-end" style="white-space:nowrap;" onclick="event.stopPropagation()">
              <button class="btn sm" onclick="pingProfile('${esc(p.id)}')">${esc(t("servers.ping"))}</button>
              <button class="btn sm" onclick="copyProfileUri('${esc(p.id)}')">${esc(t("servers.copy_uri", "Copy URI"))}</button>
              <button class="btn sm" onclick="editProfile('${esc(p.id)}')">${esc(t("servers.edit"))}</button>
              <button class="btn sm danger" onclick="deleteProfile('${esc(p.id)}')">${esc(t("servers.del"))}</button>
            </td>
          </tr>`;
      })
      .join("");
  }
}

async function refreshConfigs() {
  if (!isModuleLoaded("configs") || state.standalone) return;
  state.profilesData = await callMod("configs_list");
  renderConfigsView();
  state.lastProfilesSig = null;
  renderDashboard();
  populateSplitTargetSelects();
  if (state.activeTab === "tab-split") await refreshSplit();
}

window.selectProfile = async (id) => {
  await callMod("configs_select", [id]);
  await refreshConfigs();
  toast(t("toast.server_selected"));
};
window.pingProfile = async (id) => {
  toast(t("toast.pinging"));
  await callMod("configs_ping", [id]);
  await refreshConfigs();
};
window.copyProfileUri = async (id) => {
  const p = (state.profilesData.profiles || []).find((x) => x.id === id);
  let uri = "";
  const res = await callMod("configs_export_uri", [id]);
  if (res && res.ok && res.uri) {
    uri = String(res.uri);
  } else if (p && p.raw_uri) {
    uri = String(p.raw_uri);
  }
  if (!uri) {
    toast((res && res.error) || t("toast.copy_uri_unavailable", "No share URI available for this profile."), true);
    return;
  }
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(uri);
      toast(t("toast.uri_copied", "Share URI copied to clipboard"));
      return;
    }
  } catch (_) {}
  const ta = document.createElement("textarea");
  ta.value = uri;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    const ok = document.execCommand("copy");
    if (ok) toast(t("toast.uri_copied", "Share URI copied to clipboard"));
    else toast(t("toast.copy_failed", "Failed to copy URI"), true);
  } catch (_err) {
    toast(t("toast.copy_failed", "Failed to copy URI"), true);
  } finally {
    ta.remove();
  }
};
window.deleteProfile = async (id) => {
  await callMod("configs_delete", [id]);
  if (api()?.get_settings) state.settings = await api().get_settings();
  await refreshConfigs();
  toast(t("toast.server_deleted"));
};
window.refreshSub = async (id) => {
  toast(t("toast.sub_syncing"));
  const res = await callMod("configs_refresh_subscription", [id]);
  if (!res.ok) toast(res.error, true);
  else toast(`${t("servers.sync")}: +${res.added}`);
  await refreshConfigs();
};
window.deleteSub = async (id) => {
  await callMod("configs_delete_subscription", [id, true]);
  await refreshConfigs();
  toast(t("toast.sub_removed"));
};

const GUI_SUPPORTED_PROTOS = new Set(["vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "wireguard", "ssh"]);

function generateRandomUuid() {
  if (window.crypto && typeof window.crypto.randomUUID === "function") return window.crypto.randomUUID();
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
  });
}

function setSelectOrAddOption(selectId, value) {
  const el = document.getElementById(selectId);
  if (!el) return;
  const val = value == null ? "" : String(value);
  const exists = Array.from(el.options).some((o) => o.value === val);
  if (!exists && val) {
    const opt = document.createElement("option");
    opt.value = val;
    opt.textContent = val;
    el.appendChild(opt);
  }
  el.value = val;
}

function resetServerForm() {
  state.editingOutboundMeta = { isWarp: false, workers: null, udpTimeout: "", keepalive: null };
  document.getElementById("ms-id").value = "";
  document.getElementById("ms-name").value = "";
  document.getElementById("ms-proto").value = "vless";
  document.getElementById("ms-server").value = "";
  document.getElementById("ms-port").value = "443";
  document.getElementById("ms-uuid").value = "";
  document.getElementById("ms-flow").value = "";
  document.getElementById("ms-password").value = "";
  document.getElementById("ms-ss-method").value = "aes-256-gcm";
  document.getElementById("ms-vmess-security").value = "auto";
  document.getElementById("ms-alter-id").value = "0";
  document.getElementById("ms-packet-encoding").value = "";
  document.getElementById("ms-global-padding").checked = false;
  document.getElementById("ms-auth-length").checked = false;
  document.getElementById("ms-ss-plugin").value = "";
  document.getElementById("ms-ss-plugin-opts").value = "";
  document.getElementById("ms-uot").checked = false;
  document.getElementById("ms-hy2-up").value = "";
  document.getElementById("ms-hy2-down").value = "";
  document.getElementById("ms-hy2-obfs").value = "";
  document.getElementById("ms-hy2-obfs-pass").value = "";
  document.getElementById("ms-hy2-ports").value = "";
  document.getElementById("ms-hy2-hop-interval").value = "";
  document.getElementById("ms-tuic-cc").value = "bbr";
  document.getElementById("ms-tuic-udp-mode").value = "native";
  document.getElementById("ms-tuic-heartbeat").value = "";
  document.getElementById("ms-tuic-zero-rtt").checked = false;
  document.getElementById("ms-wg-addr").value = "10.0.0.2/32";
  document.getElementById("ms-wg-mtu").value = "1400";
  document.getElementById("ms-wg-reserved").value = "";
  document.getElementById("ms-wg-privkey").value = "";
  document.getElementById("ms-wg-pubkey").value = "";
  document.getElementById("ms-wg-psk").value = "";
  document.getElementById("ms-wg-allowed-ips").value = "0.0.0.0/0, ::/0";
  document.getElementById("ms-ssh-user").value = "";
  document.getElementById("ms-ssh-pass").value = "";
  document.getElementById("ms-ssh-client-ver").value = "";
  document.getElementById("ms-ssh-privkey").value = "";
  document.getElementById("ms-ssh-passphrase").value = "";
  document.getElementById("ms-ssh-hk-alg").value = "";
  document.getElementById("ms-ssh-hostkey").value = "";
  document.getElementById("ms-ssh-proxy-mode").value = "none";
  document.getElementById("ms-ssh-proxy-host").value = "";
  document.getElementById("ms-ssh-proxy-port").value = "8080";
  document.getElementById("ms-ssh-proxy-socks-ver").value = "5";
  document.getElementById("ms-ssh-proxy-user").value = "";
  document.getElementById("ms-ssh-proxy-pass").value = "";
  document.getElementById("ms-ssh-proxy-path").value = "";
  document.getElementById("ms-ssh-proxy-headers").value = "";
  document.getElementById("ms-ssh-proxy-tls").checked = false;
  document.getElementById("ms-ssh-proxy-insecure").checked = true;
  document.getElementById("ms-ssh-proxy-sni").value = "";
  document.getElementById("ms-ssh-proxy-fp").value = "edge";
  document.getElementById("ms-ssh-proxy-daily-mb").value = "0";
  document.getElementById("ms-ssh-proxy-strict-quota").checked = false;
  state.sshDailyMbPrev = 0;
  document.getElementById("ms-ssh-payload").value = "";
  document.getElementById("ms-network").value = "tcp";
  document.getElementById("ms-tr-host").value = "";
  document.getElementById("ms-tr-path").value = "";
  document.getElementById("ms-tr-method").value = "";
  document.getElementById("ms-tr-ed").value = "";
  document.getElementById("ms-tr-ed-header").value = "";
  document.getElementById("ms-tr-service-name").value = "";
  document.getElementById("ms-tr-idle").value = "";
  document.getElementById("ms-tr-ping").value = "";
  document.getElementById("ms-tr-permit-no-stream").checked = false;
  document.getElementById("ms-tr-headers").value = "";
  document.getElementById("ms-security").value = "reality";
  document.getElementById("ms-sni").value = "";
  document.getElementById("ms-fp").value = "edge";
  document.getElementById("ms-pbk").value = "";
  document.getElementById("ms-sid").value = "";
  document.getElementById("ms-alpn").value = "";
  document.getElementById("ms-tls-min").value = "";
  document.getElementById("ms-tls-max").value = "";
  document.getElementById("ms-allow-insecure").checked = false;
  document.getElementById("ms-disable-sni").checked = false;
  document.getElementById("ms-mux-enabled").checked = false;
  document.getElementById("ms-mux-padding").checked = false;
  document.getElementById("ms-mux-protocol").value = "h2mux";
  document.getElementById("ms-mux-max-conns").value = "4";
  document.getElementById("ms-mux-min-streams").value = "4";
  document.getElementById("ms-mux-max-streams").value = "";
  document.getElementById("ms-mux-brutal-up").value = "";
  document.getElementById("ms-mux-brutal-down").value = "";
  document.getElementById("ms-dial-net").value = "";
  document.getElementById("ms-tfo").checked = false;
  document.getElementById("ms-mptcp").checked = false;
  document.getElementById("ms-sec-advanced").open = false;
  document.getElementById("ms-json-name").value = "";
  document.getElementById("ms-json-body").value = "";
  syncServerEditorVisibility();
}

function syncServerEditorVisibility() {
  const proto = document.getElementById("ms-proto").value;
  const net = document.getElementById("ms-network").value;
  const secEl = document.getElementById("ms-security");
  if (proto === "hysteria2" || proto === "tuic") {
    secEl.value = "tls";
    secEl.disabled = true;
  } else {
    secEl.disabled = false;
  }
  const sec = secEl.value;
  const fp = document.getElementById("ms-fp").value;

  const toggle = (id, show) => {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("hidden", !show);
  };

  toggle("ms-row-uuid", proto === "vless" || proto === "vmess" || proto === "tuic");
  toggle("ms-wrap-flow", proto === "vless");
  toggle("ms-row-password", proto === "trojan" || proto === "shadowsocks" || proto === "hysteria2" || proto === "tuic");
  toggle("ms-wrap-ss-method", proto === "shadowsocks");
  toggle("ms-row-vmess", proto === "vmess");
  toggle("ms-row-pkt", proto === "vless" || proto === "vmess");
  toggle("ms-vmess-flags", proto === "vmess");
  toggle("ms-row-ss-extra", proto === "shadowsocks");
  toggle("ms-row-hy2", proto === "hysteria2");
  toggle("ms-row-tuic", proto === "tuic");
  toggle("ms-row-wg", proto === "wireguard");
  toggle("ms-row-ssh", proto === "ssh");

  const isSsh = proto === "ssh";
  const sshProxyMode = document.getElementById("ms-ssh-proxy-mode").value;
  const sshProxyActive = isSsh && sshProxyMode !== "none";
  const sshProxyTls = document.getElementById("ms-ssh-proxy-tls").checked;
  toggle("ms-sec-ssh-proxy", isSsh);
  toggle("ms-wrap-ssh-proxy-host", sshProxyActive);
  toggle("ms-wrap-ssh-proxy-port", sshProxyActive);
  toggle("ms-wrap-ssh-socks-ver", sshProxyActive && sshProxyMode === "socks");
  toggle("ms-row-ssh-proxy-auth", sshProxyActive && (sshProxyMode === "http" || sshProxyMode === "socks"));
  toggle("ms-wrap-ssh-proxy-path", sshProxyActive && sshProxyMode === "http");
  toggle("ms-wrap-ssh-proxy-headers", sshProxyActive && sshProxyMode === "http");
  toggle("ms-row-ssh-proxy-tls", sshProxyActive && (sshProxyMode === "http" || sshProxyMode === "payload"));
  toggle("ms-row-ssh-proxy-tls-fields", sshProxyActive && (sshProxyMode === "payload" || (sshProxyMode === "http" && sshProxyTls)));
  toggle("ms-wrap-ssh-proxy-fp", sshProxyActive && sshProxyMode === "http" && sshProxyTls);
  toggle("ms-row-ssh-proxy-quota", sshProxyActive);
  toggle("ms-row-ssh-payload", sshProxyActive && sshProxyMode === "payload");

  const hasTransport = proto === "vless" || proto === "vmess" || proto === "trojan";
  toggle("ms-sec-transport", hasTransport);
  toggle("ms-wrap-tr-host", hasTransport && (net === "ws" || net === "http" || net === "httpupgrade"));
  toggle("ms-wrap-tr-path", hasTransport && (net === "ws" || net === "http" || net === "httpupgrade"));
  toggle("ms-wrap-tr-method", hasTransport && net === "http");
  toggle("ms-row-ws-extra", hasTransport && net === "ws");
  toggle("ms-row-grpc-extra", hasTransport && net === "grpc");
  toggle("ms-wrap-tr-headers", hasTransport && (net === "ws" || net === "http" || net === "httpupgrade"));

  const hasTlsSection = proto !== "shadowsocks" && proto !== "wireguard" && proto !== "ssh";
  const tlsOn = hasTlsSection && (sec === "tls" || sec === "reality");
  toggle("ms-sec-tls", hasTlsSection);
  toggle("ms-wrap-sni", tlsOn);
  toggle("ms-wrap-fp", tlsOn);
  toggle("ms-row-reality", tlsOn && sec === "reality");
  toggle("ms-row-tls-extra", tlsOn);
  toggle("ms-wrap-alpn", tlsOn && sec === "tls");
  toggle("ms-row-tls-flags", tlsOn);
  toggle("ms-wrap-allow-insecure", tlsOn && sec === "tls");
  toggle("ms-fp-warn", tlsOn && sec === "reality" && fp === "android");

  const hasAdvanced = proto !== "wireguard";
  const hasMux = proto === "vless" || proto === "vmess" || proto === "trojan" || proto === "shadowsocks";
  const muxOn = hasMux && document.getElementById("ms-mux-enabled").checked;
  toggle("ms-sec-advanced", hasAdvanced);
  toggle("ms-mux-toggle-row", hasMux);
  toggle("ms-row-mux-fields", muxOn);
  toggle("ms-row-mux-brutal", muxOn);
}

function populateServerFormFromOutbound(name, ob) {
  resetServerForm();
  const o = ob && typeof ob === "object" ? ob : {};
  const proto = String(o.type || "vless").toLowerCase();
  const firstPeer = (Array.isArray(o.peers) && o.peers[0]) || {};
  state.editingOutboundMeta = {
    isWarp: !!o._warp,
    workers: Number.isInteger(o.workers) && o.workers > 0 ? o.workers : null,
    udpTimeout: typeof o.udp_timeout === "string" ? o.udp_timeout : "",
    keepalive:
      Number.isInteger(firstPeer.persistent_keepalive_interval) && firstPeer.persistent_keepalive_interval > 0
        ? firstPeer.persistent_keepalive_interval
        : null,
  };

  document.getElementById("ms-name").value = name || o.tag || "";
  if (GUI_SUPPORTED_PROTOS.has(proto)) {
    document.getElementById("ms-proto").value = proto;
  }

  if (proto === "wireguard") {
    const peer = firstPeer;
    document.getElementById("ms-server").value = peer.address || o.server || "";
    document.getElementById("ms-port").value = peer.port || o.server_port || 51820;
    document.getElementById("ms-wg-addr").value = Array.isArray(o.address) ? o.address.join(", ") : (o.address || "10.0.0.2/32");
    document.getElementById("ms-wg-mtu").value = o.mtu || 1400;
    document.getElementById("ms-wg-privkey").value = o.private_key || "";
    document.getElementById("ms-wg-pubkey").value = peer.public_key || "";
    document.getElementById("ms-wg-psk").value = peer.pre_shared_key || "";
    document.getElementById("ms-wg-reserved").value = Array.isArray(peer.reserved) ? peer.reserved.join(",") : "";
    document.getElementById("ms-wg-allowed-ips").value = Array.isArray(peer.allowed_ips) ? peer.allowed_ips.join(", ") : "0.0.0.0/0, ::/0";
    syncServerEditorVisibility();
    return;
  }

  document.getElementById("ms-server").value = o.server || "";
  document.getElementById("ms-port").value = o.server_port || 443;
  document.getElementById("ms-uuid").value = o.uuid || "";
  setSelectOrAddOption("ms-flow", o.flow || "");
  document.getElementById("ms-password").value = o.password || "";
  if (proto === "shadowsocks") {
    setSelectOrAddOption("ms-ss-method", o.method || "aes-256-gcm");
    document.getElementById("ms-ss-plugin").value = o.plugin || "";
    document.getElementById("ms-ss-plugin-opts").value = o.plugin_opts || "";
    document.getElementById("ms-uot").checked = !!o.udp_over_tcp;
  }
  if (proto === "vmess") {
    setSelectOrAddOption("ms-vmess-security", o.security || "auto");
    document.getElementById("ms-alter-id").value = o.alter_id ?? 0;
    document.getElementById("ms-global-padding").checked = !!o.global_padding;
    document.getElementById("ms-auth-length").checked = !!o.authenticated_length;
  }
  setSelectOrAddOption("ms-packet-encoding", o.packet_encoding || "");
  if (proto === "hysteria2") {
    document.getElementById("ms-hy2-up").value = o.up_mbps || "";
    document.getElementById("ms-hy2-down").value = o.down_mbps || "";
    const obfs = o.obfs || {};
    setSelectOrAddOption("ms-hy2-obfs", obfs.type || "");
    document.getElementById("ms-hy2-obfs-pass").value = obfs.password || "";
    document.getElementById("ms-hy2-ports").value = Array.isArray(o.server_ports) ? o.server_ports.join(", ") : (o.server_ports || "");
    document.getElementById("ms-hy2-hop-interval").value = o.hop_interval || "";
  }
  if (proto === "tuic") {
    setSelectOrAddOption("ms-tuic-cc", o.congestion_control || "bbr");
    setSelectOrAddOption("ms-tuic-udp-mode", o.udp_relay_mode || "native");
    document.getElementById("ms-tuic-heartbeat").value = o.heartbeat || "";
    document.getElementById("ms-tuic-zero-rtt").checked = !!o.zero_rtt_handshake;
  }
  if (proto === "ssh") {
    document.getElementById("ms-port").value = o.server_port || 22;
    document.getElementById("ms-ssh-user").value = o.user || "";
    document.getElementById("ms-ssh-pass").value = o.password || "";
    document.getElementById("ms-ssh-client-ver").value = o.client_version || "";
    document.getElementById("ms-ssh-privkey").value = o.private_key || "";
    document.getElementById("ms-ssh-passphrase").value = o.private_key_passphrase || "";
    document.getElementById("ms-ssh-hk-alg").value = Array.isArray(o.host_key_algorithms) ? o.host_key_algorithms.join(", ") : (o.host_key_algorithms || "");
    document.getElementById("ms-ssh-hostkey").value = Array.isArray(o.host_key) ? o.host_key.join("\n") : (o.host_key || "");
    const px = (o._proxy && typeof o._proxy === "object") ? o._proxy : {};
    const pMode = String(px.mode || "none").toLowerCase();
    setSelectOrAddOption("ms-ssh-proxy-mode", pMode);
    const defaultProxyPort = Number(px.port || (pMode === "socks" ? 1080 : (px.tls ? 443 : 8080)));
    let hostsStr = String(px.host || "").trim();
    let sniStr = String(px.sni || "").trim();
    if (Array.isArray(px.hosts) && px.hosts.length > 0) {
      const hostParts = [];
      const sniParts = [];
      for (const item of px.hosts) {
        if (typeof item === "string") {
          const h = item.trim();
          if (h) {
            hostParts.push(h);
            sniParts.push("");
          }
        } else if (item && typeof item === "object") {
          const h = String(item.host || "").trim();
          if (!h) continue;
          const ep = item.port != null ? Number(item.port) : null;
          if (Number.isInteger(ep) && ep >= 1 && ep <= 65535 && ep !== defaultProxyPort) {
            hostParts.push(h.includes(":") && !h.startsWith("[") ? `[${h}]:${ep}` : `${h}:${ep}`);
          } else {
            hostParts.push(h);
          }
          sniParts.push(String(item.sni || "").trim());
        }
      }
      if (hostParts.length > 0) {
        hostsStr = hostParts.join(",");
        if (sniParts.every((s) => !s)) {
          sniStr = "";
        } else if (new Set(sniParts).size === 1 && sniParts[0] !== "") {
          sniStr = sniParts[0];
        } else {
          sniStr = sniParts.join(",");
        }
      }
    }
    document.getElementById("ms-ssh-proxy-host").value = hostsStr;
    document.getElementById("ms-ssh-proxy-port").value = defaultProxyPort;
    setSelectOrAddOption("ms-ssh-proxy-socks-ver", String(px.version || "5"));
    document.getElementById("ms-ssh-proxy-user").value = px.username || "";
    document.getElementById("ms-ssh-proxy-pass").value = px.password || "";
    document.getElementById("ms-ssh-proxy-path").value = px.path || "";
    const pHdrs = px.headers && typeof px.headers === "object"
      ? Object.entries(px.headers).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`).join("\n")
      : "";
    document.getElementById("ms-ssh-proxy-headers").value = pHdrs;
    document.getElementById("ms-ssh-proxy-tls").checked = !!px.tls;
    document.getElementById("ms-ssh-proxy-insecure").checked = px.allow_insecure !== false;
    document.getElementById("ms-ssh-proxy-sni").value = sniStr;
    setSelectOrAddOption("ms-ssh-proxy-fp", px.fingerprint || "edge");
    const rawDailyMb = Number(px.host_daily_mb || 0);
    const dailyMb = Number.isFinite(rawDailyMb) && rawDailyMb > 0 ? rawDailyMb : 0;
    document.getElementById("ms-ssh-proxy-daily-mb").value = dailyMb > 0 ? String(dailyMb) : "0";
    document.getElementById("ms-ssh-proxy-strict-quota").checked =
      px.strict_daily_quota !== undefined ? !!px.strict_daily_quota : dailyMb > 0;
    state.sshDailyMbPrev = dailyMb;
    document.getElementById("ms-ssh-payload").value = px.payload || "";
  }

  const tr = o.transport || {};
  const trType = String(tr.type || "tcp").toLowerCase();
  setSelectOrAddOption("ms-network", trType);
  const hdrs = Object.assign({}, tr.headers || {});
  if (trType === "ws") {
    document.getElementById("ms-tr-host").value = hdrs.Host || hdrs.host || "";
    delete hdrs.Host;
    delete hdrs.host;
    document.getElementById("ms-tr-path").value = tr.path || "";
    document.getElementById("ms-tr-ed").value = tr.max_early_data || "";
    document.getElementById("ms-tr-ed-header").value = tr.early_data_header_name || "";
  } else if (trType === "http") {
    document.getElementById("ms-tr-host").value = Array.isArray(tr.host) ? tr.host.join(", ") : (tr.host || "");
    document.getElementById("ms-tr-path").value = tr.path || "";
    document.getElementById("ms-tr-method").value = tr.method || "";
  } else if (trType === "httpupgrade") {
    document.getElementById("ms-tr-host").value = tr.host || "";
    document.getElementById("ms-tr-path").value = tr.path || "";
  } else if (trType === "grpc") {
    document.getElementById("ms-tr-service-name").value = tr.service_name || "";
    document.getElementById("ms-tr-idle").value = tr.idle_timeout || "";
    document.getElementById("ms-tr-ping").value = tr.ping_timeout || "";
    document.getElementById("ms-tr-permit-no-stream").checked = !!tr.permit_without_stream;
  }
  const hdrLines = Object.entries(hdrs).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`);
  document.getElementById("ms-tr-headers").value = hdrLines.join("\n");

  const tls = o.tls || {};
  const reality = tls.reality || {};
  const sec = reality.enabled ? "reality" : tls.enabled ? "tls" : "none";
  document.getElementById("ms-security").value = sec;
  document.getElementById("ms-sni").value = tls.server_name || "";
  const fpVal = tls.utls && tls.utls.enabled !== false ? (tls.utls.fingerprint || "") : "";
  setSelectOrAddOption("ms-fp", fpVal);
  document.getElementById("ms-pbk").value = reality.public_key || "";
  document.getElementById("ms-sid").value = reality.short_id || "";
  document.getElementById("ms-alpn").value = Array.isArray(tls.alpn) ? tls.alpn.join(",") : (tls.alpn || "");
  setSelectOrAddOption("ms-tls-min", tls.min_version || "");
  setSelectOrAddOption("ms-tls-max", tls.max_version || "");
  document.getElementById("ms-allow-insecure").checked = !!tls.insecure;
  document.getElementById("ms-disable-sni").checked = !!tls.disable_sni;

  const mux = o.multiplex || {};
  const hasAdvancedValues = !!(mux.enabled || o.tcp_fast_open || o.tcp_multi_path || o.network);
  document.getElementById("ms-mux-enabled").checked = !!mux.enabled;
  document.getElementById("ms-mux-padding").checked = !!mux.padding;
  setSelectOrAddOption("ms-mux-protocol", mux.protocol || "h2mux");
  document.getElementById("ms-mux-max-conns").value = mux.max_connections ?? 4;
  document.getElementById("ms-mux-min-streams").value = mux.min_streams ?? 4;
  document.getElementById("ms-mux-max-streams").value = mux.max_streams || "";
  const brutal = mux.brutal || {};
  document.getElementById("ms-mux-brutal-up").value = brutal.up_mbps || "";
  document.getElementById("ms-mux-brutal-down").value = brutal.down_mbps || "";
  document.getElementById("ms-tfo").checked = !!o.tcp_fast_open;
  document.getElementById("ms-mptcp").checked = !!o.tcp_multi_path;
  document.getElementById("ms-dial-net").value = o.network || "";
  document.getElementById("ms-sec-advanced").open = hasAdvancedValues;

  syncServerEditorVisibility();
}

function collectServerFormPayload(id) {
  const proto = document.getElementById("ms-proto").value;
  const cipher = proto === "shadowsocks"
    ? document.getElementById("ms-ss-method").value
    : document.getElementById("ms-vmess-security").value;
  return {
    id,
    name: document.getElementById("ms-name").value,
    protocol: proto,
    server: document.getElementById("ms-server").value,
    port: Number(document.getElementById("ms-port").value || (proto === "wireguard" ? 51820 : (proto === "ssh" ? 22 : 443))),
    uuid: document.getElementById("ms-uuid").value,
    password: document.getElementById("ms-password").value,
    flow: document.getElementById("ms-flow").value,
    cipher,
    alter_id: Number(document.getElementById("ms-alter-id").value || 0),
    packet_encoding: document.getElementById("ms-packet-encoding").value,
    global_padding: document.getElementById("ms-global-padding").checked,
    authenticated_length: document.getElementById("ms-auth-length").checked,
    plugin: document.getElementById("ms-ss-plugin").value,
    plugin_opts: document.getElementById("ms-ss-plugin-opts").value,
    udp_over_tcp: document.getElementById("ms-uot").checked,
    up_mbps: Number(document.getElementById("ms-hy2-up").value || 0),
    down_mbps: Number(document.getElementById("ms-hy2-down").value || 0),
    obfs_type: document.getElementById("ms-hy2-obfs").value,
    obfs_password: document.getElementById("ms-hy2-obfs-pass").value,
    server_ports: document.getElementById("ms-hy2-ports").value,
    hop_interval: document.getElementById("ms-hy2-hop-interval").value,
    congestion_control: document.getElementById("ms-tuic-cc").value,
    udp_relay_mode: document.getElementById("ms-tuic-udp-mode").value,
    heartbeat: document.getElementById("ms-tuic-heartbeat").value,
    zero_rtt_handshake: document.getElementById("ms-tuic-zero-rtt").checked,
    wg_addresses: document.getElementById("ms-wg-addr").value,
    wg_mtu: Number(document.getElementById("ms-wg-mtu").value || 1400),
    wg_reserved: document.getElementById("ms-wg-reserved").value,
    wg_private_key: document.getElementById("ms-wg-privkey").value,
    wg_public_key: document.getElementById("ms-wg-pubkey").value,
    wg_preshared_key: document.getElementById("ms-wg-psk").value,
    wg_allowed_ips: document.getElementById("ms-wg-allowed-ips").value,
    ssh_user: document.getElementById("ms-ssh-user").value,
    ssh_password: document.getElementById("ms-ssh-pass").value,
    ssh_client_version: document.getElementById("ms-ssh-client-ver").value,
    ssh_private_key: document.getElementById("ms-ssh-privkey").value,
    ssh_private_key_passphrase: document.getElementById("ms-ssh-passphrase").value,
    ssh_host_key_algorithms: document.getElementById("ms-ssh-hk-alg").value,
    ssh_host_key: document.getElementById("ms-ssh-hostkey").value,
    ssh_proxy_mode: document.getElementById("ms-ssh-proxy-mode").value,
    ssh_proxy_host: document.getElementById("ms-ssh-proxy-host").value,
    ssh_proxy_port: Number(document.getElementById("ms-ssh-proxy-port").value || 8080),
    ssh_proxy_socks_version: document.getElementById("ms-ssh-proxy-socks-ver").value,
    ssh_proxy_username: document.getElementById("ms-ssh-proxy-user").value,
    ssh_proxy_password: document.getElementById("ms-ssh-proxy-pass").value,
    ssh_proxy_path: document.getElementById("ms-ssh-proxy-path").value,
    ssh_proxy_headers: document.getElementById("ms-ssh-proxy-headers").value,
    ssh_proxy_tls: document.getElementById("ms-ssh-proxy-tls").checked,
    ssh_proxy_allow_insecure: document.getElementById("ms-ssh-proxy-insecure").checked,
    ssh_proxy_sni: document.getElementById("ms-ssh-proxy-sni").value,
    ssh_proxy_fingerprint: document.getElementById("ms-ssh-proxy-fp").value,
    ssh_proxy_daily_mb: (() => {
      const n = Number(document.getElementById("ms-ssh-proxy-daily-mb").value || 0);
      return Number.isFinite(n) && n > 0 ? n : 0;
    })(),
    ssh_proxy_strict_quota: document.getElementById("ms-ssh-proxy-strict-quota").checked,
    ssh_proxy_payload: document.getElementById("ms-ssh-payload").value,
    network: document.getElementById("ms-network").value,
    ws_host: document.getElementById("ms-tr-host").value,
    path: document.getElementById("ms-tr-path").value,
    http_method: document.getElementById("ms-tr-method").value,
    max_early_data: Number(document.getElementById("ms-tr-ed").value || 0),
    early_data_header_name: document.getElementById("ms-tr-ed-header").value,
    grpc_service_name: document.getElementById("ms-tr-service-name").value,
    grpc_idle_timeout: document.getElementById("ms-tr-idle").value,
    grpc_ping_timeout: document.getElementById("ms-tr-ping").value,
    grpc_permit_without_stream: document.getElementById("ms-tr-permit-no-stream").checked,
    headers: document.getElementById("ms-tr-headers").value,
    security: document.getElementById("ms-security").value,
    sni: document.getElementById("ms-sni").value,
    fingerprint: document.getElementById("ms-fp").value,
    public_key: document.getElementById("ms-pbk").value,
    short_id: document.getElementById("ms-sid").value,
    alpn: document.getElementById("ms-alpn").value,
    tls_min_version: document.getElementById("ms-tls-min").value,
    tls_max_version: document.getElementById("ms-tls-max").value,
    allow_insecure: document.getElementById("ms-allow-insecure").checked,
    disable_sni: document.getElementById("ms-disable-sni").checked,
    mux_enabled: document.getElementById("ms-mux-enabled").checked,
    mux_padding: document.getElementById("ms-mux-padding").checked,
    mux_protocol: document.getElementById("ms-mux-protocol").value,
    mux_max_connections: Number(document.getElementById("ms-mux-max-conns").value || 0),
    mux_min_streams: Number(document.getElementById("ms-mux-min-streams").value || 0),
    mux_max_streams: Number(document.getElementById("ms-mux-max-streams").value || 0),
    mux_brutal_up_mbps: Number(document.getElementById("ms-mux-brutal-up").value || 0),
    mux_brutal_down_mbps: Number(document.getElementById("ms-mux-brutal-down").value || 0),
    dial_network: document.getElementById("ms-dial-net").value,
    tcp_fast_open: document.getElementById("ms-tfo").checked,
    tcp_multi_path: document.getElementById("ms-mptcp").checked,
  };
}

function validateServerFormPayload(p) {
  const proto = p.protocol;
  const server = String(p.server || "").trim();
  const port = Number(p.port || 0);
  if (!server) return "Server address is required.";
  if (!Number.isInteger(port) || port < 1 || port > 65535) return "Port must be between 1 and 65535.";
  if ((proto === "vless" || proto === "vmess" || proto === "tuic") && !String(p.uuid || "").trim()) {
    return `${proto.toUpperCase()} UUID is required.`;
  }
  if ((proto === "trojan" || proto === "hysteria2") && !String(p.password || "").trim()) {
    return `${proto === "hysteria2" ? "Hysteria2" : "Trojan"} password is required.`;
  }
  if (proto === "wireguard" && (!String(p.wg_private_key || "").trim() || !String(p.wg_public_key || "").trim())) {
    return "WireGuard private key and peer public key are required.";
  }
  if (proto === "ssh") {
    if (!String(p.ssh_user || "").trim()) return "SSH username is required.";
    if (!p.ssh_password && !String(p.ssh_private_key || "").trim()) return "SSH password or private key is required.";
    if (p.ssh_proxy_mode && p.ssh_proxy_mode !== "none") {
      const hasAnyProxyHost = String(p.ssh_proxy_host || "").split(",").some((s) => s.trim().length > 0);
      if (!hasAnyProxyHost) return "SSH proxy / tunnel host is required when Proxy Mode is enabled.";
      if (!Number.isInteger(p.ssh_proxy_port) || p.ssh_proxy_port < 1 || p.ssh_proxy_port > 65535) {
        return "SSH proxy port must be between 1 and 65535.";
      }
    }
  }
  const sec = (proto === "hysteria2" || proto === "tuic") ? "tls" : p.security;
  if ((proto === "vless" || proto === "vmess" || proto === "trojan") && sec === "reality" && !String(p.public_key || "").trim()) {
    return "REALITY Public Key (pbk) is required when Security is reality.";
  }
  return "";
}

function buildOutboundPreviewFromForm() {
  const p = collectServerFormPayload(null);
  const proto = p.protocol;
  const meta = state.editingOutboundMeta || {};
  const parseHdrs = (txt) => {
    const out = {};
    String(txt || "").split(/\r?\n/).forEach((ln) => {
      const idx = ln.indexOf(":");
      if (idx > 0) {
        const k = ln.slice(0, idx).trim();
        const v = ln.slice(idx + 1).trim();
        if (k) out[k] = v;
      }
    });
    return out;
  };
  if (proto === "wireguard") {
    const allowedIps = p.wg_allowed_ips.split(",").map((s) => s.trim()).filter(Boolean);
    const peer = {
      address: p.server.trim(),
      port: p.port,
      public_key: p.wg_public_key.trim(),
      allowed_ips: allowedIps.length ? allowedIps : ["0.0.0.0/0", "::/0"],
    };
    if (p.wg_preshared_key.trim()) peer.pre_shared_key = p.wg_preshared_key.trim();
    const resParts = p.wg_reserved.split(",").map((s) => Number(s.trim())).filter((n) => Number.isInteger(n) && n >= 0);
    if (resParts.length === 3) peer.reserved = resParts;
    if (meta.keepalive) peer.persistent_keepalive_interval = meta.keepalive;
    const wgOb = {
      type: "wireguard",
      address: p.wg_addresses.split(",").map((s) => s.trim()).filter(Boolean),
      private_key: p.wg_private_key.trim(),
      mtu: p.wg_mtu || 1400,
    };
    if (meta.workers) wgOb.workers = meta.workers;
    if (meta.udpTimeout) wgOb.udp_timeout = meta.udpTimeout;
    wgOb.peers = [peer];
    if (meta.isWarp) wgOb._warp = true;
    return wgOb;
  }
  const ob = { type: proto, server: p.server.trim(), server_port: p.port };
  if (proto === "vless") {
    ob.uuid = p.uuid.trim();
    if (p.flow.trim()) ob.flow = p.flow.trim();
    if (p.packet_encoding) ob.packet_encoding = p.packet_encoding;
  } else if (proto === "vmess") {
    ob.uuid = p.uuid.trim();
    ob.alter_id = p.alter_id || 0;
    ob.security = p.cipher || "auto";
    if (p.packet_encoding) ob.packet_encoding = p.packet_encoding;
    if (p.global_padding) ob.global_padding = true;
    if (p.authenticated_length) ob.authenticated_length = true;
  } else if (proto === "trojan") {
    ob.password = p.password.trim();
  } else if (proto === "shadowsocks") {
    ob.method = p.cipher || "aes-256-gcm";
    ob.password = p.password.trim();
    if (p.plugin.trim()) {
      ob.plugin = p.plugin.trim();
      if (p.plugin_opts.trim()) ob.plugin_opts = p.plugin_opts.trim();
    }
    if (p.udp_over_tcp) ob.udp_over_tcp = true;
  } else if (proto === "hysteria2") {
    ob.password = p.password.trim();
    if (p.up_mbps > 0) ob.up_mbps = p.up_mbps;
    if (p.down_mbps > 0) ob.down_mbps = p.down_mbps;
    if (p.obfs_type) ob.obfs = { type: p.obfs_type, password: p.obfs_password.trim() };
    if (p.server_ports.trim()) ob.server_ports = p.server_ports.split(",").map((s) => s.trim()).filter(Boolean);
    if (p.hop_interval.trim()) ob.hop_interval = p.hop_interval.trim();
  } else if (proto === "tuic") {
    ob.uuid = p.uuid.trim();
    ob.password = p.password.trim();
    ob.congestion_control = p.congestion_control || "bbr";
    ob.udp_relay_mode = p.udp_relay_mode || "native";
    if (p.zero_rtt_handshake) ob.zero_rtt_handshake = true;
    if (p.heartbeat.trim()) ob.heartbeat = p.heartbeat.trim();
  } else if (proto === "ssh") {
    if (p.ssh_user.trim()) ob.user = p.ssh_user.trim();
    if (p.ssh_password) ob.password = p.ssh_password;
    if (p.ssh_private_key.trim()) {
      ob.private_key = p.ssh_private_key.trim();
      if (p.ssh_private_key_passphrase) ob.private_key_passphrase = p.ssh_private_key_passphrase;
    }
    const hk = p.ssh_host_key.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (hk.length) ob.host_key = hk;
    const hka = p.ssh_host_key_algorithms.split(",").map((s) => s.trim()).filter(Boolean);
    if (hka.length) ob.host_key_algorithms = hka;
    if (p.ssh_client_version.trim()) ob.client_version = p.ssh_client_version.trim();
    if (p.ssh_proxy_mode && p.ssh_proxy_mode !== "none") {
      const parseSshProxyHosts = (raw) => {
        const out = [];
        for (const rawTok of String(raw || "").split(",")) {
          const tok = rawTok.trim();
          if (!tok) continue;
          let h = tok;
          let ep = null;
          if (tok.startsWith("[")) {
            const m = tok.match(/^\[([^\]]+)\](?::(\d+))?$/);
            if (m) {
              h = m[1].trim();
              ep = m[2] ? Number(m[2]) : null;
            }
          } else {
            const firstColon = tok.indexOf(":");
            const lastColon = tok.lastIndexOf(":");
            if (firstColon > 0 && firstColon === lastColon) {
              const portPart = tok.slice(lastColon + 1).trim();
              if (/^\d+$/.test(portPart)) {
                const candPort = Number(portPart);
                if (candPort >= 1 && candPort <= 65535) {
                  h = tok.slice(0, lastColon).trim();
                  ep = candPort;
                }
              }
            }
          }
          if (h) out.push({ host: h, port: ep && ep >= 1 && ep <= 65535 ? ep : null });
        }
        return out;
      };
      const parseSshProxySnis = (raw, count) => {
        const trimmed = String(raw || "").trim();
        if (!trimmed) return Array(count).fill("");
        const parts = String(raw || "").split(",").map((s) => s.trim());
        if (parts.length === 1) return Array(count).fill(parts[0]);
        return Array.from({ length: count }, (_, idx) => (idx < parts.length ? parts[idx] : ""));
      };

      const parsedHosts = parseSshProxyHosts(p.ssh_proxy_host);
      const primaryHost = parsedHosts.length ? parsedHosts[0].host : p.ssh_proxy_host.trim();
      const pairedSnis = parseSshProxySnis(p.ssh_proxy_sni, parsedHosts.length || 1);
      const keepSni = p.ssh_proxy_mode === "payload" || (p.ssh_proxy_mode === "http" && !!p.ssh_proxy_tls);
      const primarySni = keepSni ? (pairedSnis.find((s) => s) || "") : "";

      const px = {
        mode: p.ssh_proxy_mode,
        host: primaryHost,
        port: p.ssh_proxy_port,
      };
      if (p.ssh_proxy_mode === "socks") px.version = p.ssh_proxy_socks_version || "5";
      if (p.ssh_proxy_mode === "http" || p.ssh_proxy_mode === "socks") {
        if (p.ssh_proxy_username.trim()) px.username = p.ssh_proxy_username.trim();
        if (p.ssh_proxy_password) px.password = p.ssh_proxy_password;
      }
      if (p.ssh_proxy_mode === "http") {
        if (p.ssh_proxy_path.trim()) px.path = p.ssh_proxy_path.trim();
        const ph = parseHdrs(p.ssh_proxy_headers);
        if (Object.keys(ph).length) px.headers = ph;
      }
      if ((p.ssh_proxy_mode === "http" || p.ssh_proxy_mode === "payload") && p.ssh_proxy_tls) {
        px.tls = true;
        if (p.ssh_proxy_fingerprint) px.fingerprint = p.ssh_proxy_fingerprint;
        px.allow_insecure = !!p.ssh_proxy_allow_insecure;
      }
      if (keepSni && primarySni) {
        px.sni = primarySni;
      }
      if (p.ssh_proxy_mode === "payload") {
        px.payload = p.ssh_proxy_payload;
      }
      const dailyMb = Number(p.ssh_proxy_daily_mb || 0);
      const validDailyMb = Number.isFinite(dailyMb) && dailyMb > 0 ? dailyMb : 0;
      const hostEntries = parsedHosts.map((h, idx) => {
        const entry = { host: h.host, sni: keepSni ? (pairedSnis[idx] || "") : "" };
        if (h.port && h.port !== p.ssh_proxy_port) entry.port = h.port;
        return entry;
      });
      if (hostEntries.length > 1 || validDailyMb > 0 || hostEntries.some((e) => e.port != null)) {
        px.hosts = hostEntries;
      }
      if (validDailyMb > 0) {
        px.host_daily_mb = validDailyMb;
        px.strict_daily_quota = !!p.ssh_proxy_strict_quota;
      }
      ob._proxy = px;
    }
  }
  const sec = (proto === "hysteria2" || proto === "tuic") ? "tls" : p.security;
  if (proto !== "shadowsocks" && proto !== "ssh" && (sec === "tls" || sec === "reality")) {
    const tls = { enabled: true };
    if (p.sni.trim()) tls.server_name = p.sni.trim();
    else if (proto === "hysteria2" || proto === "tuic" || sec === "tls") tls.server_name = p.server.trim();
    if (p.disable_sni) tls.disable_sni = true;
    if (sec === "tls") {
      if (p.allow_insecure) {
        tls.insecure = true;
      } else {
        const sniL = String(tls.server_name || "").toLowerCase().replace(/\.+$/, "");
        const srvL = p.server.trim().toLowerCase().replace(/\.+$/, "");
        if (sniL && srvL && sniL !== srvL) tls.insecure = false;
      }
      const alpn = p.alpn.split(",").map((s) => s.trim()).filter(Boolean);
      if (alpn.length) tls.alpn = alpn;
    }
    if (p.tls_min_version) tls.min_version = p.tls_min_version;
    if (p.tls_max_version) tls.max_version = p.tls_max_version;
    const fp = p.fingerprint || (sec === "reality" ? "edge" : "");
    if (fp) tls.utls = { enabled: true, fingerprint: fp };
    if (sec === "reality") {
      tls.reality = { enabled: true, public_key: p.public_key.trim() };
      if (p.short_id.trim()) tls.reality.short_id = p.short_id.trim();
    }
    ob.tls = tls;
  }
  if (proto === "vless" || proto === "vmess" || proto === "trojan") {
    const hdrs = parseHdrs(p.headers);
    if (p.network === "ws") {
      const tr = { type: "ws", path: p.path.trim() || "/" };
      if (p.ws_host.trim() && !hdrs.Host) hdrs.Host = p.ws_host.trim();
      if (Object.keys(hdrs).length) tr.headers = hdrs;
      if (p.max_early_data > 0) {
        tr.max_early_data = p.max_early_data;
        tr.early_data_header_name = p.early_data_header_name.trim() || "Sec-WebSocket-Protocol";
      }
      ob.transport = tr;
    } else if (p.network === "grpc") {
      const tr = { type: "grpc" };
      if (p.grpc_service_name.trim()) tr.service_name = p.grpc_service_name.trim();
      if (p.grpc_idle_timeout.trim()) tr.idle_timeout = p.grpc_idle_timeout.trim();
      if (p.grpc_ping_timeout.trim()) tr.ping_timeout = p.grpc_ping_timeout.trim();
      if (p.grpc_permit_without_stream) tr.permit_without_stream = true;
      ob.transport = tr;
    } else if (p.network === "http") {
      const tr = { type: "http" };
      if (p.ws_host.trim()) tr.host = p.ws_host.split(",").map((s) => s.trim()).filter(Boolean);
      if (p.path.trim()) tr.path = p.path.trim();
      if (p.http_method.trim()) tr.method = p.http_method.trim().toUpperCase();
      if (Object.keys(hdrs).length) tr.headers = hdrs;
      ob.transport = tr;
    } else if (p.network === "httpupgrade") {
      const tr = { type: "httpupgrade", path: p.path.trim() || "/" };
      if (p.ws_host.trim()) tr.host = p.ws_host.trim();
      if (Object.keys(hdrs).length) tr.headers = hdrs;
      ob.transport = tr;
    } else if (p.network === "quic") {
      ob.transport = { type: "quic" };
    }
  }
  if ((proto === "vless" || proto === "vmess" || proto === "trojan" || proto === "shadowsocks") && p.mux_enabled) {
    const mux = { enabled: true, protocol: p.mux_protocol || "h2mux" };
    if (p.mux_max_streams > 0) mux.max_streams = p.mux_max_streams;
    else {
      if (p.mux_max_connections > 0) mux.max_connections = p.mux_max_connections;
      if (p.mux_min_streams > 0) mux.min_streams = p.mux_min_streams;
    }
    if (p.mux_padding) mux.padding = true;
    if (p.mux_brutal_up_mbps > 0 && p.mux_brutal_down_mbps > 0) {
      mux.brutal = { enabled: true, up_mbps: p.mux_brutal_up_mbps, down_mbps: p.mux_brutal_down_mbps };
    }
    ob.multiplex = mux;
  }
  if (p.tcp_fast_open) ob.tcp_fast_open = true;
  if (p.tcp_multi_path) ob.tcp_multi_path = true;
  if (p.dial_network) ob.network = p.dial_network;
  if (meta.isWarp) ob._warp = true;
  return ob;
}

window.editProfile = (id) => {
  const p = (state.profilesData.profiles || []).find((x) => x.id === id);
  if (!p) return;
  const ob = p.outbound || {};
  const proto = String(ob.type || p.protocol || "").toLowerCase();
  const canGui = GUI_SUPPORTED_PROTOS.has(proto);

  populateServerFormFromOutbound(p.name, ob);
  document.getElementById("modal-server-title").textContent = `${t("modal.server.edit_prefix")} ${p.name}`;
  document.getElementById("ms-id").value = p.id;
  document.getElementById("ms-json-name").value = p.name;
  document.getElementById("ms-json-body").value = JSON.stringify(ob, null, 2);
  document.getElementById("ms-tab-form").classList.toggle("hidden", !canGui);
  setManualMode(canGui ? "form" : "json", true);
  openModal("modal-server");
};

function setManualMode(mode, skipSync = false) {
  if (!skipSync && mode !== state.manualMode) {
    if (mode === "json") {
      document.getElementById("ms-json-name").value = document.getElementById("ms-name").value;
      if (document.getElementById("ms-server").value.trim()) {
        document.getElementById("ms-json-body").value = JSON.stringify(buildOutboundPreviewFromForm(), null, 2);
      }
    } else if (mode === "form") {
      const raw = document.getElementById("ms-json-body").value.trim();
      const jName = document.getElementById("ms-json-name").value;
      if (raw) {
        try {
          const parsed = JSON.parse(raw);
          if (parsed && typeof parsed === "object" && GUI_SUPPORTED_PROTOS.has(String(parsed.type || "").toLowerCase())) {
            const curId = document.getElementById("ms-id").value;
            populateServerFormFromOutbound(jName, parsed);
            document.getElementById("ms-id").value = curId;
            document.getElementById("ms-json-name").value = jName;
            document.getElementById("ms-json-body").value = raw;
          }
        } catch (_) {}
      }
    }
  }
  state.manualMode = mode;
  document.getElementById("ms-tab-form").classList.toggle("primary", mode === "form");
  document.getElementById("ms-tab-json").classList.toggle("primary", mode === "json");
  document.getElementById("ms-pane-form").classList.toggle("hidden", mode !== "form");
  document.getElementById("ms-pane-json").classList.toggle("hidden", mode !== "json");
}

/* ---------------- Split Tunnel Module ---------------- */

function getDefaultSplitTargetProfileId() {
  const profs = (state.profilesData && state.profilesData.profiles) || [];
  if (!profs.length) return "";
  const primaryId = state.profilesData.selected_id || "";
  const warpAlt = profs.find((p) => isWarpProfile(p) && p.id !== primaryId);
  if (warpAlt) return warpAlt.id;
  const alternate = profs.find((p) => p.id !== primaryId);
  return alternate ? alternate.id : profs[0].id;
}

function buildSplitTargetOptionsHtml(selectedId = "") {
  const profs = (state.profilesData && state.profilesData.profiles) || [];
  const opts = [];
  if (!profs.length) {
    opts.push(`<option value="">${esc(t("split.no_saved_cfgs"))}</option>`);
  } else {
    for (const p of profs) {
      opts.push(`<option value="${esc(p.id)}" ${p.id === selectedId ? "selected" : ""}>${esc(formatProfileOptionLabel(p))}</option>`);
    }
  }
  if (selectedId && !profs.some((p) => p.id === selectedId)) {
    opts.unshift(`<option value="${esc(selectedId)}" selected>${esc(t("split.missing_cfg"))} (${esc(selectedId)})</option>`);
  }
  return opts.join("");
}

function populateSplitTargetSelects() {
  const defaultId = getDefaultSplitTargetProfileId();
  [
    ["web-action", "web-target-profile-wrap", "web-target-profile"],
    ["app-action", "app-target-profile-wrap", "app-target-profile"],
  ].forEach(([actId, wrapId, selId]) => {
    const actEl = document.getElementById(actId);
    const wrapEl = document.getElementById(wrapId);
    const selEl = document.getElementById(selId);
    if (!actEl || !wrapEl || !selEl) return;
    const isProf = actEl.value === "profile";
    wrapEl.classList.toggle("hidden", !isProf);
    const prev = selEl.value;
    selEl.innerHTML = buildSplitTargetOptionsHtml(prev || defaultId);
  });
}

function renderSplitProfileTargetControl(item, updateTargetFnName) {
  if (item.action !== "profile") return "";
  const profs = (state.profilesData && state.profilesData.profiles) || [];
  const targetId = item.target_profile_id || "";
  const targetProf = profs.find((p) => p.id === targetId);
  const badge = targetProf
    ? `<span class="pill ${isWarpProfile(targetProf) ? "warp-pill" : "accent"} split-target-badge">${esc(targetProf.name)}</span>`
    : `<span class="pill danger split-target-badge">${esc(t("split.missing_cfg"))}</span>`;
  return `
    <div class="split-target-row">
      <select class="split-target-select" onchange="${updateTargetFnName}('${esc(item.id)}', this.value)">
        ${buildSplitTargetOptionsHtml(targetId)}
      </select>
      ${badge}
    </div>`;
}

async function refreshSplit() {
  if (!isModuleLoaded("split_tunnel") || state.standalone) return;
  if (isModuleLoaded("configs")) {
    const freshProfs = await callMod("configs_list");
    if (freshProfs && Array.isArray(freshProfs.profiles)) {
      state.profilesData = freshProfs;
    }
  }
  populateSplitTargetSelects();

  const data = await callMod("split_get");
  if (!data || data.ok === false) return;
  document.querySelectorAll(".mode-card[data-split-mode]").forEach((c) => {
    c.classList.toggle("active", c.dataset.splitMode === data.mode);
  });

  const webBody = document.getElementById("web-tbody");
  const webs = data.websites || [];
  if (!webs.length) {
    webBody.innerHTML = `<tr><td colspan="5" style="text-align:center; color:var(--text-muted); padding:18px;">${esc(t("split.web.empty"))}</td></tr>`;
  } else {
    webBody.innerHTML = webs
      .map(
        (w) => `
        <tr>
          <td><input type="checkbox" ${w.enabled ? "checked" : ""} onchange="toggleWeb('${esc(w.id)}', this.checked)" /></td>
          <td class="mono"><span class="ltr-val">${esc(w.value)}</span></td>
          <td><span class="pill">${esc(w.match_type)}</span></td>
          <td>
            <div class="split-action-cell">
              <select class="split-action-select" onchange="updateWebAction('${esc(w.id)}', this.value)">
                <option value="direct" ${w.action === "direct" ? "selected" : ""}>${esc(t("split.act.direct"))}</option>
                <option value="mode" ${w.action === "mode" ? "selected" : ""}>${esc(t("split.act.mode"))}</option>
                <option value="proxy" ${w.action === "proxy" ? "selected" : ""}>${esc(t("split.act.proxy"))}</option>
                <option value="block" ${w.action === "block" ? "selected" : ""}>${esc(t("split.act.block"))}</option>
                <option value="profile" ${w.action === "profile" ? "selected" : ""}>${esc(t("split.act.profile"))}</option>
              </select>
              ${renderSplitProfileTargetControl(w, "updateWebTarget")}
            </div>
          </td>
          <td><button class="btn sm danger icon-btn" onclick="removeWeb('${esc(w.id)}')" aria-label="${esc(t("common.remove"))}">${ICON_CLOSE}</button></td>
        </tr>`
      )
      .join("");
  }

  const appBody = document.getElementById("app-tbody");
  const apps = data.apps || [];
  if (!apps.length) {
    appBody.innerHTML = `<tr><td colspan="4" style="text-align:center; color:var(--text-muted); padding:18px;">${esc(t("split.app.empty"))}</td></tr>`;
  } else {
    appBody.innerHTML = apps
      .map(
        (a) => `
        <tr>
          <td><input type="checkbox" ${a.enabled ? "checked" : ""} onchange="toggleApp('${esc(a.id)}', this.checked)" /></td>
          <td><strong>${esc(a.name)}</strong> <span class="mono ltr-val" style="color:var(--text-muted);">(${esc(a.exe)})</span></td>
          <td>
            <div class="split-action-cell">
              <select class="split-action-select" onchange="updateAppAction('${esc(a.id)}', this.value)">
                <option value="mode" ${a.action === "mode" ? "selected" : ""}>${esc(t("split.act.mode"))}</option>
                <option value="direct" ${a.action === "direct" ? "selected" : ""}>${esc(t("split.act.direct"))}</option>
                <option value="proxy" ${a.action === "proxy" ? "selected" : ""}>${esc(t("split.act.proxy"))}</option>
                <option value="block" ${a.action === "block" ? "selected" : ""}>${esc(t("split.act.block"))}</option>
                <option value="profile" ${a.action === "profile" ? "selected" : ""}>${esc(t("split.act.profile"))}</option>
              </select>
              ${renderSplitProfileTargetControl(a, "updateAppTarget")}
            </div>
          </td>
          <td><button class="btn sm danger icon-btn" onclick="removeApp('${esc(a.id)}')" aria-label="${esc(t("common.remove"))}">${ICON_CLOSE}</button></td>
        </tr>`
      )
      .join("");
  }
}

window.toggleWeb = async (id, en) => { await callMod("split_toggle_website", [id, en]); await refreshSplit(); };
window.updateWebAction = async (id, act) => {
  let targetId = "";
  if (act === "profile") {
    targetId = getDefaultSplitTargetProfileId();
    if (!targetId) {
      toast(t("split.no_saved_cfgs"), true);
      await refreshSplit();
      return;
    }
  }
  const res = await callMod("split_update_website_action", [id, act, targetId]);
  if (res && res.ok === false) toast(res.error || "Update error", true);
  await refreshSplit();
};
window.updateWebTarget = async (id, targetId) => {
  const res = await callMod("split_update_website_action", [id, "profile", targetId]);
  if (res && res.ok === false) toast(res.error || "Update error", true);
  await refreshSplit();
};
window.removeWeb = async (id) => { await callMod("split_remove_website", [id]); await refreshSplit(); };

window.toggleApp = async (id, en) => { await callMod("split_toggle_app", [id, en]); await refreshSplit(); };
window.updateAppAction = async (id, act) => {
  let targetId = "";
  if (act === "profile") {
    targetId = getDefaultSplitTargetProfileId();
    if (!targetId) {
      toast(t("split.no_saved_cfgs"), true);
      await refreshSplit();
      return;
    }
  }
  const res = await callMod("split_update_app_action", [id, act, targetId]);
  if (res && res.ok === false) toast(res.error || "Update error", true);
  await refreshSplit();
};
window.updateAppTarget = async (id, targetId) => {
  const res = await callMod("split_update_app_action", [id, "profile", targetId]);
  if (res && res.ok === false) toast(res.error || "Update error", true);
  await refreshSplit();
};
window.removeApp = async (id) => { await callMod("split_remove_app", [id]); await refreshSplit(); };

async function openProcessPicker(target) {
  state.procPickerTarget = target;
  const res = await callMod("split_list_running_apps");
  if (!Array.isArray(res)) {
    toast((res && res.error) || "Running app picker unavailable.", true);
    return;
  }
  state.runningProcs = res;
  document.getElementById("proc-search").value = "";
  renderProcList("");
  openModal("modal-procs");
}

function renderProcList(q) {
  q = (q || "").toLowerCase();
  const filtered = state.runningProcs.filter((p) => p.exe.toLowerCase().includes(q) || (p.path || "").toLowerCase().includes(q));
  document.getElementById("proc-tbody").innerHTML = filtered
    .slice(0, 80)
    .map(
      (p) => `
      <tr>
        <td class="mono"><strong class="ltr-val">${esc(p.exe)}</strong></td>
        <td class="mono ltr-val" style="color:var(--text-muted); font-size:11px; max-width:340px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(p.path)}</td>
        <td class="text-end"><button class="btn sm primary" onclick="pickProc('${esc(p.exe)}')">${esc(t("common.select"))}</button></td>
      </tr>`
    )
    .join("");
}

window.pickProc = (exe) => {
  if (state.procPickerTarget === "limiter") {
    document.getElementById("lim-exe").value = exe;
  } else {
    document.getElementById("app-exe-input").value = exe;
  }
  closeModal("modal-procs");
};

/* ---------------- Traffic & Stats Module ---------------- */

async function refreshTraffic(prefetchedSnap = null) {
  if (!isModuleLoaded("traffic_stats") || state.standalone) return;
  const snap = prefetchedSnap || (await callMod("stats_snapshot"));
  if (!snap || snap.ok === false) return;
  state.speedHistory = snap.history || [];

  const s = snap.session || {};
  const d = snap.daily || {};
  const a = snap.all_time || {};
  const q = snap.quota || {};
  const apps = snap.apps || [];
  const conns = snap.connections || [];
  const lang = window.I18N ? window.I18N.effective : "en";

  const sig = JSON.stringify({ s, d, a, q, apps: apps.slice(0, 40), conns: conns.slice(0, 60), lang });
  if (state.lastTrafficSig !== sig) {
    state.lastTrafficSig = sig;
    setTextIfChanged("tr-session-vpn", fmtBytes((s.vpn_down || 0) + (s.vpn_up || 0)));
    setTextIfChanged("tr-session-direct", `${t("traffic.direct")}: ${fmtBytes((s.direct_down || 0) + (s.direct_up || 0))}`);
    setTextIfChanged("tr-daily-vpn", fmtBytes((d.vpn_down || 0) + (d.vpn_up || 0)));
    setTextIfChanged("tr-daily-direct", `${t("traffic.direct")}: ${fmtBytes((d.direct_down || 0) + (d.direct_up || 0))}`);
    setTextIfChanged("tr-all-vpn", fmtBytes((a.vpn_down || 0) + (a.vpn_up || 0)));
    setTextIfChanged("tr-all-direct", `${t("traffic.direct")}: ${fmtBytes((a.direct_down || 0) + (a.direct_up || 0))}`);
    setTextIfChanged("tr-conn-count", String(conns.length));

    document.getElementById("quota-enabled").checked = !!q.enabled;
    document.getElementById("quota-auto").checked = !!q.auto_disconnect;
    if (document.activeElement?.id !== "quota-gb") {
      document.getElementById("quota-gb").value = q.cap_gb || 50;
    }
    setTextIfChanged(
      "tr-quota-status",
      q.enabled
        ? `${t("traffic.quota_cap")}: ${q.cap_gb} GB${q.auto_disconnect ? ` ${t("traffic.quota_auto_stop")}` : ""}`
        : t("traffic.quota_off")
    );

    document.getElementById("app-usage-tbody").innerHTML = apps.length
      ? apps
          .map(
            (ap) => `
            <tr>
              <td class="mono"><span class="ltr-val">${esc(ap.app)}</span></td>
              <td class="ltr-val">${fmtBytes(ap.vpn_down)}</td>
              <td class="ltr-val">${fmtBytes(ap.vpn_up)}</td>
              <td class="ltr-val">${fmtBytes((ap.direct_down || 0) + (ap.direct_up || 0))}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" style="text-align:center; color:var(--text-muted); padding:16px;">${esc(t("traffic.app_empty"))}</td></tr>`;

    document.getElementById("conns-tbody").innerHTML = conns.length
      ? conns
          .slice(0, 60)
          .map(
            (c) => `
            <tr>
              <td class="mono"><span class="ltr-val">${esc(c.app)}</span></td>
              <td class="mono ltr-val" style="max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(c.host)}">${esc(c.host)}</td>
              <td><span class="pill ${c.route === "VPN" ? "ok" : "blue"}">${esc(c.route)}</span></td>
              <td class="ltr-val">${fmtBytes((c.download || 0) + (c.upload || 0))}</td>
              <td><button class="btn sm danger icon-btn" onclick="closeConn('${esc(c.id)}')" aria-label="${esc(t("common.close"))}">${ICON_CLOSE}</button></td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="5" style="text-align:center; color:var(--text-muted); padding:16px;">${esc(t("traffic.conns_empty"))}</td></tr>`;
  }

  drawSpeedChart("traffic-chart", state.speedHistory, !!(state.status && state.status.connected));
}

window.closeConn = async (cid) => {
  await callMod("stats_close_connection", [cid]);
  await refreshTraffic();
};

/* ---------------- Bandwidth Limiter Module ---------------- */

async function refreshLimiter() {
  if (!isModuleLoaded("bandwidth_limiter") || state.standalone) return;
  const data = await callMod("limiter_get");
  if (!data || data.ok === false) return;
  const lang = window.I18N ? window.I18N.effective : "en";
  const sig = JSON.stringify({ data, lang });
  if (state.lastLimiterSig === sig) return;
  state.lastLimiterSig = sig;

  document.getElementById("lim-enabled").checked = !!data.enabled;

  const g = data.global || { enabled: false, down_rate: 25, up_rate: 25, unit: "Mbps" };
  const gEn = document.getElementById("lim-global-enabled");
  if (gEn) gEn.checked = !!g.enabled;
  const gDown = document.getElementById("lim-global-down");
  if (gDown && document.activeElement !== gDown) gDown.value = g.down_rate ?? 25;
  const gUp = document.getElementById("lim-global-up");
  if (gUp && document.activeElement !== gUp) gUp.value = g.up_rate ?? g.down_rate ?? 25;
  const gUnit = document.getElementById("lim-global-unit");
  if (gUnit && document.activeElement !== gUnit) gUnit.value = g.unit || "Mbps";
  const gStatus = document.getElementById("lim-global-status");
  if (gStatus) {
    const lg = data.live_global;
    if (lg) {
      gStatus.innerHTML = `<span class="pill ok">${esc(t("limiter.active_prefix"))} <span class="ltr-val">:${lg.port} (${fmtBytes(lg.bytes_down)} ${ICON_DOWN} / ${fmtBytes(lg.bytes_up)} ${ICON_UP})</span></span>`;
    } else if (data.enabled && g.enabled) {
      gStatus.innerHTML = `<span class="pill accent">${esc(t("limiter.armed_prefix"))} <span class="ltr-val">(${esc(g.down_rate)}/${esc(g.up_rate)} ${esc(g.unit || "Mbps")})</span></span>`;
    } else {
      gStatus.innerHTML = `<span class="pill">${esc(t("common.off"))}</span>`;
    }
  }

  const rules = data.rules || [];
  const live = data.live || {};
  const tbody = document.getElementById("lim-tbody");
  tbody.innerHTML = rules.length
    ? rules
        .map((r) => {
          const info = live[r.exe.toLowerCase()];
          const statusHtml = info
            ? `<span class="pill ok">${esc(t("limiter.active_prefix"))} <span class="ltr-val">:${info.port} (${fmtBytes(info.bytes_down)} ${ICON_DOWN})</span></span>`
            : `<span class="pill">${esc(t("limiter.armed_prefix"))}</span>`;
          return `
            <tr>
              <td><input type="checkbox" ${r.enabled ? "checked" : ""} onchange="toggleLimiterRule('${esc(r.id)}', this.checked)" /></td>
              <td><strong>${esc(r.name)}</strong> <span class="mono ltr-val" style="color:var(--text-muted);">(${esc(r.exe)})</span></td>
              <td><strong class="ltr-val">${esc(r.rate)} ${esc(r.unit)}</strong></td>
              <td>${statusHtml}</td>
              <td><button class="btn sm danger icon-btn" onclick="removeLimiterRule('${esc(r.id)}')" aria-label="${esc(t("common.remove"))}">${ICON_CLOSE}</button></td>
            </tr>`;
        })
        .join("")
    : `<tr><td colspan="5" style="text-align:center; color:var(--text-muted); padding:18px;">${esc(t("limiter.empty"))}</td></tr>`;
}

window.toggleLimiterRule = async (id, en) => { await callMod("limiter_toggle_rule", [id, en]); await refreshLimiter(); };
window.removeLimiterRule = async (id) => { await callMod("limiter_remove_rule", [id]); await refreshLimiter(); };

/* ---------------- LAN Proxy Module ---------------- */

async function refreshLan() {
  if (!isModuleLoaded("lan_proxy") || state.standalone) return;
  const st = await callMod("lan_get");
  if (!st || st.ok === false) return;
  const lang = window.I18N ? window.I18N.effective : "en";
  const sig = JSON.stringify({ st, lang });
  if (state.lastLanSig === sig) return;
  state.lastLanSig = sig;

  document.getElementById("lan-enabled").checked = !!st.enabled;
  if (document.activeElement?.id !== "lan-port") {
    document.getElementById("lan-port").value = st.port || 2080;
  }
  document.getElementById("lan-status-badge").innerHTML = st.running
    ? `<span class="pill ok">${esc(t("lan.running_port"))} <span class="ltr-val">${st.bound_port}</span></span>`
    : `<span class="pill">${esc(st.enabled ? t("lan.waiting") : t("lan.disabled"))}</span>`;

  const ips = st.lan_ips || [];
  const port = st.bound_port || st.port || 2080;
  document.getElementById("lan-endpoints").innerHTML = ips.length
    ? ips
        .map(
          (ip) => `
          <div style="background:var(--bg-elev); padding:9px 12px; border-radius:8px; border:1px solid var(--border);">
            <div style="font-size:11.5px; color:var(--text-muted);">${esc(t("lan.proxy_addr"))}</div>
            <div class="mono ltr-val" style="font-size:13.5px; margin-top:2px;">${esc(ip)}:${port}</div>
          </div>`
        )
        .join("")
    : `<div style="color:var(--text-muted);">${esc(t("lan.no_ips"))}</div>`;

  const clients = st.clients || [];
  document.getElementById("lan-clients-tbody").innerHTML = clients.length
    ? clients
        .map(
          (c) => `
          <tr>
            <td class="mono"><span class="ltr-val">${esc(c.ip)}</span></td>
            <td>${esc(c.alias || "\u2014")}</td>
            <td class="ltr-val">${c.active_conns} (${esc(t("lan.total"))} ${c.total_conns})</td>
            <td class="ltr-val">${fmtBytes(c.bytes_down)} / ${fmtBytes(c.bytes_up)}</td>
            <td><span class="pill ${c.blocked ? "danger" : "ok"}">${esc(c.blocked ? t("lan.blocked") : t("lan.allowed"))}</span></td>
            <td><button class="btn sm ${c.blocked ? "" : "danger"}" onclick="toggleLanBlock('${esc(c.ip)}', ${!c.blocked})">${esc(c.blocked ? t("lan.unblock") : t("lan.block"))}</button></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:16px;">${esc(t("lan.empty"))}</td></tr>`;
}

window.toggleLanBlock = async (ip, blocked) => {
  await callMod("lan_block_client", [ip, blocked]);
  await refreshLan();
};

/* ---------------- Kill Switch Module ---------------- */

async function refreshKillSwitch() {
  if (!isModuleLoaded("kill_switch") || state.standalone) return;
  const st = await callMod("killswitch_get");
  if (!st || st.ok === false) return;
  document.getElementById("ks-enabled").checked = !!st.enabled;
  document.getElementById("ks-allow-lan").checked = !!st.allow_lan;
  document.getElementById("ks-split-warn").classList.toggle("hidden", !st.split_mode_warning);
  document.getElementById("ks-badge").innerHTML = st.armed
    ? `<span class="pill ok">${esc(t("ks.armed"))}</span>`
    : st.last_error
      ? `<span class="pill danger">${esc(st.last_error)}</span>`
      : `<span class="pill">${esc(st.enabled ? t("ks.standby") : t("ks.disarmed"))}</span>`;
}

/* ---------------- Live Logs Module (Incremental cursor, only when visible) ---------------- */

async function refreshLogs(full = false) {
  if (!isLogsViewVisible() || state.standalone) return;
  const reqSeq = full ? ++state.logSearchSeq : state.logSearchSeq;
  const since = full ? 0 : state.lastLogId;
  const search = document.getElementById("log-search").value || "";
  const res = await callMod("logs_get", [state.logCategory, search, since, 300]);
  if (!res || !res.ok) return;
  if (reqSeq !== state.logSearchSeq) return;
  const box = document.getElementById("log-box");
  if (full) {
    box.innerHTML = "";
  }
  const entries = res.entries || [];
  if (entries.length) {
    const frag = document.createDocumentFragment();
    for (const e of entries) {
      const div = document.createElement("div");
      div.className = "log-line";
      div.innerHTML = `<span class="log-ts">${esc(e.ts)}</span><span class="log-cat ${esc(e.category)}">[${esc(e.category)}]</span><span>${esc(e.message)}</span>`;
      frag.appendChild(div);
    }
    box.appendChild(frag);
    while (box.childElementCount > MAX_LOG_LINES) {
      box.removeChild(box.firstElementChild);
    }
    if (document.getElementById("log-autoscroll").checked) {
      box.scrollTop = box.scrollHeight;
    }
  }
  state.lastLogId = res.last_id || state.lastLogId;
}

/* ---------------- AI Assistant Module ---------------- */

const AI_STARTER_PROMPTS = [
  "Inspect my current config & logs",
  "Route YouTube to another server config",
  "Optimize engine settings for stability",
  "Show all saved servers & ping them",
];

const AI_FORMAT_DEFAULTS = {
  openai: { endpoint: "https://api.openai.com/v1", model: "gpt-4o-mini" },
  anthropic: { endpoint: "https://api.anthropic.com", model: "claude-sonnet-4-20250514" },
  gemini: { endpoint: "https://generativelanguage.googleapis.com/v1beta", model: "gemini-2.5-flash" },
};

function renderInlineMarkdown(escapedLine) {
  const codeTokens = [];
  let s = escapedLine.replace(/`([^`]+)`/g, (_m, code) => {
    const idx = codeTokens.push(`<code class="ai-inline-code">${code}</code>`) - 1;
    return `\u0000CODE${idx}\u0000`;
  });
  s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?:;]|$)/g, "$1<em>$2</em>");
  s = s.replace(/\u0000CODE(\d+)\u0000/g, (_m, idx) => codeTokens[Number(idx)] || "");
  return s;
}

function renderSafeMarkdown(rawText) {
  const text = String(rawText ?? "");
  if (!text.trim()) return "";

  const parts = [];
  const fenceRe = /```([a-zA-Z0-9_-]*)[ \t]*\r?\n([\s\S]*?)```/g;
  let lastIdx = 0;
  let match;
  while ((match = fenceRe.exec(text)) !== null) {
    if (match.index > lastIdx) parts.push({ type: "text", content: text.slice(lastIdx, match.index) });
    parts.push({ type: "code", lang: match[1] || "", content: match[2] });
    lastIdx = fenceRe.lastIndex;
  }
  if (lastIdx < text.length) parts.push({ type: "text", content: text.slice(lastIdx) });

  const htmlChunks = [];
  for (const part of parts) {
    if (part.type === "code") {
      htmlChunks.push(`<pre class="ai-code-block"><code>${esc(part.content.replace(/\n$/, ""))}</code></pre>`);
      continue;
    }
    const lines = esc(part.content).split(/\r?\n/);
    let inUl = false;
    let inOl = false;
    let paraLines = [];

    const flushPara = () => {
      if (paraLines.length) {
        htmlChunks.push(`<p>${paraLines.map(renderInlineMarkdown).join("<br/>")}</p>`);
        paraLines = [];
      }
    };
    const closeLists = () => {
      if (inUl) { htmlChunks.push("</ul>"); inUl = false; }
      if (inOl) { htmlChunks.push("</ol>"); inOl = false; }
    };

    for (const ln of lines) {
      const trimmed = ln.trim();
      if (!trimmed) { flushPara(); closeLists(); continue; }
      const hMatch = trimmed.match(/^(#{1,4})\s+(.+)$/);
      if (hMatch) {
        flushPara(); closeLists();
        const tag = hMatch[1].length <= 2 ? "h3" : "h4";
        htmlChunks.push(`<${tag}>${renderInlineMarkdown(hMatch[2])}</${tag}>`);
        continue;
      }
      const ulMatch = trimmed.match(/^[-*\u2022]\s+(.+)$/);
      if (ulMatch) {
        flushPara();
        if (inOl) { htmlChunks.push("</ol>"); inOl = false; }
        if (!inUl) { htmlChunks.push("<ul>"); inUl = true; }
        htmlChunks.push(`<li>${renderInlineMarkdown(ulMatch[1])}</li>`);
        continue;
      }
      const olMatch = trimmed.match(/^\d+\.\s+(.+)$/);
      if (olMatch) {
        flushPara();
        if (inUl) { htmlChunks.push("</ul>"); inUl = false; }
        if (!inOl) { htmlChunks.push("<ol>"); inOl = true; }
        htmlChunks.push(`<li>${renderInlineMarkdown(olMatch[1])}</li>`);
        continue;
      }
      closeLists();
      paraLines.push(ln);
    }
    flushPara();
    closeLists();
  }
  return htmlChunks.join("");
}

function renderAiToolChips(toolCalls) {
  if (!Array.isArray(toolCalls) || !toolCalls.length) return "";
  const chips = toolCalls
    .map((tc) => {
      const ok = tc.ok !== false;
      const argsStr = JSON.stringify(tc.arguments || {}, null, 2);
      const preview = tc.result_preview || tc.summary || "";
      return `
        <details class="ai-tool-chip ${ok ? "ok" : "err"}">
          <summary>
            <span class="ai-tool-icon">${ok ? "&#10003;" : "&#10005;"}</span>
            <span class="ai-tool-name">${esc(tc.name || "tool")}</span>
            ${tc.summary ? `<span class="ai-tool-sum">${esc(tc.summary)}</span>` : ""}
          </summary>
          <div class="ai-tool-detail"><strong>Arguments:</strong>\n${esc(argsStr)}${preview ? `\n\n<strong>Result:</strong>\n${esc(preview)}` : ""}</div>
        </details>`;
    })
    .join("");
  return `<div class="ai-tools-wrap">${chips}</div>`;
}

function renderAiMessages() {
  const box = document.getElementById("ai-messages");
  if (!box) return;
  const msgs = state.aiState.messages || [];
  const sending = !!state.aiState.sending;

  if (!msgs.length && !sending) {
    box.innerHTML = `
      <div class="ai-empty">
        <div class="ai-empty-icon">${ICON_MAP.sparkles}</div>
        <h3>${esc(t("ai.empty_title"))}</h3>
        <p>${esc(t("ai.empty_desc"))}</p>
        <div class="ai-starter-grid">
          ${AI_STARTER_PROMPTS.map(
            (p) => `<button type="button" class="ai-starter-chip" data-ai-prompt="${esc(p)}">${esc(p)}</button>`
          ).join("")}
        </div>
      </div>`;
    box.querySelectorAll(".ai-starter-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        const prompt = btn.dataset.aiPrompt || "";
        if (prompt) sendAiMessage(prompt);
      });
    });
    return;
  }

  const items = msgs.map((m) => {
    const role = m.role === "user" ? "user" : "assistant";
    const ts = m.timestamp ? new Date(m.timestamp * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
    if (role === "user") {
      return `
        <div class="ai-msg user">
          <div class="ai-msg-meta">${esc(t("ai.you"))}${ts ? ` &bull; <span class="ltr-val">${esc(ts)}</span>` : ""}</div>
          <div class="ai-bubble">${esc(m.content)}</div>
        </div>`;
    }
    return `
      <div class="ai-msg assistant">
        <div class="ai-msg-meta">${esc(t("ai.modbox_ai"))}${ts ? ` &bull; <span class="ltr-val">${esc(ts)}</span>` : ""}</div>
        <div class="ai-bubble">
          ${renderAiToolChips(m.tool_calls)}
          <div class="ai-md">${renderSafeMarkdown(m.content)}</div>
        </div>
      </div>`;
  });

  if (sending) {
    if (state.aiState.pendingPrompt) {
      items.push(`
        <div class="ai-msg user">
          <div class="ai-msg-meta">${esc(t("ai.you"))} &bull; ${esc(t("ai.sending"))}</div>
          <div class="ai-bubble">${esc(state.aiState.pendingPrompt)}</div>
        </div>`);
    }
    items.push(`
      <div class="ai-msg assistant">
        <div class="ai-msg-meta">${esc(t("ai.modbox_ai"))}</div>
        <div class="ai-bubble">
          <div class="ai-thinking">
            <span class="ai-dots"><span></span><span></span><span></span></span>
            <span>${esc(t("ai.thinking"))}</span>
          </div>
        </div>
      </div>`);
  }

  box.innerHTML = items.join("");
  box.scrollTop = box.scrollHeight;
}

function syncAiConfigPanel() {
  const cfg = state.aiState.config || {};
  const configured = !!state.aiState.configured;
  const statusPill = document.getElementById("ai-status-pill");
  if (statusPill) {
    statusPill.textContent = configured ? t("ai.configured") : t("ai.endpoint_needed");
    statusPill.className = "pill " + (configured ? "ok" : "accent");
  }
  const modelPill = document.getElementById("ai-model-pill");
  if (modelPill) {
    const modelStr = String(cfg.model || "").trim();
    modelPill.textContent = modelStr;
    modelPill.classList.toggle("hidden", !modelStr);
  }
  const card = document.getElementById("ai-config-card");
  if (card) card.classList.toggle("hidden", !state.aiState.configOpen);
  const toggleBtn = document.getElementById("btn-ai-toggle-config");
  if (toggleBtn) toggleBtn.classList.toggle("primary", !!state.aiState.configOpen);

  const setVal = (id, val) => {
    const el = document.getElementById(id);
    if (el && document.activeElement !== el) el.value = val ?? "";
  };
  setVal("ai-format", cfg.api_format || "openai");
  setVal("ai-endpoint", cfg.endpoint_url || "");
  setVal("ai-api-key", cfg.api_key || "");
  setVal("ai-model", cfg.model || "");
  setVal("ai-temp", cfg.temperature ?? 0.3);
  setVal("ai-max-tokens", cfg.max_tokens ?? 2048);
  setVal("ai-timeout", cfg.timeout_sec ?? 90);
  const hdrObj = cfg.custom_headers && typeof cfg.custom_headers === "object" ? cfg.custom_headers : {};
  setVal("ai-headers", Object.keys(hdrObj).length ? JSON.stringify(hdrObj, null, 2) : "");
  setVal("ai-system-prompt", cfg.system_prompt || "");
}

function collectAiConfigPatch() {
  return {
    api_format: document.getElementById("ai-format").value,
    endpoint_url: document.getElementById("ai-endpoint").value.trim(),
    api_key: document.getElementById("ai-api-key").value.trim(),
    model: document.getElementById("ai-model").value.trim(),
    temperature: Number(document.getElementById("ai-temp").value || 0.3),
    max_tokens: Number(document.getElementById("ai-max-tokens").value || 2048),
    timeout_sec: Number(document.getElementById("ai-timeout").value || 90),
    custom_headers: document.getElementById("ai-headers").value.trim() || "{}",
    system_prompt: document.getElementById("ai-system-prompt").value,
  };
}

function populateAiFetchedModels(models) {
  state.aiState.fetchedModels = Array.isArray(models) ? models : [];
  const dl = document.getElementById("ai-models-datalist");
  if (dl) {
    dl.innerHTML = state.aiState.fetchedModels.map((m) => `<option value="${esc(m)}"></option>`).join("");
  }
  const wrap = document.getElementById("ai-model-picker-wrap");
  const sel = document.getElementById("ai-model-picker");
  if (wrap && sel) {
    if (state.aiState.fetchedModels.length) {
      const curModel = (document.getElementById("ai-model").value || "").trim();
      sel.innerHTML =
        `<option value="">-- (${state.aiState.fetchedModels.length}) --</option>` +
        state.aiState.fetchedModels
          .map((m) => `<option value="${esc(m)}" ${m === curModel ? "selected" : ""}>${esc(m)}</option>`)
          .join("");
      wrap.classList.remove("hidden");
    } else {
      wrap.classList.add("hidden");
    }
  }
}

async function refreshAi() {
  if (!isModuleLoaded("ai_assistant") || state.standalone) return;
  const res = await callMod("ai_get_state");
  if (!res || !res.ok) return;
  state.aiState.config = res.config || {};
  state.aiState.messages = res.messages || [];
  state.aiState.configured = !!res.configured;
  state.aiState.status_text = res.status_text || (res.configured ? t("ai.configured") : t("ai.endpoint_needed"));
  if (!state.aiState.initialized) {
    state.aiState.initialized = true;
    state.aiState.configOpen = !state.aiState.configured;
  }
  syncAiConfigPanel();
  renderAiMessages();
}

async function refreshAllAfterAiMutation() {
  if (state.standalone || !api()?.bootstrap) return;
  try {
    const boot = await api().bootstrap();
    if (boot) {
      state.modules = boot.modules || state.modules;
      state.settings = boot.settings || state.settings;
      state.status = boot.status || state.status;
      state.profilesData = boot.profiles_data || state.profilesData;
      state.lastProfilesSig = null;
      state.lastPillsSig = null;
      const theme = (state.settings.ui && state.settings.ui.theme) || "obsidian-gold";
      document.body.dataset.theme = theme;
      renderSidebar();
      renderDashboard();
      populateSplitTargetSelects();
    }
    if (isModuleLoaded("split_tunnel")) await refreshSplit();
    if (isModuleLoaded("configs")) await refreshConfigs();
    if (isModuleLoaded("bandwidth_limiter")) await refreshLimiter();
    if (isModuleLoaded("lan_proxy")) await refreshLan();
    if (isModuleLoaded("kill_switch")) await refreshKillSwitch();
    if (isLogsViewVisible()) await refreshLogs(true);
  } catch (_) {}
}

async function sendAiMessage(overrideText = null) {
  if (state.aiState.sending) return;
  const input = document.getElementById("ai-input");
  const text = String(overrideText !== null ? overrideText : (input ? input.value : "")).trim();
  if (!text) return;

  if (!state.aiState.configured) {
    state.aiState.configOpen = true;
    syncAiConfigPanel();
    toast(t("ai.endpoint_needed"), true);
    return;
  }

  if (overrideText === null && input) input.value = "";
  state.aiState.sending = true;
  state.aiState.pendingPrompt = text;
  const sendBtn = document.getElementById("btn-ai-send");
  if (sendBtn) {
    sendBtn.disabled = true;
    sendBtn.textContent = t("common.working");
  }
  if (input) input.disabled = true;
  renderAiMessages();

  try {
    const res = await callMod("ai_send_message", [text]);
    if (res && Array.isArray(res.messages)) {
      state.aiState.messages = res.messages;
    }
    if (!res || !res.ok) {
      toast((res && res.error) || "AI request failed.", true);
      if (input && overrideText === null && !input.value) input.value = text;
    } else if (res.mutated) {
      toast(t("toast.engine_saved"));
      await refreshAllAfterAiMutation();
    }
  } catch (err) {
    toast(err?.message || String(err), true);
  } finally {
    state.aiState.sending = false;
    state.aiState.pendingPrompt = "";
    if (sendBtn) {
      sendBtn.disabled = false;
      sendBtn.textContent = t("common.send");
    }
    if (input) {
      input.disabled = false;
      input.focus();
    }
    renderAiMessages();
  }
}

/* ---------------- Settings ---------------- */

async function refreshSettings() {
  renderSettingsSubTabs();
  syncLanguageControls();
  setTextIfChanged("about-app-ver", `v${state.appVersion || APP_VERSION}`);
  setTextIfChanged("about-core-ver", state.coreVersion || "sing-box");

  const theme = (state.settings && state.settings.ui && state.settings.ui.theme) || "obsidian-gold";
  document.body.dataset.theme = theme;
  document.querySelectorAll("#theme-grid .mode-card").forEach((c) => {
    c.classList.toggle("active", c.dataset.themePick === theme);
  });

  if (state.standalone || !api()) return;

  if (typeof api().list_modules === "function") {
    state.modules = await api().list_modules();
  }
  if (typeof api().get_settings === "function") {
    state.settings = await api().get_settings();
  }
  renderSidebar();
  renderSettingsSubTabs();

  const e = (state.settings && state.settings.engine) || {};
  document.getElementById("eng-tun-enabled").checked = !!e.tun_enabled;
  document.getElementById("eng-block-quic").checked = e.block_quic_udp443 !== false;
  document.getElementById("eng-block-ipv6").checked = e.block_ipv6 !== false;
  const leakGuardEl = document.getElementById("eng-clean-leak-guard");
  if (leakGuardEl) leakGuardEl.checked = e.clean_leak_guard !== false;
  document.getElementById("eng-strict-route").checked = e.tun_strict_route !== false;
  document.getElementById("eng-einat").checked = !!e.tun_endpoint_independent_nat;
  document.getElementById("eng-bypass-lan").checked = e.bypass_lan !== false;
  const insecEl = document.getElementById("eng-allow-insecure-tls");
  if (insecEl) insecEl.checked = e.allow_insecure_tls !== false;
  const sniffEl = document.getElementById("eng-protocol-sniffer");
  if (sniffEl) sniffEl.checked = e.protocol_sniffer !== false;
  const sniffOvEl = document.getElementById("eng-sniff-override");
  if (sniffOvEl) sniffOvEl.checked = !!e.sniff_override_destination;
  document.getElementById("eng-stack").value = e.tun_stack || "mixed";
  document.getElementById("eng-mtu").value = e.tun_mtu || 1400;
  document.getElementById("eng-dns-strategy").value = e.dns_strategy || "ipv4_only";
  document.getElementById("eng-log-level").value = e.log_level || "info";
  document.getElementById("eng-remote-dns").value = e.remote_dns || "https://1.1.1.1/dns-query";
  document.getElementById("eng-direct-dns").value = e.direct_dns || "https://1.1.1.1/dns-query";
  document.getElementById("eng-tun-name").value = e.tun_interface_name || "ModBoxVPN";
  document.getElementById("eng-tun-addr").value = e.tun_address || "172.19.0.1/30";
  document.getElementById("eng-mixed-port").value = e.mixed_port || 12081;
  document.getElementById("eng-clash-port").value = e.clash_api_port || 19090;
  const utlsEl = document.getElementById("eng-utls-override");
  if (utlsEl) utlsEl.value = e.utls_fingerprint_override || "";
  document.getElementById("eng-core-path").value = e.core_path || "";

  if (isModuleLoaded("windows_integration")) {
    const w = await callMod("win_get_settings");
    if (w && w.ok !== false) {
      document.getElementById("win-autostart").checked = !!w.auto_start;
      document.getElementById("win-start-min").checked = !!w.start_minimized;
      document.getElementById("win-autoconnect").checked = !!w.auto_connect;
      document.getElementById("win-min-tray").checked = !!w.minimize_to_tray;
      document.getElementById("win-prevent-sleep").checked = !!w.prevent_sleep;
      const smhnrEl = document.getElementById("win-disable-smhnr");
      if (smhnrEl) smhnrEl.checked = w.disable_smart_name_resolution !== false;
      const smhnrDesc = document.getElementById("win-smhnr-desc");
      if (smhnrDesc) {
        smhnrDesc.textContent = w.smart_dns_policy_active ? t("win.smhnr_desc_on") : t("win.smhnr_desc_off");
      }
      const nextAdmin = w.is_admin !== undefined ? !!w.is_admin : state.isAdmin;
      const nextHelper = w.helper_service_available !== undefined ? !!w.helper_service_available : state.helperAvailable;
      const nextPortable = w.portable_mode !== undefined ? !!w.portable_mode : state.portableMode;
      if (nextAdmin !== state.isAdmin || nextHelper !== state.helperAvailable || nextPortable !== state.portableMode) {
        state.isAdmin = nextAdmin;
        state.helperAvailable = nextHelper;
        state.portableMode = nextPortable;
        syncPrivilegeUi();
        updateAdminFooterText();
      }
    }
  }

  await refreshUpdater();
  if (isLogsViewVisible()) await refreshLogs(true);
}

async function refreshUpdater() {
  const body = document.getElementById("upd-body");
  const dis = document.getElementById("upd-disabled-msg");
  if (!body || !dis) return;
  if (!isModuleLoaded("updater") || state.standalone) {
    body.classList.add("hidden");
    dis.classList.remove("hidden");
    return;
  }
  body.classList.remove("hidden");
  dis.classList.add("hidden");
  const u = await callMod("updater_get_state");
  if (!u || u.ok === false) return;

  const s = u.settings || {};
  const sum = u.last_check_summary || {};
  const cSum = sum.core || {};
  const wSum = sum.wintun || {};
  const aSum = sum.app || {};

  const appVer = u.app_version || state.appVersion || APP_VERSION;
  setTextIfChanged("upd-app-ver", `v${appVer}`);
  setTextIfChanged("about-app-ver", `v${appVer}`);
  const appSubEl = document.getElementById("upd-app-sub");
  if (appSubEl) {
    appSubEl.textContent = aSum.error
      ? `${t("upd.check_err")}: ${aSum.error}`
      : aSum.latest
        ? aSum.update_available
          ? `${t("upd.available")}: v${aSum.latest}${aSum.notes ? " — " + aSum.notes : ""}`
          : `${t("upd.up_to_date")} (v${aSum.latest}) • ${t("settings.about.github")}`
        : t("upd.click_check");
  }

  setTextIfChanged("upd-core-ver", (u.core && u.core.version) || "--");
  const sidebarCore = document.getElementById("core-ver");
  if (sidebarCore && u.core && u.core.raw_version) {
    sidebarCore.textContent = u.core.raw_version;
    state.coreVersion = u.core.raw_version;
    setTextIfChanged("about-core-ver", u.core.raw_version);
  }
  setTextIfChanged(
    "upd-core-sub",
    cSum.error
      ? `${t("upd.check_err")}: ${cSum.error}`
      : cSum.latest
        ? cSum.update_available
          ? `${t("upd.available")}: ${cSum.latest}`
          : `${t("upd.up_to_date")} (${cSum.latest})`
        : t("upd.click_sagernet")
  );

  setTextIfChanged("upd-wintun-ver", (u.wintun && u.wintun.version) || "--");
  setTextIfChanged(
    "upd-wintun-sub",
    wSum.error
      ? `${t("upd.check_err")}: ${wSum.error}`
      : wSum.latest
        ? wSum.update_available
          ? `${t("upd.available")}: ${wSum.latest}`
          : `${t("upd.up_to_date")} (${wSum.latest})`
        : t("upd.official_wintun")
  );

  const rs = u.rulesets || { count: 0, files: [] };
  setTextIfChanged("upd-rs-count", `${rs.count} ${rs.count === 1 ? t("upd.file_label") : t("upd.files_label")}`);
  const rsTime = u.last_rulesets_updated_at ? new Date(u.last_rulesets_updated_at * 1000).toLocaleString() : t("common.never");
  setTextIfChanged(
    "upd-rs-sub",
    rs.files.length
      ? `${rs.files.slice(0, 2).join(", ")}${rs.files.length > 2 ? "..." : ""} • ${t("upd.refreshed")}: ${rsTime}`
      : t("upd.no_rs")
  );

  document.getElementById("upd-auto-check").checked = s.auto_check !== false;
  document.getElementById("upd-auto-core").checked = s.auto_update_core !== false;
  document.getElementById("upd-auto-wintun").checked = s.auto_update_wintun !== false;
  document.getElementById("upd-auto-rulesets").checked = s.auto_update_rulesets !== false;
  document.getElementById("upd-prerelease").checked = !!s.include_prerelease;
  document.getElementById("upd-interval").value = String(s.check_interval_hours || 24);
  const appUrlEl = document.getElementById("upd-app-url");
  if (appUrlEl) {
    const rawUrl = String(s.app_update_url || "").trim();
    appUrlEl.value = rawUrl.includes("elhadary.cfd") ? "" : rawUrl;
  }

  const lastStr = u.last_checked_at ? new Date(u.last_checked_at * 1000).toLocaleString() : t("common.never");
  setTextIfChanged("upd-last-check", `v${appVer} • ${t("upd.last_checked")}: ${lastStr}`);

  const appBtn = document.getElementById("btn-upd-app");
  if (appBtn) {
    appBtn.textContent = aSum && aSum.update_available ? `${t("upd.app_btn_avail")} v${aSum.latest}` : t("upd.app_btn");
  }
  renderUpdateBanner(aSum && aSum.update_available ? {
    app_update_available: true,
    app_update_latest: String(aSum.latest || "").replace(/^[vV]+/, ""),
    app_update_notes: aSum.notes || "",
  } : undefined);
}

function isNewerSemver(candidate, current) {
  const parse = (v) =>
    String(v || "")
      .trim()
      .replace(/^[vV]+/, "")
      .split("-")[0]
      .split(".")
      .map((n) => parseInt(n, 10) || 0);
  const a = parse(candidate);
  const b = parse(current);
  const len = Math.max(a.length, b.length, 3);
  for (let i = 0; i < len; i += 1) {
    const av = a[i] || 0;
    const bv = b[i] || 0;
    if (av !== bv) return av > bv;
  }
  return false;
}

function renderUpdateBanner(overrideUpd) {
  const banner = document.getElementById("update-banner");
  const textEl = document.getElementById("update-banner-text");
  if (!banner || !textEl) return;

  const upd = overrideUpd || (state.status && state.status.updater) || {};
  const latest = String(upd.app_update_latest || "").trim().replace(/^[vV]+/, "");
  const curVer = String(state.appVersion || APP_VERSION).trim().replace(/^[vV]+/, "");
  const show =
    !state.standalone &&
    upd.app_update_available === true &&
    !!latest &&
    isNewerSemver(latest, curVer) &&
    state.dismissedUpdateVersion !== latest;

  const lang = window.I18N ? window.I18N.effective : "en";
  const sig = `${show}|${latest}|${lang}`;
  if (sig === state.lastUpdateBannerSig) return;
  state.lastUpdateBannerSig = sig;

  banner.classList.toggle("hidden", !show);
  if (!show) return;

  const tmpl = t("upd.banner_title", "New update available: v{version}");
  textEl.textContent = tmpl.replace("{version}", latest);
}

/* ---------------- Quick Import / Clipboard ---------------- */

async function readClipboardTextSafely() {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
      const txt = await navigator.clipboard.readText();
      if (txt && txt.trim()) return txt.trim();
    }
  } catch (_) {}
  return "";
}

async function importTextAndSelect(text) {
  const clean = String(text || "").trim();
  if (!clean) {
    toast(t("toast.clipboard_empty"), true);
    return false;
  }
  const res = await callMod("configs_import_text", [clean]);
  if (!res || !res.ok) {
    toast((res && res.errors && res.errors[0]) || (res && res.error) || "Import failed", true);
    return false;
  }
  if (res.profiles && res.profiles.length && res.profiles[0].id) {
    await callMod("configs_select", [res.profiles[0].id]);
  }
  await refreshConfigs();
  toast(`${t("servers.import_submit")}: +${res.added}`);
  return true;
}

/* ---------------- Event Binding & Poll Loop ---------------- */

let eventsBound = false;

function bindEvents() {
  if (eventsBound) return;
  eventsBound = true;
  document.getElementById("btn-power")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      if (state.standalone || !api()) {
        toast(t("status.bridge_error"), true);
        return;
      }
      try {
        if (state.status && state.status.connected) {
          await api().disconnect();
          toast(t("toast.disconnected"));
        } else {
          state.localConnecting = true;
          state.lastHeroSig = null;
          renderDashboard();
          const selId = document.getElementById("dash-server-select").value || null;
          const res = await api().connect(selId);
          state.localConnecting = false;
          if (!res || !res.ok) toast((res && res.error) || t("toast.connect_failed"), true);
          else toast(t("toast.connected"));
        }
      } finally {
        state.localConnecting = false;
        state.lastHeroSig = null;
        await pollTick();
      }
    })
  );

  document.getElementById("dash-server-select")?.addEventListener("change", async (e) => {
    if (e.target.value && !state.standalone) {
      await callMod("configs_select", [e.target.value]);
      state.profilesData = await callMod("configs_list");
      state.lastProfilesSig = null;
      state.lastHeroSig = null;
      renderDashboard();
    }
  });

  // 1-Click Quick Import & Empty State Onboarding
  const openQuickImport = async (tryAutoPaste = false) => {
    const ta = document.getElementById("qi-textarea");
    if (ta) ta.value = "";
    openModal("modal-quick-import");
    if (tryAutoPaste && ta) {
      const clip = await readClipboardTextSafely();
      if (clip) {
        ta.value = clip;
        toast(t("toast.clipboard_pasted"));
      }
    }
  };
  document.getElementById("btn-dash-import")?.addEventListener("click", () => openQuickImport(false));
  document.getElementById("btn-empty-import")?.addEventListener("click", () => openQuickImport(false));
  document.getElementById("btn-empty-paste")?.addEventListener("click", () => openQuickImport(true));
  document.getElementById("btn-empty-file")?.addEventListener("click", () => {
    const inp = document.getElementById("wg-conf-file-input");
    if (inp) { inp.value = ""; inp.click(); }
  });
  document.getElementById("btn-qi-paste")?.addEventListener("click", async () => {
    const clip = await readClipboardTextSafely();
    const ta = document.getElementById("qi-textarea");
    if (clip && ta) {
      ta.value = clip;
      toast(t("toast.clipboard_pasted"));
    } else {
      if (ta) ta.focus();
      toast(t("toast.clipboard_empty"), true);
    }
  });
  document.getElementById("btn-qi-file")?.addEventListener("click", () => {
    closeModal("modal-quick-import");
    const inp = document.getElementById("wg-conf-file-input");
    if (inp) { inp.value = ""; inp.click(); }
  });
  document.getElementById("btn-qi-manual")?.addEventListener("click", () => {
    closeModal("modal-quick-import");
    resetServerForm();
    document.getElementById("modal-server-title").textContent = t("modal.server.add_title");
    document.getElementById("ms-tab-form").classList.remove("hidden");
    setManualMode("form", true);
    openModal("modal-server");
  });
  document.getElementById("btn-qi-submit")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const ta = document.getElementById("qi-textarea");
      const ok = await importTextAndSelect(ta ? ta.value : "");
      if (ok) {
        if (ta) ta.value = "";
        closeModal("modal-quick-import");
      }
    })
  );

  document.getElementById("dash-warp-health")?.addEventListener("click", (ev) => {
    if (ev.target.closest("#btn-dash-health-close")) {
      state.warpHealthSeq++;
      state.warpHealth = null;
      renderDashWarpHealth(null);
    }
  });

  document.getElementById("btn-dash-check-chain")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const btn = ev.currentTarget;
      const origText = btn.textContent;
      const seq = ++state.warpHealthSeq;
      btn.innerHTML = `<span class="btn-spinner"></span> ${esc(t("home.btn.checking"))}`;
      state.warpHealth = { loading: true, message: t("health.checking") };
      renderDashWarpHealth(state.warpHealth);
      try {
        const tasks = [callMod("configs_check_chain_health", [])];
        if (isModuleLoaded("ip_quality")) {
          tasks.push(callMod("ip_quality_check", []));
        }
        const settled = await Promise.allSettled(tasks);
        if (seq !== state.warpHealthSeq) return;
        const res = settled[0].status === "fulfilled" ? settled[0].value : null;
        const ipq = settled.length > 1 && settled[1].status === "fulfilled" ? settled[1].value : null;
        if (!res || !res.ok) {
          if (ipq && ipq.ok) {
            state.warpHealth = {
              ok: true,
              is_clean: ipq.risk_level !== "high",
              exit_ip: ipq.ip || "",
              country: ipq.country || "",
              country_code: ipq.country_code || "",
              asn: `${ipq.asn || ""} ${ipq.org || ""}`.trim(),
              hosting: ipq.ip_type === "datacenter",
              ip_quality: ipq,
            };
            renderDashWarpHealth(state.warpHealth);
            return toast(`${t("health.exit_ipv4")}: ${ipq.ip || ""} • Risk ${ipq.risk_score ?? "?"}/100`);
          }
          const err = (res && (res.error || res.summary)) || t("health.failed");
          state.warpHealth = { ok: false, error: err };
          renderDashWarpHealth(state.warpHealth);
          return toast(err, true);
        }
        if (ipq && ipq.ok) {
          res.ip_quality = ipq;
        }
        state.warpHealth = res;
        renderDashWarpHealth(state.warpHealth);
        toast(res.summary || `${t("health.exit_ipv4")}: ${res.exit_ip || ""}`, res.is_clean === false);
      } finally {
        btn.textContent = origText;
      }
    })
  );

  document.getElementById("btn-dash-reconnect")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      if (state.standalone || !api()) return;
      state.localConnecting = true;
      state.lastHeroSig = null;
      renderDashboard();
      try {
        const res = await api().reconnect();
        if (!res || !res.ok) toast((res && res.error) || t("toast.reconnect_failed"), true);
        else toast(t("toast.reconnected"));
      } finally {
        state.localConnecting = false;
        state.lastHeroSig = null;
        await pollTick();
      }
    })
  );

  const handleInstallHelper = async () => {
    if (!isModuleLoaded("windows_integration")) return;
    const res = await callMod("win_install_helper_service");
    if (res && res.ok) {
      state.helperAvailable = res.helper_service_available !== undefined ? !!res.helper_service_available : true;
      syncPrivilegeUi();
      updateAdminFooterText();
      toast(res.message || t("admin.helper_installed"));
      await pollTick();
    } else {
      toast((res && res.error) || t("admin.helper_install_failed"), true);
    }
  };
  document.getElementById("btn-install-helper")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, handleInstallHelper, 20000)
  );
  document.getElementById("btn-win-install-helper")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, handleInstallHelper, 20000)
  );

  document.getElementById("btn-relaunch-admin")?.addEventListener("click", async () => {
    if (isModuleLoaded("windows_integration")) {
      const r = await callMod("win_relaunch_admin");
      if (!r.ok) toast(r.error, true);
    }
  });
  document.getElementById("btn-win-relaunch")?.addEventListener("click", async () => {
    if (isModuleLoaded("windows_integration")) {
      const r = await callMod("win_relaunch_admin");
      if (!r.ok) toast(r.error, true);
      else if (r.message) toast(r.message);
    }
  });

  // Configs tab
  document.getElementById("btn-import-clear")?.addEventListener("click", () => {
    document.getElementById("import-textarea").value = "";
  });
  const wgFileInput = document.getElementById("wg-conf-file-input");
  document.getElementById("btn-import-wg-conf")?.addEventListener("click", () => {
    if (wgFileInput) { wgFileInput.value = ""; wgFileInput.click(); }
  });
  wgFileInput?.addEventListener("change", async () => {
    const file = wgFileInput.files && wgFileInput.files[0];
    if (!file) return;
    try {
      const confText = await file.text();
      const baseName = String(file.name || "").replace(/\.(conf|txt)$/i, "").trim();
      const res = await callMod("configs_import_wg_conf", [confText, baseName, false]);
      if (!res || !res.ok) return toast((res && res.error) || "WireGuard .conf import failed.", true);
      if (res.data) state.profilesData = res.data;
      if (api()?.get_settings) state.settings = await api().get_settings();
      await refreshConfigs();
      toast(`${res.profile?.name || baseName}`);
    } catch (err) {
      toast(err?.message || String(err), true);
    }
  });

  document.getElementById("btn-import-submit")?.addEventListener("click", async () => {
    const text = document.getElementById("import-textarea").value;
    const ok = await importTextAndSelect(text);
    if (ok) document.getElementById("import-textarea").value = "";
  });

  document.getElementById("btn-add-sub")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const name = document.getElementById("sub-name").value;
      const url = document.getElementById("sub-url").value;
      toast(t("toast.sub_syncing"));
      const res = await callMod("configs_add_subscription", [name, url]);
      if (!res.ok) return toast(res.error, true);
      document.getElementById("sub-name").value = "";
      document.getElementById("sub-url").value = "";
      toast(`+${res.added}`);
      await refreshConfigs();
    })
  );

  document.getElementById("btn-ping-all")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      toast(t("toast.pinging_all"));
      await callMod("configs_ping_all");
      await refreshConfigs();
      toast(t("toast.ping_complete"));
    })
  );

  document.getElementById("btn-open-manual")?.addEventListener("click", () => {
    resetServerForm();
    document.getElementById("modal-server-title").textContent = t("modal.server.add_title");
    document.getElementById("ms-tab-form").classList.remove("hidden");
    setManualMode("form", true);
    openModal("modal-server");
  });
  document.getElementById("ms-tab-form")?.addEventListener("click", () => setManualMode("form"));
  document.getElementById("ms-tab-json")?.addEventListener("click", () => setManualMode("json"));
  document.getElementById("btn-ms-gen-uuid")?.addEventListener("click", () => {
    document.getElementById("ms-uuid").value = generateRandomUuid();
  });
  ["ms-proto", "ms-network", "ms-security", "ms-fp", "ms-mux-enabled", "ms-ssh-proxy-mode", "ms-ssh-proxy-tls"].forEach((elId) => {
    const el = document.getElementById(elId);
    if (el) el.addEventListener("change", () => {
      if (elId === "ms-proto") {
        const portEl = document.getElementById("ms-port");
        const pVal = Number(portEl.value || 0);
        if (el.value === "ssh" && (pVal === 443 || pVal === 51820 || !pVal)) portEl.value = "22";
        else if (el.value === "wireguard" && (pVal === 443 || pVal === 22 || !pVal)) portEl.value = "51820";
        else if (el.value !== "ssh" && el.value !== "wireguard" && (pVal === 22 || pVal === 51820 || !pVal)) portEl.value = "443";
      }
      if (elId === "ms-ssh-proxy-mode") {
        const pPort = document.getElementById("ms-ssh-proxy-port");
        if (el.value === "socks") pPort.value = "1080";
        else if (el.value === "http") pPort.value = document.getElementById("ms-ssh-proxy-tls").checked ? "443" : "8080";
        else if (el.value === "payload") pPort.value = document.getElementById("ms-ssh-proxy-tls").checked ? "443" : "80";
      }
      if (elId === "ms-ssh-proxy-tls") {
        const pPort = document.getElementById("ms-ssh-proxy-port");
        const curPort = Number(pPort.value || 0);
        if (el.checked && (curPort === 80 || curPort === 8080 || !curPort)) pPort.value = "443";
        else if (!el.checked && curPort === 443) pPort.value = document.getElementById("ms-ssh-proxy-mode").value === "payload" ? "80" : "8080";
      }
      syncServerEditorVisibility();
    });
  });

  document.getElementById("ms-ssh-proxy-daily-mb")?.addEventListener("input", () => {
    const mbEl = document.getElementById("ms-ssh-proxy-daily-mb");
    const strictEl = document.getElementById("ms-ssh-proxy-strict-quota");
    if (!mbEl || !strictEl) return;
    const cur = Number(mbEl.value || 0);
    const prev = Number(state.sshDailyMbPrev || 0);
    if (Number.isFinite(cur) && cur > 0 && prev <= 0) {
      strictEl.checked = true;
    } else if (!Number.isFinite(cur) || cur <= 0) {
      strictEl.checked = false;
    }
    state.sshDailyMbPrev = Number.isFinite(cur) && cur > 0 ? cur : 0;
  });

  document.querySelectorAll("[data-ssh-payload-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.sshPayloadPreset;
      const ta = document.getElementById("ms-ssh-payload");
      if (kind === "ws") ta.value = "GET / HTTP/1.1[crlf]Host: [sni][crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]";
      else if (kind === "connect") ta.value = "CONNECT [host_port] [protocol][crlf]Host: [sni][crlf]Connection: Keep-Alive[crlf][crlf]";
      else if (kind === "split") ta.value = "GET / [protocol][crlf]Host: [sni][crlf][crlf][delay_split]CONNECT [host_port] [protocol][crlf][crlf]";
      else ta.value = "";
    });
  });

  const saveServerFromModal = async (reconnectAfter) => {
    const id = document.getElementById("ms-id").value || null;
    let payload;
    if (state.manualMode === "json") {
      payload = {
        id,
        name: document.getElementById("ms-json-name").value,
        raw_json: document.getElementById("ms-json-body").value,
      };
    } else {
      const formPayload = collectServerFormPayload(id);
      const valErr = validateServerFormPayload(formPayload);
      if (valErr) return toast(valErr, true);
      const outbound = buildOutboundPreviewFromForm();
      payload = { id, name: formPayload.name, raw_json: JSON.stringify(outbound) };
    }
    const res = await callMod("configs_save_manual", [payload]);
    if (!res.ok) return toast(res.error, true);
    closeModal("modal-server");
    await refreshConfigs();
    if (reconnectAfter && api()) {
      const fresh = await api().get_status();
      if (fresh) state.status = fresh;
      const savedId = res.profile && res.profile.id;
      if (savedId) {
        await callMod("configs_select", [savedId]);
        await refreshConfigs();
      }
      if (fresh && fresh.connected) {
        const r = await api().reconnect();
        if (!r.ok) toast(r.error || t("toast.reconnect_failed"), true);
        else toast(t("toast.reconnected"));
        await pollTick();
      } else {
        toast(t("toast.server_saved"));
      }
    } else {
      toast(t("toast.server_saved"));
    }
  };
  document.getElementById("btn-ms-save")?.addEventListener("click", () => saveServerFromModal(false));
  document.getElementById("btn-ms-save-reconnect")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, () => saveServerFromModal(true))
  );

  // Split Tunneling
  document.querySelectorAll(".mode-card[data-split-mode]").forEach((card) => {
    card.addEventListener("click", async () => {
      await callMod("split_set_mode", [card.dataset.splitMode]);
      await refreshSplit();
      toast(card.dataset.splitMode);
    });
  });
  document.getElementById("web-action")?.addEventListener("change", () => populateSplitTargetSelects());
  document.getElementById("app-action")?.addEventListener("change", () => populateSplitTargetSelects());

  document.getElementById("btn-add-web")?.addEventListener("click", async () => {
    const val = document.getElementById("web-input").value;
    const mt = document.getElementById("web-match-type").value;
    const act = document.getElementById("web-action").value;
    const targetId = act === "profile" ? (document.getElementById("web-target-profile")?.value || "") : "";
    if (act === "profile" && !targetId) return toast(t("split.no_saved_cfgs"), true);
    const res = await callMod("split_add_website", [val, mt, act, "", targetId]);
    if (!res.ok) return toast(res.error, true);
    document.getElementById("web-input").value = "";
    await refreshSplit();
    toast(`+${res.added}`);
  });

  document.getElementById("btn-add-app")?.addEventListener("click", async () => {
    const exe = document.getElementById("app-exe-input").value;
    const act = document.getElementById("app-action").value;
    const targetId = act === "profile" ? (document.getElementById("app-target-profile")?.value || "") : "";
    if (act === "profile" && !targetId) return toast(t("split.no_saved_cfgs"), true);
    const res = await callMod("split_add_app", [exe, "", act, targetId]);
    if (!res.ok) return toast(res.error, true);
    document.getElementById("app-exe-input").value = "";
    await refreshSplit();
    toast(t("toast.server_saved"));
  });

  document.getElementById("btn-pick-running-split")?.addEventListener("click", () => openProcessPicker("split"));
  document.getElementById("btn-pick-running-limiter")?.addEventListener("click", () => openProcessPicker("limiter"));
  document.getElementById("proc-search")?.addEventListener("input", (e) => renderProcList(e.target.value));

  document.getElementById("btn-split-apply")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const pendingWeb = (document.getElementById("web-input").value || "").trim();
      if (pendingWeb) {
        const mt = document.getElementById("web-match-type").value;
        const act = document.getElementById("web-action").value;
        const targetId = act === "profile" ? (document.getElementById("web-target-profile")?.value || "") : "";
        if (act === "profile" && !targetId) return toast(t("split.no_saved_cfgs"), true);
        const wres = await callMod("split_add_website", [pendingWeb, mt, act, "", targetId]);
        if (!wres.ok) return toast(wres.error || "Invalid rule", true);
        document.getElementById("web-input").value = "";
      }
      const pendingApp = (document.getElementById("app-exe-input").value || "").trim();
      if (pendingApp) {
        const act = document.getElementById("app-action").value;
        const targetId = act === "profile" ? (document.getElementById("app-target-profile")?.value || "") : "";
        if (act === "profile" && !targetId) return toast(t("split.no_saved_cfgs"), true);
        const ares = await callMod("split_add_app", [pendingApp, "", act, targetId]);
        if (!ares.ok) return toast(ares.error || "Invalid rule", true);
        document.getElementById("app-exe-input").value = "";
      }
      if (pendingWeb || pendingApp) await refreshSplit();

      if (!api()) return;
      const fresh = await api().get_status();
      if (fresh) state.status = fresh;
      if (fresh && fresh.connected) {
        const res = await api().reconnect();
        toast(res.ok ? t("toast.reconnected") : (res.error || t("toast.reconnect_failed")), !res.ok);
        await pollTick();
      } else {
        toast(t("toast.server_saved"));
      }
    })
  );

  // Tools sub-tabs
  document.querySelectorAll("#tools-subtabs [data-tool-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchToolTab(btn.dataset.toolTab));
  });

  // Traffic & Quota
  document.getElementById("btn-save-quota")?.addEventListener("click", async () => {
    const res = await callMod("stats_set_quota", [
      document.getElementById("quota-enabled").checked,
      Number(document.getElementById("quota-gb").value || 50),
      document.getElementById("quota-auto").checked,
    ]);
    if (res.ok) toast(t("toast.engine_saved"));
    state.lastTrafficSig = null;
    await refreshTraffic();
  });
  document.getElementById("btn-reset-stats")?.addEventListener("click", async () => {
    await callMod("stats_reset");
    state.lastTrafficSig = null;
    await refreshTraffic();
  });
  document.getElementById("btn-close-all-conns")?.addEventListener("click", async () => {
    await callMod("stats_close_connection", [""]);
    state.lastTrafficSig = null;
    await refreshTraffic();
  });

  // Bandwidth Limiter
  document.getElementById("lim-enabled")?.addEventListener("change", async (e) => {
    const res = await callMod("limiter_set_enabled", [e.target.checked]);
    state.lastLimiterSig = null;
    await refreshLimiter();
    if (res && res.reconnect_required) toast(t("toast.engine_saved_reconn"));
  });
  const saveGlobalCap = async () => {
    const en = document.getElementById("lim-global-enabled").checked;
    const down = Number(document.getElementById("lim-global-down").value || 25);
    const upRaw = document.getElementById("lim-global-up").value;
    const up = upRaw === "" ? down : Number(upRaw);
    const unit = document.getElementById("lim-global-unit").value;
    const res = await callMod("limiter_set_global", [en, down, up, unit]);
    if (!res.ok) return toast(res.error || "Failed", true);
    state.lastLimiterSig = null;
    await refreshLimiter();
    toast(res.reconnect_required ? t("toast.engine_saved_reconn") : t("toast.engine_saved"));
  };
  document.getElementById("btn-lim-global-save")?.addEventListener("click", saveGlobalCap);
  document.getElementById("lim-global-enabled")?.addEventListener("change", saveGlobalCap);
  document.querySelectorAll("[data-lim-global-preset]").forEach((b) => {
    b.addEventListener("click", () => {
      document.getElementById("lim-global-down").value = b.dataset.limGlobalPreset;
      document.getElementById("lim-global-up").value = b.dataset.limGlobalPreset;
      document.getElementById("lim-global-unit").value = "Mbps";
      document.getElementById("lim-global-enabled").checked = true;
    });
  });
  document.getElementById("btn-lim-add")?.addEventListener("click", async () => {
    const res = await callMod("limiter_add_rule", [
      document.getElementById("lim-exe").value,
      Number(document.getElementById("lim-rate").value || 5),
      document.getElementById("lim-unit").value,
    ]);
    if (!res.ok) return toast(res.error, true);
    document.getElementById("lim-exe").value = "";
    state.lastLimiterSig = null;
    await refreshLimiter();
    toast(t("toast.engine_saved"));
  });
  document.querySelectorAll("[data-lim-preset]").forEach((b) => {
    b.addEventListener("click", () => {
      document.getElementById("lim-rate").value = b.dataset.limPreset;
      document.getElementById("lim-unit").value = "Mbps";
    });
  });
  document.getElementById("btn-limiter-apply")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      if (!api()) return;
      const fresh = await api().get_status();
      if (fresh) state.status = fresh;
      if (fresh && fresh.connected) {
        const res = await api().reconnect();
        toast(res.ok ? t("toast.reconnected") : (res.error || t("toast.reconnect_failed")), !res.ok);
        state.lastLimiterSig = null;
        await refreshLimiter();
        await pollTick();
      } else {
        toast(t("toast.engine_saved"));
      }
    })
  );

  // LAN Proxy
  document.getElementById("btn-lan-save")?.addEventListener("click", async () => {
    const res = await callMod("lan_set", [
      document.getElementById("lan-enabled").checked,
      Number(document.getElementById("lan-port").value || 2080),
    ]);
    toast(res.ok ? t("toast.engine_saved") : res.error, !res.ok);
    state.lastLanSig = null;
    await refreshLan();
  });

  // Kill Switch
  const saveKs = async () => {
    const res = await callMod("killswitch_set", [
      document.getElementById("ks-enabled").checked,
      document.getElementById("ks-allow-lan").checked,
    ]);
    if (!res.ok) toast(res.message || res.error || "Kill Switch error", true);
    else toast(t("toast.engine_saved"));
    await refreshKillSwitch();
  };
  document.getElementById("ks-enabled")?.addEventListener("change", saveKs);
  document.getElementById("ks-allow-lan")?.addEventListener("change", saveKs);
  document.getElementById("btn-ks-test")?.addEventListener("click", async () => {
    const res = await callMod("killswitch_test");
    toast(res.message, !res.ok);
  });

  // Diagnostics & Logs (inside Settings)
  document.querySelectorAll("#log-filters .filter-pill").forEach((b) => {
    b.addEventListener("click", async () => {
      document.querySelectorAll("#log-filters .filter-pill").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      state.logCategory = b.dataset.logCat;
      await refreshLogs(true);
    });
  });
  let logSearchTimer = null;
  document.getElementById("log-search")?.addEventListener("input", () => {
    clearTimeout(logSearchTimer);
    logSearchTimer = setTimeout(() => refreshLogs(true), 180);
  });
  document.getElementById("btn-logs-clear")?.addEventListener("click", async () => {
    await callMod("logs_clear");
    document.getElementById("log-box").innerHTML = "";
    state.lastLogId = 0;
  });
  document.getElementById("btn-logs-export")?.addEventListener("click", async () => {
    const res = await callMod("logs_export");
    if (res.ok) toast(`${res.path}`);
  });

  // Settings sub-tabs & Language switcher
  document.querySelectorAll("#settings-subtabs [data-set-tab]").forEach((b) => {
    b.addEventListener("click", () => switchSettingsTab(b.dataset.setTab));
  });

  document.querySelectorAll("#lang-selector [data-lang-pick]").forEach((btn) => {
    btn.addEventListener("click", () => applyLanguage(btn.dataset.langPick));
  });

  document.getElementById("btn-engine-save")?.addEventListener("click", async () => {
    if (!api()) return;
    const patch = {
      tun_enabled: document.getElementById("eng-tun-enabled").checked,
      block_quic_udp443: document.getElementById("eng-block-quic").checked,
      block_ipv6: document.getElementById("eng-block-ipv6").checked,
      clean_leak_guard: !!document.getElementById("eng-clean-leak-guard")?.checked,
      tun_strict_route: !!document.getElementById("eng-strict-route")?.checked,
      tun_auto_route: true,
      tun_endpoint_independent_nat: document.getElementById("eng-einat").checked,
      bypass_lan: document.getElementById("eng-bypass-lan").checked,
      allow_insecure_tls: !!document.getElementById("eng-allow-insecure-tls")?.checked,
      protocol_sniffer: document.getElementById("eng-protocol-sniffer") ? document.getElementById("eng-protocol-sniffer").checked : true,
      sniff_override_destination: !!document.getElementById("eng-sniff-override")?.checked,
      tun_stack: document.getElementById("eng-stack").value,
      tun_mtu: Number(document.getElementById("eng-mtu").value || 1400),
      dns_strategy: document.getElementById("eng-dns-strategy").value,
      log_level: document.getElementById("eng-log-level").value,
      remote_dns: document.getElementById("eng-remote-dns").value.trim(),
      direct_dns: document.getElementById("eng-direct-dns").value.trim(),
      tun_interface_name: document.getElementById("eng-tun-name").value.trim() || "ModBoxVPN",
      tun_address: document.getElementById("eng-tun-addr").value.trim() || "172.19.0.1/30",
      mixed_port: Number(document.getElementById("eng-mixed-port").value || 12081),
      clash_api_port: Number(document.getElementById("eng-clash-port").value || 19090),
      utls_fingerprint_override: document.getElementById("eng-utls-override")?.value || "",
      core_path: document.getElementById("eng-core-path").value.trim(),
    };
    const res = await api().save_engine_settings(patch);
    state.settings = res.settings;
    state.lastPillsSig = null;
    toast(res.reconnect_required ? t("toast.engine_saved_reconn") : t("toast.engine_saved"));
    renderDashboard();
  });

  document.getElementById("btn-engine-reset")?.addEventListener("click", async () => {
    if (!api()) return;
    const res = await api().reset_engine_defaults();
    state.settings = res.settings;
    state.lastPillsSig = null;
    await refreshSettings();
    toast(t("toast.engine_reset"));
  });

  document.getElementById("btn-win-save")?.addEventListener("click", async () => {
    if (!isModuleLoaded("windows_integration")) return;
    const res = await callMod("win_save_settings", [{
      auto_start: document.getElementById("win-autostart").checked,
      start_minimized: document.getElementById("win-start-min").checked,
      auto_connect: document.getElementById("win-autoconnect").checked,
      minimize_to_tray: document.getElementById("win-min-tray").checked,
      prevent_sleep: document.getElementById("win-prevent-sleep").checked,
      disable_smart_name_resolution: document.getElementById("win-disable-smhnr").checked,
    }]);
    toast(res.ok ? (res.message || t("toast.engine_saved")) : res.error, !res.ok);
    if (res.ok) await refreshSettings();
  });

  document.getElementById("btn-quit-app")?.addEventListener("click", () => {
    if (api()?.quit_app) api().quit_app();
  });

  // Updates actions
  document.getElementById("btn-upd-check")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const res = await callMod("updater_check_now");
      toast(res.ok ? t("toast.ping_complete") : (res.error || "Check failed."), !res.ok);
      await refreshUpdater();
    })
  );
  document.getElementById("btn-upd-core")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const res = await callMod("updater_update_core", [false]);
      toast(res.message || res.error || "Done", !res.ok);
      await refreshUpdater();
      await pollTick();
    })
  );
  document.getElementById("btn-upd-wintun")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const res = await callMod("updater_update_wintun", [false]);
      toast(res.message || res.error || "Done", !res.ok);
      await refreshUpdater();
      await pollTick();
    })
  );
  document.getElementById("btn-upd-rulesets")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const res = await callMod("updater_update_rulesets");
      toast(res.message || res.error || "Done", !res.ok);
      await refreshUpdater();
    })
  );
  document.getElementById("btn-upd-all")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const res = await callMod("updater_update_all");
      toast(res.message || res.error || "Done", !res.ok);
      await refreshUpdater();
      await pollTick();
    })
  );
  document.getElementById("btn-upd-app")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const res = await callMod("updater_update_app", [false]);
      if (!res) return;
      toast(res.message || res.error || "Done", !res.ok);
      if (!res.restarting) await refreshUpdater();
    }, 180000)
  );
  document.getElementById("btn-banner-update-now")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const res = await callMod("updater_update_app", [false]);
      if (!res) return;
      toast(res.message || res.error || "Done", !res.ok);
      if (!res.restarting) await refreshUpdater();
    }, 180000)
  );
  document.getElementById("btn-banner-dismiss")?.addEventListener("click", () => {
    const latest = String((state.status && state.status.updater && state.status.updater.app_update_latest) || "")
      .trim()
      .replace(/^[vV]+/, "");
    if (latest) {
      state.dismissedUpdateVersion = latest;
    }
    state.lastUpdateBannerSig = null;
    renderUpdateBanner();
  });
  document.getElementById("btn-upd-save")?.addEventListener("click", async () => {
    const res = await callMod("updater_save_settings", [{
      auto_check: document.getElementById("upd-auto-check").checked,
      auto_update_core: document.getElementById("upd-auto-core").checked,
      auto_update_wintun: document.getElementById("upd-auto-wintun").checked,
      auto_update_rulesets: document.getElementById("upd-auto-rulesets").checked,
      include_prerelease: document.getElementById("upd-prerelease").checked,
      check_interval_hours: Number(document.getElementById("upd-interval").value || 24),
      app_update_url: (document.getElementById("upd-app-url")?.value || "").trim(),
    }]);
    toast(res.ok ? t("toast.engine_saved") : (res.error || "Save failed."), !res.ok);
    await refreshUpdater();
  });

  document.querySelectorAll("#theme-grid .mode-card").forEach((c) => {
    c.addEventListener("click", async () => {
      const theme = c.dataset.themePick;
      document.body.dataset.theme = theme;
      if (api()?.save_ui_settings) await api().save_ui_settings({ theme });
      document.querySelectorAll("#theme-grid .mode-card").forEach((x) => x.classList.toggle("active", x.dataset.themePick === theme));
      toast(t("toast.theme_changed"));
    });
  });

  // AI Assistant
  document.getElementById("btn-ai-toggle-config")?.addEventListener("click", () => {
    state.aiState.configOpen = !state.aiState.configOpen;
    syncAiConfigPanel();
  });
  document.getElementById("btn-ai-clear")?.addEventListener("click", async () => {
    const res = await callMod("ai_clear_history");
    if (res && res.ok) {
      state.aiState.messages = [];
      renderAiMessages();
    }
  });
  document.getElementById("btn-ai-key-vis")?.addEventListener("click", (ev) => {
    const inp = document.getElementById("ai-api-key");
    if (!inp) return;
    const showing = inp.type === "text";
    inp.type = showing ? "password" : "text";
    ev.currentTarget.textContent = showing ? t("common.show") : t("common.hide");
  });
  document.getElementById("ai-format")?.addEventListener("change", (ev) => {
    const def = AI_FORMAT_DEFAULTS[ev.target.value];
    if (!def) return;
    const epEl = document.getElementById("ai-endpoint");
    const modEl = document.getElementById("ai-model");
    const knownEndpoints = new Set(Object.values(AI_FORMAT_DEFAULTS).map((d) => d.endpoint));
    const knownModels = new Set(Object.values(AI_FORMAT_DEFAULTS).map((d) => d.model));
    if (epEl && (!epEl.value.trim() || knownEndpoints.has(epEl.value.trim()))) epEl.value = def.endpoint;
    if (modEl && (!modEl.value.trim() || knownModels.has(modEl.value.trim()))) modEl.value = def.model;
  });
  document.getElementById("ai-model-picker")?.addEventListener("change", (ev) => {
    if (ev.target.value) document.getElementById("ai-model").value = ev.target.value;
  });
  document.getElementById("btn-ai-save")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const res = await callMod("ai_save_config", [collectAiConfigPatch()]);
      if (!res || !res.ok) return toast((res && res.error) || "Save failed.", true);
      state.aiState.config = res.config;
      state.aiState.configured = !!res.configured;
      state.aiState.status_text = res.status_text || "";
      if (state.aiState.configured) state.aiState.configOpen = false;
      syncAiConfigPanel();
      toast(t("toast.engine_saved"));
    })
  );
  document.getElementById("btn-ai-fetch-models")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const saveRes = await callMod("ai_save_config", [collectAiConfigPatch()]);
      if (!saveRes || !saveRes.ok) return toast((saveRes && saveRes.error) || "Invalid settings.", true);
      state.aiState.config = saveRes.config;
      state.aiState.configured = !!saveRes.configured;
      syncAiConfigPanel();
      const res = await callMod("ai_fetch_models");
      if (!res || !res.ok) return toast((res && res.error) || "Fetch failed.", true);
      populateAiFetchedModels(res.models || []);
      toast(`${(res.models || []).length}`);
    })
  );
  document.getElementById("btn-ai-test")?.addEventListener("click", (ev) =>
    withBusy(ev.currentTarget, async () => {
      const statusEl = document.getElementById("ai-test-result");
      if (statusEl) statusEl.textContent = t("common.working");
      const saveRes = await callMod("ai_save_config", [collectAiConfigPatch()]);
      if (!saveRes || !saveRes.ok) {
        const msg = (saveRes && saveRes.error) || "Invalid settings.";
        if (statusEl) statusEl.textContent = msg;
        return toast(msg, true);
      }
      state.aiState.config = saveRes.config;
      state.aiState.configured = !!saveRes.configured;
      syncAiConfigPanel();
      const res = await callMod("ai_test_connection");
      if (res && res.ok) {
        if (Array.isArray(res.models) && res.models.length) populateAiFetchedModels(res.models);
        if (statusEl) statusEl.textContent = res.message || t("status.connected");
        toast(res.message || t("status.connected"));
      } else {
        const err = (res && res.error) || "Connection test failed.";
        if (statusEl) statusEl.textContent = err;
        toast(err, true);
      }
    })
  );
  document.getElementById("btn-ai-send")?.addEventListener("click", () => sendAiMessage());
  document.getElementById("ai-input")?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      sendAiMessage();
    }
  });

  // Pause polling immediately when window is hidden/minimized; resume cleanly on visibility
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      if (state.pollTimer) {
        clearTimeout(state.pollTimer);
        state.pollTimer = null;
      }
    } else if (!state.standalone) {
      void pollTick().then(() => startPolling());
    }
  });

  let resizeTimer = null;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      const connected = !!(state.status && state.status.connected);
      const hist = (state.status && Array.isArray(state.status.speed_history))
        ? state.status.speed_history
        : state.speedHistory;
      if (state.activeTab === "tab-dashboard") drawSpeedChart("dash-chart", hist, connected);
      if (state.activeTab === "tab-tools" && state.activeToolTab === "tool-traffic") {
        drawSpeedChart("traffic-chart", state.speedHistory, connected);
      }
    }, 120);
  });
}

async function pollTick() {
  if (state.standalone || document.hidden || !api() || state.polling) return;
  state.polling = true;
  try {
    state.status = await api().get_status();
    if (document.hidden) return;
    const st = state.status || {};
    const nextAdmin = st.is_admin !== undefined ? !!st.is_admin : state.isAdmin;
    const nextHelper = st.helper_service_available !== undefined ? !!st.helper_service_available : state.helperAvailable;
    const nextPortable = st.portable_mode !== undefined ? !!st.portable_mode : state.portableMode;
    if (nextAdmin !== state.isAdmin || nextHelper !== state.helperAvailable || nextPortable !== state.portableMode) {
      state.isAdmin = nextAdmin;
      state.helperAvailable = nextHelper;
      state.portableMode = nextPortable;
      syncPrivilegeUi();
      updateAdminFooterText();
    }
    renderUpdateBanner();

    if (state.activeTab === "tab-dashboard") {
      renderDashboard();
    } else {
      const connected = !!st.connected;
      const connecting = !connected && (!!state.localConnecting || !!st.connecting || st.state === "connecting");
      updateSidebarStatusDot(connected, connecting, !connected && !connecting && !!st.last_error);
    }

    if (state.activeTab === "tab-tools") {
      if (state.activeToolTab === "tool-traffic" && isModuleLoaded("traffic_stats")) {
        const snap = await callMod("stats_snapshot");
        if (snap && snap.ok !== false) {
          state.speedHistory = snap.history || [];
          await refreshTraffic(snap);
        }
      } else if (state.activeToolTab === "tool-lan") {
        await refreshLan();
      } else if (state.activeToolTab === "tool-limiter") {
        await refreshLimiter();
      }
    }

    if (isLogsViewVisible()) {
      await refreshLogs(false);
    }
  } catch (_) {
    // ignore transient poll errors while closing
  } finally {
    state.polling = false;
  }
}

function startPolling() {
  if (state.pollTimer) {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
  if (state.standalone || document.hidden) return;
  const loop = async () => {
    if (document.hidden || state.standalone) {
      state.pollTimer = null;
      return;
    }
    await pollTick();
    if (!document.hidden && !state.standalone) {
      state.pollTimer = setTimeout(loop, 1200);
    }
  };
  state.pollTimer = setTimeout(loop, 1200);
}

let appInitialized = false;
let backendInitialized = false;

function resetRenderSigs() {
  state.lastSidebarSig = null;
  state.lastHeroSig = null;
  state.lastPillsSig = null;
  state.lastStatsSig = null;
  state.lastProfilesSig = null;
  state.lastTrafficSig = null;
  state.lastLimiterSig = null;
  state.lastLanSig = null;
  state.lastUpdateBannerSig = null;
}

async function init() {
  if (backendInitialized) return;
  if (!api() || typeof api().bootstrap !== "function") return;
  const upgradingFromStandalone = state.standalone;
  backendInitialized = true;
  appInitialized = true;
  state.standalone = false;
  if (upgradingFromStandalone) {
    resetRenderSigs();
  }

  bindEvents();
  try {
    const boot = await api().bootstrap();
    state.appVersion = boot.version || APP_VERSION;
    state.coreVersion = boot.core_version || "sing-box";
    state.isAdmin = !!boot.is_admin;
    state.helperAvailable = !!boot.helper_service_available;
    state.portableMode = !!boot.portable_mode;
    state.modules = boot.modules || [];
    state.settings = boot.settings || {};
    state.status = boot.status || {};
    state.profilesData = boot.profiles_data || { profiles: [], subscriptions: [], selected_id: null };

    // Resolve language from backend (get_language / bootstrap.language / settings.ui.language)
    let langObj = boot.language || null;
    if (!langObj && typeof api().get_language === "function") {
      try {
        langObj = await api().get_language();
      } catch (_) {}
    }
    const uiLang = langObj?.preference || state.settings?.ui?.language || "auto";
    if (window.I18N) {
      window.I18N.setState(uiLang, langObj?.effective || null, langObj?.system || null);
    }

    setTextIfChanged("app-name", boot.app_name || "ModBox VPN");
    setTextIfChanged("core-ver", `v${state.appVersion} • ${state.coreVersion}`);
    setTextIfChanged("about-app-ver", `v${state.appVersion}`);
    setTextIfChanged("about-core-ver", state.coreVersion);

    const theme = (state.settings.ui && state.settings.ui.theme) || "obsidian-gold";
    document.body.dataset.theme = theme;

    syncPrivilegeUi();
    updateAdminFooterText();
    syncLanguageControls();
    renderUpdateBanner();

    renderSidebar();
    renderToolSubTabs();
    renderSettingsSubTabs();
    renderDashboard();
    if (upgradingFromStandalone) {
      renderConfigsView();
    }
    populateSplitTargetSelects();
    if (typeof initV138Features === "function") {
      initV138Features();
    }
    startPolling();
  } catch (err) {
    renderSidebar();
    renderDashboard();
    setTextIfChanged("core-ver", t("status.init_error"));
    setTextIfChanged("side-admin", t("status.bridge_error"));
    toast(`${t("status.init_error")}: ${err?.message || err}`, true);
  }
}

function initStandaloneFallback() {
  if (backendInitialized || appInitialized) return;
  if (api() && typeof api().bootstrap === "function") {
    init();
    return;
  }
  appInitialized = true;
  state.standalone = true;
  state.modules = STANDALONE_MODULES;
  state.settings = {
    engine: {
      tun_enabled: true,
      tun_auto_route: true,
      tun_strict_route: true,
      allow_insecure_tls: true,
      tun_stack: "mixed",
      tun_mtu: 1400,
      block_quic_udp443: true,
      dns_strategy: "ipv4_only",
    },
    ui: { theme: "obsidian-gold", language: window.I18N ? window.I18N.preference : "auto" },
  };
  state.status = { connected: false, uptime_sec: 0, speed: { down: 0, up: 0 }, split_mode: "global" };
  state.profilesData = { profiles: [], subscriptions: [], selected_id: null };

  bindEvents();
  document.getElementById("admin-banner")?.classList.add("hidden");
  setTextIfChanged("core-ver", `v${APP_VERSION}`);
  syncPrivilegeUi();
  updateAdminFooterText();
  syncLanguageControls();
  renderSidebar();
  renderToolSubTabs();
  renderSettingsSubTabs();
  renderDashboard();
  renderConfigsView();
}

function bootWhenReady() {
  if (window.pywebview && window.pywebview.api && typeof window.pywebview.api.bootstrap === "function") {
    init();
  } else {
    const isWebView2 = !!(window.chrome && window.chrome.webview);
    const fallbackTimer = isWebView2 ? null : setTimeout(initStandaloneFallback, 2500);
    window.addEventListener(
      "pywebviewready",
      () => {
        if (fallbackTimer !== null) clearTimeout(fallbackTimer);
        init();
      },
      { once: true }
    );
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootWhenReady, { once: true });
} else {
  bootWhenReady();
}

/* ==========================================================================
   v1.3.8+ Features: IP Quality, Presets, Backup
   ========================================================================== */

let _v138Bound = false;

async function initV138Features() {
  bindV138Events();
  syncQuickControlsFromState();
  await Promise.allSettled([
    loadPresetsView(false),
  ]);
}

function syncQuickControlsFromState() {
  // Quick controls live in Settings (Engine & Windows tabs) as of v1.3.9
}

function bindV138Events() {
  if (_v138Bound) return;
  _v138Bound = true;

  document.getElementById("btn-presets-refresh")?.addEventListener("click", () => loadPresetsView(true));

  document.getElementById("btn-backup-export")?.addEventListener("click", () => doBackupExport());
  document.getElementById("btn-backup-import")?.addEventListener("click", () => doBackupImport());
}

async function loadPresetsView(forceRefresh) {
  if (!isModuleLoaded("presets_client")) return;
  const res = await callMod(forceRefresh ? "presets_refresh" : "presets_list");
  if (!res || res.ok === false) return;
  const grid = document.getElementById("split-presets-grid");
  const hint = document.getElementById("presets-meta-hint");
  const presets = res.presets || [];
  const activeCount = presets.filter((p) => p.active).length;
  if (hint) hint.textContent = presets.length > 0 ? `v${res.version || 1} • ${activeCount}/${presets.length} active` : "0 presets";
  if (!grid) return;
  const isAr = window.I18N && window.I18N.effective === "ar";
  if (presets.length === 0) {
    const emptyMsg = isAr
      ? "لا توجد قوالب خدمات حالياً. أضف القوالب من لوحة التحكم (Hub) ثم اضغط تحديث."
      : "No service presets yet. Add presets from the Hub and click Refresh.";
    grid.innerHTML = `<div class="presets-empty">${esc(emptyMsg)}</div>`;
    return;
  }
  grid.innerHTML = presets.map((p) => {
    const label = (isAr && p.name_ar) ? p.name_ar : (p.name || p.id);
    const act = (p.default_action || "proxy").toUpperCase();
    return `<button type="button" class="preset-card ${p.active ? "active" : ""}" data-preset-id="${esc(p.id)}">
      <span class="preset-icon">${esc(p.icon || "⚡")}</span>
      <span class="preset-info">
        <span class="preset-name">${esc(label)}</span>
        <span class="preset-meta">${esc(act)} • ${(p.domains || []).length} domains</span>
      </span>
    </button>`;
  }).join("");
  grid.querySelectorAll(".preset-card").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pid = btn.getAttribute("data-preset-id");
      const r = await callMod("presets_toggle", [pid]);
      if (r && r.ok !== false) {
        toast(r.active ? `Enabled preset '${pid}'.` : `Disabled preset '${pid}'.`);
        await loadPresetsView(false);
        if (typeof renderSplitTunnel === "function") renderSplitTunnel();
      } else {
        toast((r && r.error) || "Failed to toggle preset.", true);
      }
    });
  });
}

async function doBackupExport() {
  if (!isModuleLoaded("backup_restore")) {
    toast("Backup module is not loaded.", true);
    return;
  }
  const res = await callMod("backup_export_file");
  if (res && res.ok) {
    toast(`Backup exported to ${res.path}`);
  } else if (res && !res.cancelled) {
    toast(res.error || "Backup export failed.", true);
  }
}

async function doBackupImport() {
  if (!isModuleLoaded("backup_restore")) {
    toast("Backup module is not loaded.", true);
    return;
  }
  const res = await callMod("backup_import_file");
  if (res && res.ok) {
    toast(`Backup restored (${(res.restored || []).join(", ")}). Reloading...`);
    setTimeout(() => window.location.reload(), 800);
  } else if (res && !res.cancelled) {
    toast(res.error || "Backup import failed.", true);
  }
}
