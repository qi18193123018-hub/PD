const DEFAULT_SETTINGS = {
  apiBaseUrl: "http://127.0.0.1:8787",
  apiKey: "",
  autoScanLinks: true,
  pageToastEnabled: true,
  showSafePageToast: true,
  sensitiveMonitorEnabled: true,
  monitorGeolocationEnabled: true,
  monitorMediaEnabled: true,
  monitorNotificationEnabled: true,
  monitorClipboardEnabled: true,
  monitorSmsEnabled: true,
  monitorIpProbeEnabled: true,
  monitorWebRTCEnabled: true,
  markSafeLinks: false,
  reportUrl: ""
};

const SETTINGS_STORAGE_KEY = "pdExtensionSettings";
const MANAGED_RUNTIME_STORAGE_KEY = "pdManagedRuntimeSettings";
const CONTEXT_RESULT_STORAGE_KEY = "pdContextResult";
const CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_CACHE_ENTRIES = 500;
const API_FAILURE_COOLDOWN_MS = 30 * 1000;
const CONTEXT_MENU_ID = "pd-detect-link";
const MANAGED_SETTINGS_URL = chrome.runtime.getURL("managed_config.json");
const MANAGED_SETTINGS_TTL_MS = 2000;

const detectionCache = new Map();
const navigationResultByTab = new Map();
let apiCooldownUntil = 0;
let managedSettingsCache = {
  loadedAt: 0,
  settings: {}
};

function logWorkerIssue(scope, error) {
  const message = error?.message || String(error || "unknown error");
  console.warn(`[PhishingDetector:${scope}] ${message}`);
}

function runSafely(scope, task) {
  Promise.resolve()
    .then(task)
    .catch((error) => logWorkerIssue(scope, error));
}

self.addEventListener("error", (event) => {
  logWorkerIssue("worker-error", event?.error || event?.message || "background error");
});

self.addEventListener("unhandledrejection", (event) => {
  logWorkerIssue("worker-rejection", event?.reason || "unhandled rejection");
});

function storageGet(keys) {
  return new Promise((resolve, reject) => {
    chrome.storage.local.get(keys, (items) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(items);
    });
  });
}

function storageSet(items) {
  return new Promise((resolve, reject) => {
    chrome.storage.local.set(items, () => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve();
    });
  });
}

function storageRemove(keys) {
  return new Promise((resolve, reject) => {
    chrome.storage.local.remove(keys, () => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve();
    });
  });
}

function tabsQuery(query) {
  return new Promise((resolve, reject) => {
    chrome.tabs.query(query, (tabs) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(tabs || []);
    });
  });
}

function tabsSendMessage(tabId, message) {
  return new Promise((resolve) => {
    chrome.tabs.sendMessage(tabId, message, (response) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
        return;
      }
      resolve(response);
    });
  });
}

function removeContextMenu(id) {
  return new Promise((resolve) => {
    chrome.contextMenus.remove(id, () => resolve());
  });
}

function getDefaultHeaders(apiKey) {
  return {
    "Content-Type": "application/json",
    "X-API-Key": apiKey
  };
}

async function getSettings(forceManagedRefresh = false) {
  const stored = await storageGet([SETTINGS_STORAGE_KEY]);
  const managed = await loadManagedSettings(forceManagedRefresh);
  const persistedSettings = {
    ...(stored[SETTINGS_STORAGE_KEY] || {})
  };
  if (managed.managed) {
    let needsCleanup = false;
    ["apiBaseUrl", "apiKey", "reportUrl"].forEach((key) => {
      if (key in persistedSettings) {
        delete persistedSettings[key];
        needsCleanup = true;
      }
    });
    if (needsCleanup) {
      await storageSet({
        [SETTINGS_STORAGE_KEY]: persistedSettings
      });
    }
  }
  return {
    ...DEFAULT_SETTINGS,
    ...persistedSettings,
    ...managed,
    managedByDesktop: Boolean(managed.managed),
    managedUsername: managed.managedUsername || "",
    maskedManagedApiKey: managed.maskedApiKey || (managed.apiKey ? maskManagedApiKey(managed.apiKey) : "")
  };
}

async function saveSettings(settings) {
  const managed = await loadManagedSettings(true);
  const nextSettings = {
    ...DEFAULT_SETTINGS,
    ...(settings || {})
  };
  if (managed.apiBaseUrl) {
    delete nextSettings.apiBaseUrl;
  }
  if (managed.apiKey) {
    delete nextSettings.apiKey;
  }
  if (managed.reportUrl) {
    delete nextSettings.reportUrl;
  }
  if (typeof managed.autoScanLinks === "boolean") {
    nextSettings.autoScanLinks = managed.autoScanLinks;
  }
  if (typeof managed.markSafeLinks === "boolean") {
    nextSettings.markSafeLinks = managed.markSafeLinks;
  }
  nextSettings.managedByDesktop = Boolean(managed.managed);
  nextSettings.managedUsername = managed.managedUsername || "";
  nextSettings.pendingTestUrl = managed.pendingTestUrl || "";

  await storageSet({
    [SETTINGS_STORAGE_KEY]: nextSettings
  });

  const tabs = await tabsQuery({});
  await Promise.allSettled(
    tabs
      .filter((tab) => Number.isInteger(tab.id))
      .map((tab) =>
        tabsSendMessage(tab.id, {
          type: "settings-updated",
          settings: nextSettings
        })
      )
  );

  return nextSettings;
}

async function loadManagedSettings(force = false) {
  if (!force && Date.now() - managedSettingsCache.loadedAt < MANAGED_SETTINGS_TTL_MS) {
    return managedSettingsCache.settings || {};
  }
  let payload = {};
  try {
    const response = await fetch(`${MANAGED_SETTINGS_URL}?t=${Date.now()}`, {
      cache: "no-store"
    });
    if (response.ok) {
      payload = await response.json();
    }
  } catch (_error) {
    payload = {};
  }
  managedSettingsCache = {
    loadedAt: Date.now(),
    settings: payload && typeof payload === "object" ? payload : {}
  };
  if (managedSettingsCache.settings?.managed && managedSettingsCache.settings?.apiKey) {
    await storageSet({
      [MANAGED_RUNTIME_STORAGE_KEY]: {
        managed: true,
        apiBaseUrl: managedSettingsCache.settings.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl,
        apiKey: managedSettingsCache.settings.apiKey,
        maskedApiKey: managedSettingsCache.settings.maskedApiKey || maskManagedApiKey(managedSettingsCache.settings.apiKey),
        assignmentStatus: managedSettingsCache.settings.assignmentStatus || "",
        managedUsername: managedSettingsCache.settings.managedUsername || "",
        expiresAt: managedSettingsCache.settings.expiresAt || "",
        expiresAtDisplay: managedSettingsCache.settings.expiresAtDisplay || "",
        remainingLifetimeText: managedSettingsCache.settings.remainingLifetimeText || "",
        isPermanent: Boolean(managedSettingsCache.settings.isPermanent)
      }
    });
  } else {
    await storageRemove([MANAGED_RUNTIME_STORAGE_KEY]);
  }
  return managedSettingsCache.settings;
}

function maskManagedApiKey(apiKey = "") {
  const text = String(apiKey || "").trim();
  if (!text) {
    return "";
  }
  if (text.length <= 10) {
    return "*".repeat(text.length);
  }
  return `${text.slice(0, 6)}******${text.slice(-4)}`;
}

async function ensureApiCredentials(settings = {}) {
  if (settings.apiKey) {
    return settings;
  }
  const managed = await loadManagedSettings(true);
  if (managed && managed.managed && managed.apiKey) {
    return {
      ...settings,
      ...managed,
      managedByDesktop: true,
      managedUsername: managed.managedUsername || settings.managedUsername || "",
      maskedManagedApiKey: managed.maskedApiKey || maskManagedApiKey(managed.apiKey)
    };
  }
  return settings;
}

function normalizeUrl(rawUrl) {
  const text = String(rawUrl || "").trim();
  if (!text) {
    throw new Error("URL 不能为空");
  }

  if (/^https?:\/\//i.test(text)) {
    return new URL(text).toString();
  }

  if (/^[a-z0-9.-]+\.[a-z]{2,}(\/.*)?$/i.test(text)) {
    return new URL(`https://${text}`).toString();
  }

  throw new Error("请输入合法的 HTTP 或 HTTPS 链接");
}

function buildCacheKey(url, analysisProfile = "quick") {
  return `${analysisProfile}::${url}`;
}

function getCachedResult(key) {
  const cached = detectionCache.get(key);
  if (!cached) {
    return null;
  }
  if (Date.now() - cached.cachedAt > CACHE_TTL_MS) {
    detectionCache.delete(key);
    return null;
  }
  return cached.value;
}

function setCachedResult(key, value) {
  detectionCache.set(key, {
    value,
    cachedAt: Date.now()
  });

  while (detectionCache.size > MAX_CACHE_ENTRIES) {
    const oldestKey = detectionCache.keys().next().value;
    detectionCache.delete(oldestKey);
  }
}

function buildNavigationToastPayload(url, result) {
  return {
    url,
    result: result || {},
    createdAt: Date.now()
  };
}

function classifyResult(result = {}) {
  const rawRisk = String(result.risk_level || result.riskLevel || result.level || "未知");
  const scoreValue = Number(result.final_score ?? result.total_score ?? result.score ?? 0);

  if (rawRisk.includes("高") || rawRisk.includes("危险") || rawRisk.includes("钓鱼") || scoreValue >= 0.68) {
    return { state: "danger", label: "危险" };
  }
  if (rawRisk.includes("中") || rawRisk.includes("低") || rawRisk.includes("可疑") || scoreValue >= 0.16) {
    return { state: "suspicious", label: "可疑" };
  }
  return { state: "safe", label: "安全" };
}

function formatApiError(errorCode, detail = "") {
  const messages = {
    missing_api_key: "插件未配置 API Key，请先在设置页填写。",
    invalid_api_key: "API Key 无效，请重新检查后台管理中的 API 密钥。",
    rate_limited: "本地 API 当前限流，请稍后再试。",
    invalid_url: detail || "输入的链接格式不正确。",
    detect_failed: detail || "检测接口执行失败。",
    service_unavailable: "无法连接本地 API，请先启动本地服务。"
  };
  return messages[errorCode] || detail || "检测失败";
}

async function callDetectApi(normalizedUrl, analysisProfile, settings, options = {}) {
  settings = await ensureApiCredentials(settings);
  if (Date.now() < apiCooldownUntil) {
    throw new Error("本地 API 正在冷却，请稍后重试。");
  }

  if (!settings.apiKey) {
    throw new Error("插件未配置 API Key，请点击设置页填写。");
  }

  const endpoint = new URL("/api/v1/detect", settings.apiBaseUrl).toString();
  let response;
  try {
    response = await fetch(endpoint, {
      method: "POST",
      headers: getDefaultHeaders(settings.apiKey),
      body: JSON.stringify({
        url: normalizedUrl,
        analysis_profile: analysisProfile,
        save_history: Boolean(options.saveHistory),
        client_source: options.clientSource || options.source || "browser_extension_popup",
        page_title: options.pageTitle || ""
      })
    });
  } catch (_error) {
    apiCooldownUntil = Date.now() + API_FAILURE_COOLDOWN_MS;
    throw new Error(formatApiError("service_unavailable"));
  }

  let payload = {};
  try {
    payload = await response.json();
  } catch (_error) {
    payload = {};
  }

  if (!response.ok) {
    const errorCode = payload?.error || "detect_failed";
    throw new Error(formatApiError(errorCode, payload?.detail || ""));
  }

  return {
    ok: true,
    url: payload.url || normalizedUrl,
    result: payload.result || {}
  };
}

async function detectUrl(rawUrl, options = {}) {
  const settings = await getSettings(true);
  const normalizedUrl = normalizeUrl(rawUrl);
  const analysisProfile = options.analysisProfile || "quick";
  const cacheKey = buildCacheKey(normalizedUrl, analysisProfile);

  const cached = getCachedResult(cacheKey);
  if (cached && !options.saveHistory) {
    return cached;
  }

  const detected = await callDetectApi(normalizedUrl, analysisProfile, settings, options);
  const responsePayload = {
    ...detected,
    pageTitle: options.pageTitle || "",
    source: options.source || options.clientSource || "api",
    clientSource: options.clientSource || "",
    savedToHistory: Boolean(options.saveHistory),
    analysisProfile
  };

  if (!options.saveHistory) {
    setCachedResult(cacheKey, responsePayload);
  }
  return responsePayload;
}

async function getActiveHttpTab() {
  const tabs = await tabsQuery({ active: true, lastFocusedWindow: true });
  const activeTab = tabs[0];
  if (!activeTab?.url || !/^https?:/i.test(activeTab.url)) {
    throw new Error("当前页面不是普通网页，无法直接检测。");
  }
  return activeTab;
}

async function detectCurrentTab(options = {}) {
  const activeTab = await getActiveHttpTab();
  return detectUrl(activeTab.url, {
    ...options,
    pageTitle: activeTab.title || "",
    clientSource: options.clientSource || "browser_extension_page",
    source: "current-tab"
  });
}

async function collectCurrentTabSummary() {
  const activeTab = await getActiveHttpTab();
  if (!Number.isInteger(activeTab.id)) {
    throw new Error("当前标签页不可用。");
  }

  const response = await tabsSendMessage(activeTab.id, { type: "collect-page-summary" });
  if (!response?.ok) {
    return {
      totalLinks: 0,
      uniqueLinks: 0,
      scannedLinks: 0,
      dangerCount: 0,
      suspiciousCount: 0,
      safeCount: 0,
      topRiskLinks: []
    };
  }
  return response.summary || {
    totalLinks: 0,
    uniqueLinks: 0,
    scannedLinks: 0,
    dangerCount: 0,
    suspiciousCount: 0,
    safeCount: 0,
    topRiskLinks: []
  };
}

async function detectCurrentTabWithSummary(options = {}) {
  const [detected, pageSummary] = await Promise.all([
    detectCurrentTab(options),
    collectCurrentTabSummary()
  ]);

  return {
    ...detected,
    pageSummary
  };
}

async function ensureContextMenu() {
  await removeContextMenu(CONTEXT_MENU_ID);
  chrome.contextMenus.create({
    id: CONTEXT_MENU_ID,
    title: "用 Phishing Detector 检测此链接",
    contexts: ["link"]
  });
}

function setBadgeForTab(tabId, result) {
  if (!Number.isInteger(tabId) || tabId < 0) {
    return;
  }

  const classification = classifyResult(result);
  const badgeMap = {
    safe: { text: "安全", color: "#1dbf73" },
    suspicious: { text: "可疑", color: "#d9a300" },
    danger: { text: "危险", color: "#d9385b" }
  };
  const badge = badgeMap[classification.state] || badgeMap.safe;

  chrome.action.setBadgeText({ tabId, text: badge.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
}

async function detectNavigation(details) {
  if (details.tabId < 0 || details.type !== "main_frame") {
    return;
  }

  try {
    const settings = await ensureApiCredentials(await getSettings(true));
    if (!settings.apiKey) {
      navigationResultByTab.delete(details.tabId);
      chrome.action.setBadgeText({ tabId: details.tabId, text: "" });
      return;
    }

    const detected = await detectUrl(details.url, {
      analysisProfile: "quick",
      source: "navigation",
      clientSource: "browser_extension_navigation",
      saveHistory: false
    });
    setBadgeForTab(details.tabId, detected.result);
    const toastPayload = buildNavigationToastPayload(detected.url || details.url, detected.result);
    const classification = classifyResult(detected.result || {});
    const shouldShowToast =
      Boolean(settings.pageToastEnabled) &&
      (classification.state !== "safe" || Boolean(settings.showSafePageToast));

    if (shouldShowToast) {
      navigationResultByTab.set(details.tabId, toastPayload);
      await tabsSendMessage(details.tabId, {
        type: "show-page-risk-toast",
        payload: toastPayload
      });
    } else {
      navigationResultByTab.delete(details.tabId);
    }
  } catch (_error) {
    navigationResultByTab.delete(details.tabId);
    chrome.action.setBadgeText({ tabId: details.tabId, text: "" });
  }
}

async function openPopupWindowWithResult(detected) {
  await storageSet({
    [CONTEXT_RESULT_STORAGE_KEY]: detected
  });

  chrome.windows.create({
    url: chrome.runtime.getURL(`popup.html?prefill=${encodeURIComponent(detected.url)}`),
    type: "popup",
    width: 440,
    height: 860
  });
}

chrome.runtime.onInstalled.addListener(() => {
  runSafely("onInstalled", async () => {
    await saveSettings(await getSettings(true));
    await ensureContextMenu();
  });
});

chrome.runtime.onStartup.addListener(() => {
  runSafely("onStartup", async () => {
    await loadManagedSettings(true);
    await ensureContextMenu();
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== CONTEXT_MENU_ID || !info.linkUrl) {
    return;
  }

  try {
    const detected = await detectUrl(info.linkUrl, {
      analysisProfile: "full",
      source: "context-menu",
      clientSource: "browser_extension_context",
      saveHistory: true
    });
    await openPopupWindowWithResult(detected);
  } catch (error) {
    await openPopupWindowWithResult({
      ok: false,
      url: info.linkUrl,
      result: {
        risk_level: "未知",
        final_score: 0,
        status_text: error.message
      }
    });
  }
});

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    void detectNavigation(details);
  },
  {
    urls: ["http://*/*", "https://*/*"],
    types: ["main_frame"]
  }
);

chrome.tabs.onRemoved.addListener((tabId) => {
  navigationResultByTab.delete(tabId);
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "get-navigation-risk") {
    const tabId = _sender?.tab?.id;
    if (!Number.isInteger(tabId)) {
      sendResponse({ ok: true, payload: null });
      return false;
    }
    sendResponse({
      ok: true,
      payload: navigationResultByTab.get(tabId) || null
    });
    return false;
  }

  if (message?.type === "get-settings") {
    getSettings(Boolean(message?.force))
      .then((settings) => sendResponse({ ok: true, settings }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "save-settings") {
    saveSettings(message.payload || {})
      .then((settings) => sendResponse({ ok: true, settings }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "detect-url") {
    detectUrl(message.payload?.url, message.payload || {})
      .then((detected) => sendResponse(detected))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "detect-current-tab") {
    detectCurrentTab(message.payload || {})
      .then((detected) => sendResponse(detected))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "detect-current-tab-summary") {
    detectCurrentTabWithSummary(message.payload || {})
      .then((detected) => sendResponse(detected))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "collect-page-summary") {
    collectCurrentTabSummary()
      .then((summary) => sendResponse({ ok: true, summary }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  return false;
});
