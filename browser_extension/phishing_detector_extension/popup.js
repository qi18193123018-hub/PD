const DEFAULT_SETTINGS = {
  apiBaseUrl: "http://127.0.0.1:8787",
  apiKey: "",
  autoScanLinks: true,
  pageToastEnabled: true,
  showSafePageToast: true,
  sensitiveMonitorEnabled: true,
  markSafeLinks: false,
  reportUrl: ""
};

const HISTORY_STORAGE_KEY = "pdDetectionHistory";
const CONTEXT_RESULT_STORAGE_KEY = "pdContextResult";
const SETTINGS_STORAGE_KEY = "pdExtensionSettings";
const HISTORY_LIMIT = 12;
const RUNTIME_RETRY_LIMIT = 6;
const RUNTIME_RETRY_DELAY_MS = 300;

let latestDetection = null;
let currentSettings = { ...DEFAULT_SETTINGS };
let currentHistorySource = "local";
let currentHistoryView = "merged";
let currentHistoryRiskFilter = "all";

const dom = {
  urlInput: document.getElementById("url-input"),
  detectBtn: document.getElementById("detect-btn"),
  detectCurrentTabBtn: document.getElementById("detect-current-tab-btn"),
  statusText: document.getElementById("status-text"),
  helperText: document.getElementById("helper-text"),
  managedKeyStatus: document.getElementById("managed-key-status"),
  managedKeyValue: document.getElementById("managed-key-value"),
  managedKeyExpiry: document.getElementById("managed-key-expiry"),
  managedKeyRemaining: document.getElementById("managed-key-remaining"),
  resultCard: document.getElementById("result-card"),
  resultTitle: document.getElementById("result-title"),
  resultBadge: document.getElementById("result-badge"),
  resultRiskLevel: document.getElementById("result-risk-level"),
  resultScore: document.getElementById("result-score"),
  resultStatus: document.getElementById("result-status"),
  resultTime: document.getElementById("result-time"),
  resultPageTitle: document.getElementById("result-page-title"),
  resultSource: document.getElementById("result-source"),
  resultUrl: document.getElementById("result-url"),
  resultDetails: document.getElementById("result-details"),
  pageSummaryCard: document.getElementById("page-summary-card"),
  summaryTotalLinks: document.getElementById("summary-total-links"),
  summaryScannedLinks: document.getElementById("summary-scanned-links"),
  summaryDangerLinks: document.getElementById("summary-danger-links"),
  summarySuspiciousLinks: document.getElementById("summary-suspicious-links"),
  summaryTopLinks: document.getElementById("summary-top-links"),
  summaryEmpty: document.getElementById("summary-empty"),
  copyRiskLinksBtn: document.getElementById("copy-risk-links-btn"),
  openTopRiskBtn: document.getElementById("open-top-risk-btn"),
  historyHeaderInfo: document.querySelector(".history-header > div"),
  historyList: document.getElementById("history-list"),
  historyEmpty: document.getElementById("history-empty"),
  clearHistoryBtn: document.getElementById("clear-history-btn"),
  refreshManagedBtn: document.getElementById("refresh-managed-btn"),
  settingsBtn: document.getElementById("settings-btn"),
  reportBtn: document.getElementById("report-btn")
};

function sleep(ms) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function setStatus(message, isError = false) {
  dom.statusText.textContent = message;
  dom.statusText.style.color = isError ? "#ffd1d8" : "";
}

function storageGet(keys) {
  return new Promise((resolve, reject) => {
    chrome.storage.local.get(keys, (items) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(items || {});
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

function sendRuntimeMessage(message) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(message, (response) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      resolve(response);
    });
  });
}

function queryTabs(query) {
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

function isRuntimeBridgeError(error) {
  const message = String(error?.message || error || "");
  return (
    message.includes("Receiving end does not exist") ||
    message.includes("Could not establish connection") ||
    message.includes("The message port closed before a response was received")
  );
}

async function sendRuntimeMessageWithRetry(message, retries = RUNTIME_RETRY_LIMIT) {
  let lastError = null;
  for (let attempt = 0; attempt < retries; attempt += 1) {
    try {
      return await sendRuntimeMessage(message);
    } catch (error) {
      lastError = error;
      if (!isRuntimeBridgeError(error) || attempt === retries - 1) {
        throw error;
      }
      await sleep(RUNTIME_RETRY_DELAY_MS * (attempt + 1));
    }
  }
  throw lastError || new Error("扩展后台暂时不可用。");
}

function formatTime(timestamp = Date.now()) {
  try {
    return new Date(timestamp).toLocaleString("zh-CN", { hour12: false });
  } catch (_error) {
    return String(timestamp);
  }
}

function normalizeDisplayUrl(url = "") {
  return String(url || "").trim();
}

function normalizeDetectUrl(rawUrl = "") {
  const text = normalizeDisplayUrl(rawUrl);
  if (!text) {
    throw new Error("请先输入一个 URL。");
  }
  if (/^https?:\/\//i.test(text)) {
    return text;
  }
  if (/^[a-z0-9.-]+\.[a-z]{2,}(\/.*)?$/i.test(text)) {
    return `https://${text}`;
  }
  throw new Error("请输入合法的 HTTP 或 HTTPS 链接。");
}

function flattenDetails(rawDetails) {
  const details = [];
  const walk = (value) => {
    if (!value) {
      return;
    }
    if (Array.isArray(value)) {
      value.forEach(walk);
      return;
    }
    if (typeof value === "string") {
      details.push(value);
      return;
    }
    if (typeof value === "object") {
      Object.values(value).forEach(walk);
    }
  };
  walk(rawDetails);
  return details.slice(0, 8);
}

function classifyResult(result = {}) {
  const rawRisk = String(result.risk_level || result.riskLevel || result.level || "未知");
  const scoreValue = Number(result.final_score ?? result.total_score ?? result.score ?? 0);
  const rawText = `${rawRisk} ${scoreValue}`.toLowerCase();

  if (rawRisk.includes("高") || rawRisk.includes("危险") || rawRisk.includes("钓鱼") || scoreValue >= 0.68 || rawText.includes("danger")) {
    return { state: "danger", label: "危险" };
  }
  if (rawRisk.includes("中") || rawRisk.includes("低") || rawRisk.includes("可疑") || scoreValue >= 0.16 || rawText.includes("suspicious")) {
    return { state: "suspicious", label: "可疑" };
  }
  return { state: "safe", label: "安全" };
}

function prettifySource(resultPayload = {}) {
  const source = String(resultPayload.clientSource || resultPayload.source || "").trim();
  if (!source) {
    return "手动检测";
  }
  if (source === "browser_extension_popup") {
    return "插件弹窗";
  }
  if (source === "browser_extension_page") {
    return "当前页面检测";
  }
  if (source === "browser_extension_context") {
    return "右键菜单";
  }
  return source;
}

function maskApiKey(apiKey = "") {
  const text = String(apiKey || "").trim();
  if (!text) {
    return "";
  }
  if (text.length <= 10) {
    return "*".repeat(text.length);
  }
  return `${text.slice(0, 6)}******${text.slice(-4)}`;
}

function hasUsableApiKey(settings = {}) {
  return Boolean(
    settings.apiKey ||
    (settings.managedByDesktop && (settings.maskedManagedApiKey || settings.assignmentStatus === "approved"))
  );
}

function openOptionsPage() {
  chrome.runtime.openOptionsPage();
  window.close();
}

function ensureHistorySourceText() {
  if (!dom.historyHeaderInfo) {
    return null;
  }
  let node = dom.historyHeaderInfo.querySelector(".history-source-text");
  if (node) {
    return node;
  }
  node = document.createElement("p");
  node.className = "history-source-text";
  node.textContent = "姝ｅ湪璇诲彇妗岄潰绔寮忓巻鍙?..";
  dom.historyHeaderInfo.appendChild(node);
  return node;
}

function ensureHistoryFilterBar() {
  if (!dom.historyHeaderInfo) {
    return null;
  }
  let bar = dom.historyHeaderInfo.querySelector(".history-filter-bar");
  if (bar) {
    return bar;
  }
  bar = document.createElement("div");
  bar.className = "history-filter-bar";
  [
    { view: "merged", label: "合并显示" },
    { view: "desktop", label: "正式历史" },
    { view: "local", label: "本地记录" }
  ].forEach((item) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "history-filter-btn";
    button.dataset.view = item.view;
    button.textContent = item.label;
    button.addEventListener("click", async () => {
      if (currentHistoryView === item.view) {
        return;
      }
      currentHistoryView = item.view;
      renderHistoryFilterBar();
      await renderHistory();
    });
    bar.appendChild(button);
  });
  dom.historyHeaderInfo.appendChild(bar);
  return bar;
}

function renderHistoryFilterBar() {
  const bar = ensureHistoryFilterBar();
  if (!bar) {
    return;
  }
  Array.from(bar.querySelectorAll(".history-filter-btn")).forEach((button) => {
    button.classList.toggle("active", button.dataset.view === currentHistoryView);
  });
}

function ensureHistoryRiskBar() {
  if (!dom.historyHeaderInfo) {
    return null;
  }
  let bar = dom.historyHeaderInfo.querySelector(".history-risk-bar");
  if (bar) {
    return bar;
  }
  bar = document.createElement("div");
  bar.className = "history-filter-bar history-risk-bar";
  [
    { level: "all", label: "全部风险" },
    { level: "danger", label: "高风险" },
    { level: "suspicious", label: "可疑" },
    { level: "safe", label: "安全" }
  ].forEach((item) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "history-filter-btn history-risk-btn";
    button.dataset.level = item.level;
    button.textContent = item.label;
    button.addEventListener("click", async () => {
      if (currentHistoryRiskFilter === item.level) {
        return;
      }
      currentHistoryRiskFilter = item.level;
      renderHistoryRiskBar();
      await renderHistory();
    });
    bar.appendChild(button);
  });
  dom.historyHeaderInfo.appendChild(bar);
  return bar;
}

function renderHistoryRiskBar() {
  const bar = ensureHistoryRiskBar();
  if (!bar) {
    return;
  }
  Array.from(bar.querySelectorAll(".history-risk-btn")).forEach((button) => {
    button.classList.toggle("active", button.dataset.level === currentHistoryRiskFilter);
  });
}

function getHistoryRiskFilterLabel() {
  if (currentHistoryRiskFilter === "danger") {
    return "高风险";
  }
  if (currentHistoryRiskFilter === "suspicious") {
    return "可疑";
  }
  if (currentHistoryRiskFilter === "safe") {
    return "安全";
  }
  return "全部风险";
}

function matchesHistoryRiskFilter(entry = {}) {
  if (currentHistoryRiskFilter === "all") {
    return true;
  }
  const severity = String(entry.severity || "").trim().toLowerCase();
  const riskLevel = String(entry.riskLevel || "").trim();
  if (currentHistoryRiskFilter === "danger") {
    return severity === "danger" || riskLevel.includes("高") || riskLevel.includes("危险") || riskLevel.includes("钓鱼");
  }
  if (currentHistoryRiskFilter === "suspicious") {
    return severity === "suspicious" || riskLevel.includes("中") || riskLevel.includes("低") || riskLevel.includes("可疑");
  }
  if (currentHistoryRiskFilter === "safe") {
    return severity === "safe" || riskLevel.includes("正常") || riskLevel.includes("安全");
  }
  return true;
}

function renderHistorySourceText() {
  const node = ensureHistorySourceText();
  if (!node) {
    return;
  }
  node.textContent =
    currentHistorySource === "desktop"
      ? "褰撳墠浼樺厛鏄剧ず妗岄潰绔寮忓巻鍙诧紝鎵╁睍鏈湴璁板綍浠呬綔琛ュ厖銆?"
      : "褰撳墠鏄剧ず鎵╁睍鏈湴璁板綍锛屽鏋滄闈㈢ API 鍙敤浼氳嚜鍔ㄥ垏鎹㈠埌姝ｅ紡鍘嗗彶銆?";
}

function getCurrentTopRiskLinks() {
  const items = latestDetection?.pageSummary?.topRiskLinks;
  return Array.isArray(items) ? items : [];
}

function updateSummaryActionState() {
  const hasItems = getCurrentTopRiskLinks().length > 0;
  dom.copyRiskLinksBtn.disabled = !hasItems;
  dom.openTopRiskBtn.disabled = !hasItems;
}

function hidePageSummary() {
  dom.pageSummaryCard.classList.add("hidden");
  dom.summaryTopLinks.innerHTML = "";
  dom.summaryEmpty.style.display = "block";
  if (latestDetection) {
    latestDetection.pageSummary = null;
  }
  updateSummaryActionState();
}

function renderPageSummary(summary = {}) {
  latestDetection = {
    ...(latestDetection || {}),
    pageSummary: summary
  };
  dom.pageSummaryCard.classList.remove("hidden");
  dom.summaryTotalLinks.textContent = String(summary.totalLinks || 0);
  dom.summaryScannedLinks.textContent = String(summary.scannedLinks || 0);
  dom.summaryDangerLinks.textContent = String(summary.dangerCount || 0);
  dom.summarySuspiciousLinks.textContent = String(summary.suspiciousCount || 0);
  dom.summaryTopLinks.innerHTML = "";

  const items = Array.isArray(summary.topRiskLinks) ? summary.topRiskLinks : [];
  if (!items.length) {
    dom.summaryEmpty.style.display = "block";
    updateSummaryActionState();
    return;
  }

  dom.summaryEmpty.style.display = "none";
  const fragment = document.createDocumentFragment();
  items.forEach((item) => {
    const li = document.createElement("li");
    const titleRow = document.createElement("div");
    titleRow.className = "summary-link-title";

    const title = document.createElement("strong");
    title.textContent = `${item.label || "可疑"} · 得分 ${Number(item.score || 0).toFixed(3)}`;

    const pill = document.createElement("span");
    pill.className = `risk-pill ${item.state || "suspicious"}`;
    pill.textContent = item.riskLevel || item.label || "可疑";

    const urlText = document.createElement("div");
    urlText.className = "summary-link-url";
    urlText.textContent = item.url || "-";

    titleRow.appendChild(title);
    titleRow.appendChild(pill);
    li.appendChild(titleRow);
    li.appendChild(urlText);
    fragment.appendChild(li);
  });
  dom.summaryTopLinks.appendChild(fragment);
  updateSummaryActionState();
}

function renderManagedKeyState(settings) {
  const status = String(settings.assignmentStatus || "").trim();
  if (status === "expired") {
    dom.managedKeyStatus.textContent = "已过期";
    dom.managedKeyValue.textContent = "当前浏览器扩展 API Key 已过期，请回到桌面端重新申请。";
    return;
  }
  if (status === "pending") {
    dom.managedKeyStatus.textContent = "审核中";
    dom.managedKeyValue.textContent = "你的 API Key 申请正在审核中，请等待管理员处理。";
    return;
  }
  if (status === "rejected") {
    dom.managedKeyStatus.textContent = "已拒绝";
    dom.managedKeyValue.textContent = "你的 API Key 申请已被拒绝，请回到桌面端重新申请。";
    return;
  }
  if (status === "revoked") {
    dom.managedKeyStatus.textContent = "已撤销";
    dom.managedKeyValue.textContent = "当前浏览器扩展 API Key 已被撤销，请回到桌面端重新申请。";
    return;
  }
  if (settings.managedByDesktop) {
    dom.managedKeyStatus.textContent = "桌面端已自动发放";
    dom.managedKeyValue.textContent = settings.maskedManagedApiKey || "已自动下发，扩展会直接使用。";
    return;
  }
  if (settings.apiKey) {
    dom.managedKeyStatus.textContent = "使用本地手动配置";
    dom.managedKeyValue.textContent = "已手动填写 API Key";
    return;
  }
  dom.managedKeyStatus.textContent = "暂未配置";
  dom.managedKeyValue.textContent = "请回到桌面端申请或发放 API Key。";
}

function renderManagedKeyLifetime(settings) {
  if (settings.isPermanent) {
    dom.managedKeyExpiry.textContent = "永久有效";
    dom.managedKeyRemaining.textContent = "永久有效";
    return;
  }
  dom.managedKeyExpiry.textContent = settings.expiresAtDisplay || settings.expiresAt || "未发放";
  dom.managedKeyRemaining.textContent =
    settings.assignmentStatus === "expired"
      ? "已过期"
      : (settings.remainingLifetimeText || "暂未申请");
}

async function readManagedSettingsFallback() {
  try {
    const response = await fetch(`${chrome.runtime.getURL("managed_config.json")}?t=${Date.now()}`, {
      cache: "no-store"
    });
    if (!response.ok) {
      return {};
    }
    const payload = await response.json();
    return payload && typeof payload === "object" ? payload : {};
  } catch (_error) {
    return {};
  }
}

async function buildLocalSettingsSnapshot() {
  const stored = await storageGet([SETTINGS_STORAGE_KEY]);
  const managed = await readManagedSettingsFallback();
  const persistedSettings = {
    ...(stored[SETTINGS_STORAGE_KEY] || {})
  };

  if (managed.managed) {
    ["apiBaseUrl", "apiKey", "reportUrl"].forEach((key) => {
      if (key in persistedSettings) {
        delete persistedSettings[key];
      }
    });
  }

  return {
    ...DEFAULT_SETTINGS,
    ...persistedSettings,
    ...managed,
    managedByDesktop: Boolean(managed.managed),
    managedUsername: managed.managedUsername || "",
    maskedManagedApiKey: managed.maskedApiKey || (managed.apiKey ? maskApiKey(managed.apiKey) : "")
  };
}

async function loadSettings() {
  let settings;
  let runtimeAvailable = true;
  try {
    const response = await sendRuntimeMessageWithRetry({ type: "get-settings", force: true });
    settings = {
      ...DEFAULT_SETTINGS,
      ...(response?.settings || {})
    };
  } catch (_error) {
    runtimeAvailable = false;
    settings = await buildLocalSettingsSnapshot();
  }

  if ((!settings.managedByDesktop && !settings.apiKey) || !runtimeAvailable) {
    settings = await buildLocalSettingsSnapshot();
  }

  currentSettings = { ...settings };
  renderManagedKeyState(settings);
  renderManagedKeyLifetime(settings);

  const usable = hasUsableApiKey(settings);
  const readyText = usable ? "已配置 API Key，可以直接检测。" : "当前还没有可用的 API Key，请先回到桌面端申请或发放。";
  const managedHintText = settings.managedByDesktop
    ? `当前 API Key 由桌面端自动下发（账号：${settings.managedUsername || "当前用户"}，Key：${settings.maskedManagedApiKey || "已下发"}）。`
    : "当前 API Key 使用浏览器本地设置。";
  dom.helperText.textContent = `当前 API：${settings.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl}。${readyText} ${managedHintText} 手动检测、当前页面检测、右键检测会写入历史，被动扫描不会写入历史。`;

  if (settings.assignmentStatus === "expired") {
    dom.helperText.textContent = "当前浏览器扩展 API Key 已过期，请回到桌面端重新申请。";
    setStatus("当前浏览器扩展 API Key 已过期，请回到桌面端重新申请。", true);
    return settings;
  }
  if (settings.assignmentStatus === "pending") {
    dom.helperText.textContent = "你的 API Key 申请正在审核中，请等待管理员审核。";
    setStatus("你的 API Key 正在审核中，请稍后刷新状态。");
    return settings;
  }
  if (!runtimeAvailable) {
    setStatus(
      usable
        ? "已读取桌面端配置，扩展后台正在连接，你仍可直接检测链接。"
        : "扩展后台暂未连接，已读取本地配置，请稍后刷新或重新加载扩展。",
      !usable
    );
    return settings;
  }
  if (usable) {
    setStatus("桌面端 API Key 已就绪，可以直接输入链接或点击检测。");
  } else {
    setStatus("插件未配置 API Key，请点击设置页填写。", true);
  }
  return settings;
}

async function getLocalHistory() {
  const stored = await storageGet([HISTORY_STORAGE_KEY]);
  return Array.isArray(stored[HISTORY_STORAGE_KEY]) ? stored[HISTORY_STORAGE_KEY] : [];
}

async function saveHistoryItem(item) {
  const history = await getLocalHistory();
  const deduped = history.filter((entry) => entry.url !== item.url);
  deduped.unshift(item);
  await storageSet({
    [HISTORY_STORAGE_KEY]: deduped.slice(0, HISTORY_LIMIT)
  });
}

function parseDesktopHistoryTime(rawValue) {
  if (!rawValue) {
    return Date.now();
  }
  const normalized = String(rawValue).trim().replace(" ", "T");
  const timestamp = Date.parse(normalized);
  return Number.isFinite(timestamp) ? timestamp : Date.now();
}

function buildHistoryEntryFromDesktop(item = {}) {
  const checkedAt = parseDesktopHistoryTime(item.detection_time);
  const detail = item.detail && typeof item.detail === "object" ? item.detail : {};
  const pageTitle = item.page_title || item.pageTitle || detail?.meta?.page_title || "";
  const source = item.source || detail?.meta?.source || item.saved_from || "desktop_history";
  const resultPayload = {
    url: item.url || "",
    pageTitle,
    source,
    clientSource: source,
    analysisProfile: "quick",
    result: {
      risk_level: item.risk_level || item.result || "未知",
      final_score: Number(item.final_score ?? 0),
      result: item.result || "检测完成",
      status_text: item.result || "检测完成",
      details: detail
    }
  };
  const historyEntry = buildHistoryEntry(resultPayload);
  historyEntry.checkedAt = checkedAt;
  historyEntry.checkedAtText = formatTime(checkedAt);
  historyEntry.origin = "desktop";
  historyEntry.sourceLabel = "桌面端历史";
  historyEntry.result = resultPayload;
  return historyEntry;
}

async function fetchDesktopHistory(limit = HISTORY_LIMIT) {
  const settings = await buildLocalSettingsSnapshot();
  if (!settings.apiKey) {
    return [];
  }
  const endpoint = new URL(`/api/v1/history?limit=${limit}&history_scope=current_extension`, settings.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl).toString();
  let response;
  try {
    response = await fetch(endpoint, {
      method: "GET",
      headers: {
        "X-API-Key": settings.apiKey
      }
    });
  } catch (_error) {
    return [];
  }
  if (!response.ok) {
    return [];
  }
  let payload = {};
  try {
    payload = await response.json();
  } catch (_error) {
    payload = {};
  }
  const items = Array.isArray(payload.items) ? payload.items : [];
  return items
    .map((item) => buildHistoryEntryFromDesktop(item))
    .filter((item) => item.url);
}

function mergeHistoryEntries(desktopHistory, localHistory) {
  const merged = [];
  const seen = new Set();
  desktopHistory.forEach((entry) => {
    const key = String(entry.url || "").trim();
    if (!key || seen.has(key)) {
      return;
    }
    seen.add(key);
    merged.push(entry);
  });
  localHistory.forEach((entry) => {
    const key = String(entry.url || "").trim();
    if (!key || seen.has(key)) {
      return;
    }
    seen.add(key);
    merged.push(entry);
  });
  return merged
    .sort((left, right) => Number(right.checkedAt || 0) - Number(left.checkedAt || 0))
    .slice(0, HISTORY_LIMIT);
}

async function getHistory() {
  const localHistory = await getLocalHistory();
  const desktopHistory = await fetchDesktopHistory(HISTORY_LIMIT);
  if (currentHistoryView === "local") {
    currentHistorySource = "local";
    return localHistory;
  }
  if (currentHistoryView === "desktop") {
    currentHistorySource = desktopHistory.length ? "desktop" : "local";
    return desktopHistory;
  }
  if (!desktopHistory.length) {
    currentHistorySource = "local";
    return localHistory;
  }
  currentHistorySource = "desktop";
  return mergeHistoryEntries(desktopHistory, localHistory);
}

async function renderHistory() {
  renderHistoryFilterBar();
  renderHistoryRiskBar();
  const history = await getHistory();
  const filteredHistory = history.filter((entry) => matchesHistoryRiskFilter(entry));
  renderHistorySourceText();
  const historySourceNode = ensureHistorySourceText();
  if (historySourceNode) {
    historySourceNode.textContent =
      currentHistorySource === "desktop"
        ? "当前优先显示当前账号的桌面端正式历史，扩展本地记录仅作补充。"
        : "当前显示扩展本地记录；如果桌面端 API 可用，会自动切换到当前账号的正式历史。";
  }
  if (historySourceNode) {
    if (currentHistoryView === "desktop") {
      historySourceNode.textContent = history.length
        ? "当前仅显示当前账号的桌面端正式历史。"
        : "当前已切到正式历史，但还没有拿到当前账号的桌面端记录。";
    } else if (currentHistoryView === "local") {
      historySourceNode.textContent = "当前仅显示扩展本地记录，不包含桌面端正式历史。";
    } else {
      historySourceNode.textContent =
        currentHistorySource === "desktop"
          ? "当前优先显示当前账号的桌面端正式历史，扩展本地记录仅作补充。"
          : "当前显示扩展本地记录；如果桌面端 API 可用，会自动切换到当前账号的正式历史。";
    }
  }
  if (historySourceNode) {
    historySourceNode.textContent = `${historySourceNode.textContent} 风险筛选：${getHistoryRiskFilterLabel()}。`;
  }
  dom.historyList.innerHTML = "";

  if (!filteredHistory.length) {
    dom.historyEmpty.textContent = history.length ? "当前筛选条件下还没有匹配的历史记录。" : "还没有历史记录。";
    dom.historyEmpty.style.display = "block";
    return;
  }

  dom.historyEmpty.textContent = "还没有历史记录。";
  dom.historyEmpty.style.display = "none";
  const fragment = document.createDocumentFragment();
  filteredHistory.forEach((entry) => {
    const item = document.createElement("li");
    item.className = "history-item";
    item.tabIndex = 0;
    item.dataset.url = entry.url;

    const severityClass = entry.severity || "safe";
    const header = document.createElement("div");
    header.className = "history-item-header";

    const severityPill = document.createElement("span");
    severityPill.className = `history-pill ${severityClass}`;
    severityPill.textContent = entry.severityLabel || "安全";

    const riskPill = document.createElement("span");
    riskPill.className = `history-pill ${severityClass}`;
    riskPill.textContent = entry.riskLevel || "正常";

    header.appendChild(severityPill);
    header.appendChild(riskPill);

    const urlText = document.createElement("p");
    urlText.className = "history-item-url";
    urlText.textContent = entry.url;

    const meta = document.createElement("div");
    meta.className = "history-item-meta";
    meta.innerHTML = `<span>得分 ${entry.scoreText || "-"}</span><span>${entry.checkedAtText || "-"}</span><span>${entry.sourceLabel || (entry.origin === "desktop" ? "桌面端历史" : "扩展本地")}</span>`;

    if (entry.origin === "desktop") {
      const metaSpans = meta.querySelectorAll("span");
      if (metaSpans.length >= 3) {
        metaSpans[2].textContent = "当前账号正式历史";
      }
    } else if (entry.origin === "local") {
      const metaSpans = meta.querySelectorAll("span");
      if (metaSpans.length >= 3) {
        metaSpans[2].textContent = "扩展本地";
      }
    }

    item.appendChild(header);
    item.appendChild(urlText);
    item.appendChild(meta);

    item.addEventListener("click", () => {
      dom.urlInput.value = entry.url;
      if (entry.result) {
        renderResult(entry.result);
        if (entry.result.pageSummary) {
          renderPageSummary(entry.result.pageSummary);
        } else {
          hidePageSummary();
        }
        setStatus("已从历史记录恢复检测结果。");
      }
    });

    item.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        item.click();
      }
    });

    fragment.appendChild(item);
  });
  dom.historyList.appendChild(fragment);
}

function buildHistoryEntry(resultPayload) {
  const classification = classifyResult(resultPayload.result);
  const scoreValue = Number(resultPayload.result?.final_score ?? resultPayload.result?.total_score ?? resultPayload.result?.score ?? 0);
  return {
    url: resultPayload.url,
    severity: classification.state,
    severityLabel: classification.label,
    riskLevel: resultPayload.result?.risk_level || resultPayload.result?.riskLevel || "未知",
    scoreText: Number.isFinite(scoreValue) ? scoreValue.toFixed(3) : "-",
    checkedAt: Date.now(),
    checkedAtText: formatTime(Date.now()),
    result: resultPayload
  };
}

function renderResult(resultPayload) {
  latestDetection = resultPayload;
  const result = resultPayload.result || {};
  const classification = classifyResult(result);
  const scoreValue = Number(result.final_score ?? result.total_score ?? result.score ?? 0);
  const details = flattenDetails(result.details);

  dom.resultCard.classList.remove("hidden", "safe", "suspicious", "danger");
  dom.resultCard.classList.add(classification.state);
  dom.resultTitle.textContent = classification.label;
  dom.resultBadge.textContent = classification.label;
  dom.resultRiskLevel.textContent = result.risk_level || result.riskLevel || classification.label;
  dom.resultScore.textContent = Number.isFinite(scoreValue) ? scoreValue.toFixed(3) : "-";
  dom.resultStatus.textContent = result.status_text || result.result_state || result.result || "检测完成";
  dom.resultTime.textContent = formatTime(Date.now());
  dom.resultPageTitle.textContent = resultPayload.pageTitle || resultPayload.page_title || "-";
  dom.resultSource.textContent = prettifySource(resultPayload);
  dom.resultUrl.textContent = normalizeDisplayUrl(resultPayload.url);
  dom.resultDetails.innerHTML = "";

  if (!details.length) {
    const empty = document.createElement("li");
    empty.textContent = "本次返回的结果中没有更多引擎细节。";
    dom.resultDetails.appendChild(empty);
  } else {
    details.forEach((line) => {
      const li = document.createElement("li");
      li.textContent = line;
      dom.resultDetails.appendChild(li);
    });
  }

  setStatus(`检测完成：${classification.label}。`);
}

async function callDetectApiDirect(rawUrl, options = {}) {
  const settings = await buildLocalSettingsSnapshot();
  if (!settings.apiKey) {
    throw new Error("桌面端 API Key 尚未同步，请先刷新状态或重新加载扩展。");
  }

  const normalizedUrl = normalizeDetectUrl(rawUrl);
  const endpoint = new URL("/api/v1/detect", settings.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl).toString();
  let response;
  try {
    response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": settings.apiKey
      },
      body: JSON.stringify({
        url: normalizedUrl,
        analysis_profile: options.analysisProfile || "quick",
        save_history: Boolean(options.saveHistory),
        client_source: options.clientSource || "browser_extension_popup",
        page_title: options.pageTitle || ""
      })
    });
  } catch (_error) {
    throw new Error("无法连接本地 API，请先确认桌面端服务已经启动。");
  }

  let payload = {};
  try {
    payload = await response.json();
  } catch (_error) {
    payload = {};
  }

  if (!response.ok) {
    throw new Error(payload?.detail || payload?.error || `本地 API 返回异常状态：${response.status}`);
  }

  return {
    ok: true,
    url: payload.url || normalizedUrl,
    result: payload.result || {},
    pageTitle: options.pageTitle || "",
    source: options.source || "popup",
    clientSource: options.clientSource || "browser_extension_popup",
    savedToHistory: Boolean(options.saveHistory),
    analysisProfile: options.analysisProfile || "quick"
  };
}

async function detectUrl(url, analysisProfile = "quick") {
  const cleaned = normalizeDetectUrl(url);
  dom.detectBtn.disabled = true;
  dom.detectCurrentTabBtn.disabled = true;
  setStatus("正在调用本地 API 检测，请稍候...");
  hidePageSummary();

  try {
    let response;
    try {
      response = await sendRuntimeMessageWithRetry({
        type: "detect-url",
        payload: {
          url: cleaned,
          analysisProfile,
          source: "popup",
          saveHistory: true,
          clientSource: "browser_extension_popup"
        }
      });
      if (!response?.ok) {
        throw new Error(response?.error || "检测失败");
      }
    } catch (error) {
      if (!isRuntimeBridgeError(error)) {
        throw error;
      }
      response = await callDetectApiDirect(cleaned, {
        analysisProfile,
        source: "popup",
        saveHistory: true,
        clientSource: "browser_extension_popup"
      });
      setStatus("已绕过扩展后台，直接调用本地 API 检测。");
    }

    renderResult(response);
    await saveHistoryItem(buildHistoryEntry(response));
    await renderHistory();
  } finally {
    dom.detectBtn.disabled = false;
    dom.detectCurrentTabBtn.disabled = false;
  }
}

async function fillCurrentTabUrl() {
  const tabs = await queryTabs({ active: true, lastFocusedWindow: true });
  const activeTab = tabs[0];
  if (!activeTab?.url || !/^https?:/i.test(activeTab.url)) {
    throw new Error("当前页面不是普通网页，无法自动填入。");
  }
  dom.urlInput.value = activeTab.url;
  setStatus("已填入当前页面 URL。");
}

async function detectCurrentTab() {
  dom.detectBtn.disabled = true;
  dom.detectCurrentTabBtn.disabled = true;
  setStatus("正在生成当前页面摘要，请稍候...");

  try {
    let response;
    try {
      response = await sendRuntimeMessageWithRetry({
        type: "detect-current-tab-summary",
        payload: {
          analysisProfile: "quick",
          saveHistory: true,
          clientSource: "browser_extension_page"
        }
      });
      if (!response?.ok) {
        throw new Error(response?.error || "当前页面检测失败");
      }
      renderPageSummary(response.pageSummary || {});
    } catch (error) {
      if (!isRuntimeBridgeError(error)) {
        throw error;
      }
      const tabs = await queryTabs({ active: true, lastFocusedWindow: true });
      const activeTab = tabs[0];
      if (!activeTab?.url || !/^https?:/i.test(activeTab.url)) {
        throw new Error("当前页面不是普通网页，无法直接检测。");
      }
      response = await callDetectApiDirect(activeTab.url, {
        analysisProfile: "quick",
        saveHistory: true,
        clientSource: "browser_extension_page",
        source: "current-tab",
        pageTitle: activeTab.title || ""
      });
      hidePageSummary();
      setStatus("已绕过扩展后台，直接检测当前页面链接。");
    }

    dom.urlInput.value = response.url || "";
    renderResult(response);
    await saveHistoryItem(buildHistoryEntry(response));
    await renderHistory();
  } finally {
    dom.detectBtn.disabled = false;
    dom.detectCurrentTabBtn.disabled = false;
  }
}

async function loadContextResult() {
  const stored = await storageGet([CONTEXT_RESULT_STORAGE_KEY]);
  const contextResult = stored[CONTEXT_RESULT_STORAGE_KEY];
  if (!contextResult?.url) {
    return;
  }
  dom.urlInput.value = contextResult.url;
  renderResult(contextResult);
  hidePageSummary();
  await storageRemove(CONTEXT_RESULT_STORAGE_KEY);
}

async function handleReport() {
  if (!latestDetection) {
    setStatus("请先检测一个链接，再执行举报。", true);
    return;
  }

  const settings = await loadSettings();
  const reportPayload = {
    url: latestDetection.url,
    result: latestDetection.result,
    pageSummary: latestDetection.pageSummary || null,
    exportedAt: new Date().toISOString()
  };

  const reportText = JSON.stringify(reportPayload, null, 2);
  try {
    await navigator.clipboard.writeText(reportText);
  } catch (error) {
    console.warn("copy report failed", error);
  }

  if (settings.reportUrl) {
    chrome.tabs.create({ url: settings.reportUrl });
    setStatus("已复制举报信息，并打开配置的举报地址。");
    return;
  }

  setStatus("已复制举报信息到剪贴板，你可以直接粘贴到工单或反馈系统。");
}

async function handleCopyRiskLinks() {
  const items = getCurrentTopRiskLinks();
  if (!items.length) {
    setStatus("当前没有可复制的危险链接列表。", true);
    return;
  }

  const text = items
    .map((item, index) => `${index + 1}. [${item.riskLevel || item.label || "可疑"}] 得分 ${Number(item.score || 0).toFixed(3)}\n${item.url || "-"}`)
    .join("\n\n");

  await navigator.clipboard.writeText(text);
  setStatus("已复制危险链接列表到剪贴板。");
}

async function handleOpenTopRisk() {
  const [first] = getCurrentTopRiskLinks();
  if (!first?.url) {
    setStatus("当前没有可直接打开的危险链接。", true);
    return;
  }
  chrome.tabs.create({ url: first.url });
  setStatus("已在新标签页打开最危险链接。");
}

async function handlePopupLoad() {
  await loadSettings();
  await renderHistory();
  await loadContextResult();
  updateSummaryActionState();

  const params = new URLSearchParams(window.location.search);
  const prefill = params.get("prefill");
  if (prefill && !dom.urlInput.value) {
    dom.urlInput.value = prefill;
  }

  if (!dom.urlInput.value) {
    try {
      await fillCurrentTabUrl();
    } catch (error) {
      if (hasUsableApiKey(currentSettings)) {
        setStatus("桌面端 API Key 已就绪，可以直接输入链接或点击检测。");
      } else {
        setStatus(error.message || "无法读取当前页面链接。");
      }
    }
  }
}

dom.detectBtn.addEventListener("click", async () => {
  try {
    await detectUrl(dom.urlInput.value, "quick");
  } catch (error) {
    setStatus(error.message || "检测失败。", true);
  }
});

dom.detectCurrentTabBtn.addEventListener("click", async () => {
  try {
    await detectCurrentTab();
  } catch (error) {
    setStatus(error.message || "当前页面检测失败。", true);
  }
});

dom.urlInput.addEventListener("keydown", async (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
    event.preventDefault();
    dom.detectBtn.click();
  }
});

dom.clearHistoryBtn.addEventListener("click", async () => {
  await storageRemove(HISTORY_STORAGE_KEY);
  await renderHistory();
  if (currentHistoryView === "desktop" || currentHistorySource === "desktop") {
    setStatus("已清空扩展本地记录。当前仍显示当前账号的桌面端正式历史。");
    return;
  }
  setStatus("扩展本地历史记录已清空。");
});

if (dom.refreshManagedBtn) {
  dom.refreshManagedBtn.addEventListener("click", async () => {
    try {
      await loadSettings();
      setStatus(
        currentSettings.statusMessage ||
          (hasUsableApiKey(currentSettings) ? "已重新读取桌面端状态。" : "已刷新状态，请稍后再试。"),
        !hasUsableApiKey(currentSettings)
      );
    } catch (error) {
      setStatus(
        isRuntimeBridgeError(error)
          ? "扩展后台暂未连接，请稍后再试或重新加载扩展。"
          : (error.message || "刷新状态失败。"),
        true
      );
    }
  });
}

dom.settingsBtn.addEventListener("click", openOptionsPage);
dom.reportBtn.addEventListener("click", async () => {
  try {
    await handleReport();
  } catch (error) {
    setStatus(error.message || "举报信息生成失败", true);
  }
});
dom.copyRiskLinksBtn.addEventListener("click", async () => {
  try {
    await handleCopyRiskLinks();
  } catch (error) {
    setStatus(error.message || "复制危险链接列表失败", true);
  }
});
dom.openTopRiskBtn.addEventListener("click", async () => {
  try {
    await handleOpenTopRisk();
  } catch (error) {
    setStatus(error.message || "打开最危险链接失败", true);
  }
});

handlePopupLoad().catch((error) => {
  console.error("popup init failed", error);
  setStatus(
    isRuntimeBridgeError(error)
      ? "扩展后台暂未连接，但你仍可刷新状态或重新加载扩展。"
      : (error.message || "插件初始化失败。"),
    true
  );
});
