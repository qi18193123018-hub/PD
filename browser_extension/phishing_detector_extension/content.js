const DEFAULT_SETTINGS = {
  autoScanLinks: true,
  pageToastEnabled: true,
  showSafePageToast: true,
  sensitiveMonitorEnabled: true,
  monitorDangerAlertEnabled: true,
  monitorGeolocationEnabled: true,
  monitorMediaEnabled: true,
  monitorNotificationEnabled: true,
  monitorClipboardEnabled: true,
  monitorSmsEnabled: true,
  monitorIpProbeEnabled: true,
  monitorWebRTCEnabled: true,
  markSafeLinks: false
};

const SETTINGS_STORAGE_KEY = "pdExtensionSettings";
const MANAGED_RUNTIME_STORAGE_KEY = "pdManagedRuntimeSettings";
const MANAGED_SETTINGS_URL = chrome.runtime.getURL("managed_config.json");
const SCAN_BATCH_SIZE = 24;
const MAX_CONCURRENT_CHECKS = 4;
const SUMMARY_WAIT_MS = 2600;

const queue = [];
const queuedUrls = new Set();
const processedUrls = new Map();
const pendingAnchors = new Map();

let runningCount = 0;
let currentSettings = { ...DEFAULT_SETTINGS };
let observer = null;
let mutationTimer = null;
let pageRiskToast = null;
let pageRiskToastTimer = null;
let pageRiskDetected = false;
let lastToastSignature = "";
let monitorPanel = null;
let monitorEvents = [];
let monitorDangerToast = null;
let monitorDangerToastTimer = null;
let lastMonitorDangerSignature = "";
let monitorStandbyTimer = null;
let monitorFilters = {
  severity: "all",
  category: "all"
};

const MONITOR_SETTING_BY_EVENT = {
  geolocation: "monitorGeolocationEnabled",
  "geolocation-watch": "monitorGeolocationEnabled",
  media: "monitorMediaEnabled",
  notification: "monitorNotificationEnabled",
  "clipboard-read": "monitorClipboardEnabled",
  "clipboard-write": "monitorClipboardEnabled",
  "sms-otp": "monitorSmsEnabled",
  "sms-open": "monitorSmsEnabled",
  "sms-link": "monitorSmsEnabled",
  "ip-probe": "monitorIpProbeEnabled",
  webrtc: "monitorWebRTCEnabled"
};

const MONITOR_CATEGORY_BY_EVENT = {
  geolocation: "location",
  "geolocation-watch": "location",
  media: "media",
  notification: "notification",
  "clipboard-read": "clipboard",
  "clipboard-write": "clipboard",
  "sms-otp": "sms",
  "sms-open": "sms",
  "sms-link": "sms",
  "ip-probe": "network",
  webrtc: "network"
};

const MONITOR_CATEGORY_LABELS = {
  all: "全部",
  location: "定位",
  media: "摄像头/麦克风",
  notification: "通知",
  clipboard: "剪贴板",
  sms: "短信验证码",
  network: "IP/网络"
};

const style = document.createElement("style");
style.textContent = `
  .pd-link-safe,
  .pd-link-suspicious,
  .pd-link-danger {
    position: relative !important;
    background: transparent !important;
    background-image: none !important;
    box-shadow: none !important;
    outline: none !important;
    border: 0 !important;
    text-decoration: inherit !important;
  }

  .pd-link-safe::after,
  .pd-link-suspicious::after,
  .pd-link-danger::after {
    content: "" !important;
    position: absolute !important;
    inset-inline-end: -4px !important;
    inset-block-start: -2px !important;
    inline-size: 8px !important;
    block-size: 8px !important;
    border-radius: 999px !important;
    box-shadow:
      0 0 0 1.5px rgba(8, 12, 24, 0.92),
      0 0 6px rgba(255, 255, 255, 0.08) !important;
    pointer-events: none !important;
    z-index: 2147483647 !important;
  }

  .pd-link-safe::after {
    background: rgba(49, 209, 123, 0.95) !important;
  }

  .pd-link-suspicious::after {
    background: rgba(255, 212, 90, 0.98) !important;
  }

  .pd-link-danger::after {
    background: rgba(255, 92, 125, 0.98) !important;
  }

  .pd-page-risk-toast {
    position: fixed !important;
    top: 18px !important;
    right: 18px !important;
    width: min(360px, calc(100vw - 36px)) !important;
    max-width: calc(100vw - 36px) !important;
    padding: 14px 16px !important;
    border-radius: 16px !important;
    color: #eef6ff !important;
    font-family: "Segoe UI", "Microsoft YaHei", sans-serif !important;
    background: rgba(10, 20, 38, 0.92) !important;
    border: 1px solid rgba(255, 255, 255, 0.12) !important;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.35) !important;
    backdrop-filter: blur(14px) !important;
    z-index: 2147483647 !important;
    line-height: 1.45 !important;
    transform: translateY(-12px) !important;
    opacity: 0 !important;
    transition: opacity 180ms ease, transform 180ms ease !important;
  }

  .pd-page-risk-toast.visible {
    opacity: 1 !important;
    transform: translateY(0) !important;
  }

  .pd-page-risk-toast.safe {
    border-color: rgba(49, 209, 123, 0.22) !important;
    background: rgba(10, 20, 38, 0.82) !important;
    box-shadow: 0 12px 28px rgba(10, 90, 44, 0.18) !important;
  }

  .pd-page-risk-toast.suspicious {
    border-color: rgba(255, 212, 90, 0.34) !important;
    box-shadow: 0 18px 46px rgba(133, 96, 7, 0.30) !important;
  }

  .pd-page-risk-toast.danger {
    border-color: rgba(255, 92, 125, 0.34) !important;
    box-shadow: 0 18px 46px rgba(140, 23, 49, 0.30) !important;
  }

  .pd-page-risk-toast-header {
    display: flex !important;
    align-items: center !important;
    justify-content: space-between !important;
    gap: 12px !important;
    margin-bottom: 8px !important;
  }

  .pd-page-risk-toast-title {
    display: flex !important;
    align-items: center !important;
    gap: 8px !important;
    font-size: 15px !important;
    font-weight: 700 !important;
  }

  .pd-page-risk-toast-dot {
    width: 10px !important;
    height: 10px !important;
    border-radius: 999px !important;
    flex: 0 0 auto !important;
  }

  .pd-page-risk-toast.safe .pd-page-risk-toast-dot {
    background: #31d17b !important;
  }

  .pd-page-risk-toast.suspicious .pd-page-risk-toast-dot {
    background: #ffd45a !important;
  }

  .pd-page-risk-toast.danger .pd-page-risk-toast-dot {
    background: #ff5c7d !important;
  }

  .pd-page-risk-toast-close {
    border: 0 !important;
    background: rgba(255, 255, 255, 0.08) !important;
    color: #eef6ff !important;
    border-radius: 999px !important;
    width: 28px !important;
    height: 28px !important;
    cursor: pointer !important;
    font-size: 16px !important;
    line-height: 1 !important;
  }

  .pd-page-risk-toast-desc {
    color: rgba(238, 246, 255, 0.88) !important;
    font-size: 13px !important;
    margin-bottom: 8px !important;
  }

  .pd-page-risk-toast-url {
    color: rgba(238, 246, 255, 0.82) !important;
    font-size: 13px !important;
    word-break: break-all !important;
    margin-bottom: 10px !important;
  }

  .pd-page-risk-toast-meta {
    display: grid !important;
    grid-template-columns: repeat(2, minmax(0, 1fr)) !important;
    gap: 10px !important;
  }

  .pd-page-risk-toast-meta-item {
    padding: 10px 12px !important;
    border-radius: 12px !important;
    background: rgba(255, 255, 255, 0.05) !important;
  }

  .pd-page-risk-toast-meta-item span {
    display: block !important;
    font-size: 12px !important;
    color: rgba(230, 242, 255, 0.72) !important;
    margin-bottom: 4px !important;
  }

  .pd-page-risk-toast-meta-item strong {
    display: block !important;
    font-size: 15px !important;
    color: #ffffff !important;
    word-break: break-word !important;
  }

  .pd-monitor-panel {
    position: fixed !important;
    right: 18px !important;
    bottom: 18px !important;
    width: min(380px, calc(100vw - 36px)) !important;
    max-width: calc(100vw - 36px) !important;
    padding: 14px 16px !important;
    border-radius: 18px !important;
    border: 1px solid rgba(111, 184, 255, 0.18) !important;
    background: rgba(8, 16, 31, 0.92) !important;
    color: #eef6ff !important;
    box-shadow: 0 18px 46px rgba(0, 0, 0, 0.35) !important;
    backdrop-filter: blur(14px) !important;
    font-family: "Segoe UI", "Microsoft YaHei", sans-serif !important;
    z-index: 2147483647 !important;
    opacity: 0 !important;
    transform: translateY(10px) !important;
    transition: opacity 180ms ease, transform 180ms ease !important;
    pointer-events: none !important;
  }

  .pd-monitor-panel.visible {
    opacity: 1 !important;
    transform: translateY(0) !important;
    pointer-events: auto !important;
  }

  .pd-monitor-panel-header {
    display: flex !important;
    align-items: center !important;
    justify-content: space-between !important;
    gap: 12px !important;
    margin-bottom: 10px !important;
  }

  .pd-monitor-panel-header-main {
    min-width: 0 !important;
    flex: 1 1 auto !important;
  }

  .pd-monitor-panel-title {
    margin: 0 !important;
    font-size: 15px !important;
    font-weight: 800 !important;
  }

  .pd-monitor-panel-subtitle {
    margin: 4px 0 0 !important;
    color: rgba(238, 246, 255, 0.7) !important;
    font-size: 12px !important;
  }

  .pd-monitor-panel-close {
    border: 0 !important;
    width: 28px !important;
    height: 28px !important;
    border-radius: 999px !important;
    cursor: pointer !important;
    background: rgba(255, 255, 255, 0.08) !important;
    color: #eef6ff !important;
    font-size: 16px !important;
    line-height: 1 !important;
  }

  .pd-monitor-event-list {
    display: grid !important;
    gap: 10px !important;
    max-height: 240px !important;
    overflow: auto !important;
  }

  .pd-monitor-summary {
    display: flex !important;
    flex-wrap: wrap !important;
    gap: 8px !important;
    margin: 10px 0 12px !important;
  }

  .pd-monitor-summary-chip,
  .pd-monitor-filter-chip {
    display: inline-flex !important;
    align-items: center !important;
    gap: 6px !important;
    min-height: 28px !important;
    padding: 0 10px !important;
    border-radius: 999px !important;
    font-size: 12px !important;
    font-weight: 700 !important;
    background: rgba(255, 255, 255, 0.06) !important;
    color: rgba(238, 246, 255, 0.9) !important;
    border: 0 !important;
  }

  .pd-monitor-filter-chip {
    cursor: pointer !important;
    transition: transform 120ms ease, background 120ms ease, color 120ms ease !important;
  }

  .pd-monitor-filter-chip:hover {
    transform: translateY(-1px) !important;
  }

  .pd-monitor-filter-chip.active {
    box-shadow: inset 0 0 0 1px rgba(139, 212, 255, 0.24) !important;
    background: rgba(139, 212, 255, 0.18) !important;
    color: #f4f8ff !important;
  }

  .pd-monitor-summary-chip.danger {
    background: rgba(255, 92, 125, 0.16) !important;
    color: #ff9aad !important;
  }

  .pd-monitor-summary-chip.suspicious {
    background: rgba(255, 212, 90, 0.16) !important;
    color: #ffd45a !important;
  }

  .pd-monitor-summary-chip.warn {
    background: rgba(111, 184, 255, 0.16) !important;
    color: #8bd4ff !important;
  }

  .pd-monitor-filter-group {
    display: grid !important;
    gap: 8px !important;
    margin: 0 0 12px !important;
  }

  .pd-monitor-filter-label {
    font-size: 11px !important;
    color: rgba(238, 246, 255, 0.62) !important;
    letter-spacing: 0.04em !important;
  }

  .pd-monitor-filter-row {
    display: flex !important;
    flex-wrap: wrap !important;
    gap: 8px !important;
  }

  .pd-monitor-empty {
    padding: 14px 12px !important;
    border-radius: 14px !important;
    background: rgba(255, 255, 255, 0.04) !important;
    color: rgba(238, 246, 255, 0.72) !important;
    font-size: 12px !important;
    line-height: 1.6 !important;
  }

  .pd-monitor-actions {
    display: flex !important;
    flex-wrap: wrap !important;
    gap: 8px !important;
    margin: 0 0 12px !important;
  }

  .pd-monitor-action-btn {
    min-height: 32px !important;
    padding: 0 12px !important;
    border-radius: 999px !important;
    border: 0 !important;
    background: rgba(255, 255, 255, 0.08) !important;
    color: #eef6ff !important;
    font-size: 12px !important;
    font-weight: 700 !important;
    cursor: pointer !important;
  }

  .pd-monitor-action-btn:hover {
    transform: translateY(-1px) !important;
  }

  .pd-monitor-action-status {
    margin: 0 0 12px !important;
    color: rgba(238, 246, 255, 0.72) !important;
    font-size: 12px !important;
    line-height: 1.5 !important;
  }

  .pd-monitor-action-status.success {
    color: #8ff0b8 !important;
  }

  .pd-monitor-action-status.error {
    color: #ffb8c3 !important;
  }

  .pd-monitor-danger-toast {
    position: fixed !important;
    right: 18px !important;
    bottom: min(420px, calc(100vh - 180px)) !important;
    width: min(340px, calc(100vw - 36px)) !important;
    max-width: calc(100vw - 36px) !important;
    padding: 14px 16px !important;
    border-radius: 16px !important;
    border: 1px solid rgba(255, 92, 125, 0.32) !important;
    background: rgba(38, 8, 19, 0.94) !important;
    color: #fff4f7 !important;
    box-shadow: 0 18px 44px rgba(120, 19, 46, 0.38) !important;
    backdrop-filter: blur(12px) !important;
    font-family: "Segoe UI", "Microsoft YaHei", sans-serif !important;
    z-index: 2147483647 !important;
    opacity: 0 !important;
    transform: translateY(10px) !important;
    transition: opacity 180ms ease, transform 180ms ease !important;
  }

  .pd-monitor-danger-toast.visible {
    opacity: 1 !important;
    transform: translateY(0) !important;
  }

  .pd-monitor-danger-toast-header {
    display: flex !important;
    align-items: center !important;
    justify-content: space-between !important;
    gap: 12px !important;
    margin-bottom: 8px !important;
  }

  .pd-monitor-danger-toast-title {
    font-size: 15px !important;
    font-weight: 800 !important;
  }

  .pd-monitor-danger-toast-close {
    border: 0 !important;
    width: 26px !important;
    height: 26px !important;
    border-radius: 999px !important;
    cursor: pointer !important;
    background: rgba(255, 255, 255, 0.08) !important;
    color: #fff4f7 !important;
    font-size: 15px !important;
    line-height: 1 !important;
  }

  .pd-monitor-danger-toast-body {
    font-size: 13px !important;
    line-height: 1.6 !important;
    color: rgba(255, 244, 247, 0.92) !important;
    word-break: break-word !important;
  }

  .pd-monitor-event {
    padding: 10px 12px !important;
    border-radius: 14px !important;
    background: rgba(255, 255, 255, 0.04) !important;
    border: 1px solid rgba(255, 255, 255, 0.07) !important;
  }

  .pd-monitor-event.danger {
    border-color: rgba(255, 92, 125, 0.22) !important;
    background: rgba(255, 92, 125, 0.06) !important;
  }

  .pd-monitor-event.suspicious {
    border-color: rgba(255, 212, 90, 0.24) !important;
    background: rgba(255, 212, 90, 0.06) !important;
  }

  .pd-monitor-event.warn {
    border-color: rgba(111, 184, 255, 0.22) !important;
    background: rgba(111, 184, 255, 0.06) !important;
  }

  .pd-monitor-event-row {
    display: flex !important;
    align-items: center !important;
    justify-content: space-between !important;
    gap: 10px !important;
    margin-bottom: 6px !important;
  }

  .pd-monitor-event-title {
    font-size: 14px !important;
    font-weight: 700 !important;
    color: #f4f8ff !important;
  }

  .pd-monitor-event-badge {
    display: inline-flex !important;
    align-items: center !important;
    min-height: 22px !important;
    padding: 0 8px !important;
    border-radius: 999px !important;
    font-size: 11px !important;
    font-weight: 700 !important;
  }

  .pd-monitor-event-badge.danger {
    background: rgba(255, 92, 125, 0.16) !important;
    color: #ff9aad !important;
  }

  .pd-monitor-event-badge.suspicious {
    background: rgba(255, 212, 90, 0.16) !important;
    color: #ffd45a !important;
  }

  .pd-monitor-event-badge.warn {
    background: rgba(111, 184, 255, 0.16) !important;
    color: #8bd4ff !important;
  }

  .pd-monitor-event-time {
    font-size: 11px !important;
    color: rgba(238, 246, 255, 0.6) !important;
    white-space: nowrap !important;
  }

  .pd-monitor-event-meta {
    margin-bottom: 6px !important;
  }

  .pd-monitor-event-detail {
    font-size: 12px !important;
    line-height: 1.5 !important;
    color: rgba(238, 246, 255, 0.82) !important;
    word-break: break-word !important;
  }
`;
document.documentElement.appendChild(style);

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

function isRuntimeBridgeError(error) {
  const message = String(error?.message || error || "");
  return (
    message.includes("Receiving end does not exist") ||
    message.includes("Could not establish connection") ||
    message.includes("The message port closed before a response was received")
  );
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

async function readManagedSettingsFallback() {
  try {
    const response = await fetch(`${MANAGED_SETTINGS_URL}?t=${Date.now()}`, {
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

async function buildLocalSettingsSnapshot() {
  const stored = await storageGet([SETTINGS_STORAGE_KEY, MANAGED_RUNTIME_STORAGE_KEY]);
  const managedRuntime = stored[MANAGED_RUNTIME_STORAGE_KEY] || {};
  const managed = await readManagedSettingsFallback();
  const persistedSettings = {
    ...(stored[SETTINGS_STORAGE_KEY] || {})
  };
  const managedSnapshot =
    managed && Object.keys(managed).length
      ? managed
      : managedRuntime;

  if (managedSnapshot.managed) {
    ["apiBaseUrl", "apiKey", "reportUrl"].forEach((key) => {
      if (key in persistedSettings) {
        delete persistedSettings[key];
      }
    });
  }

  return {
    ...DEFAULT_SETTINGS,
    apiBaseUrl: "http://127.0.0.1:8787",
    apiKey: "",
    reportUrl: "",
    ...persistedSettings,
    ...managedSnapshot,
    managedByDesktop: Boolean(managedSnapshot.managed),
    managedUsername: managedSnapshot.managedUsername || "",
    maskedManagedApiKey: managedSnapshot.maskedApiKey || (managedSnapshot.apiKey ? maskApiKey(managedSnapshot.apiKey) : "")
  };
}

function normalizeAnchorUrl(anchor) {
  if (!anchor?.href) {
    return "";
  }
  try {
    const url = new URL(anchor.href, window.location.href);
    if (!/^https?:$/i.test(url.protocol)) {
      return "";
    }
    return url.toString();
  } catch (_error) {
    return "";
  }
}

function collectHttpAnchors(root = document) {
  const anchors = [];
  const found = root.querySelectorAll ? root.querySelectorAll("a[href]") : [];
  for (const anchor of found) {
    const url = normalizeAnchorUrl(anchor);
    if (url) {
      anchors.push(anchor);
    }
  }
  return anchors;
}

function collectAnchorsForAutoScan(root = document) {
  if (!currentSettings.autoScanLinks) {
    return [];
  }
  return collectHttpAnchors(root);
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

function getRiskScore(payload) {
  return Number(payload?.result?.final_score ?? payload?.result?.total_score ?? payload?.result?.score ?? 0);
}

function getPageToastDuration(state) {
  if (state === "danger") {
    return 10000;
  }
  if (state === "suspicious") {
    return 8000;
  }
  return 6500;
}

function ensurePageRiskToast() {
  if (pageRiskToast?.isConnected) {
    return pageRiskToast;
  }

  pageRiskToast = document.createElement("aside");
  pageRiskToast.className = "pd-page-risk-toast";
  pageRiskToast.innerHTML = `
    <div class="pd-page-risk-toast-header">
      <div class="pd-page-risk-toast-title">
        <span class="pd-page-risk-toast-dot"></span>
        <span class="pd-page-risk-toast-title-text">页面安全提示</span>
      </div>
      <button class="pd-page-risk-toast-close" type="button" aria-label="关闭">×</button>
    </div>
    <div class="pd-page-risk-toast-desc"></div>
    <div class="pd-page-risk-toast-url"></div>
    <div class="pd-page-risk-toast-meta">
      <div class="pd-page-risk-toast-meta-item">
        <span>风险等级</span>
        <strong class="pd-toast-risk-level">-</strong>
      </div>
      <div class="pd-page-risk-toast-meta-item">
        <span>综合得分</span>
        <strong class="pd-toast-risk-score">-</strong>
      </div>
    </div>
  `;
  pageRiskToast.querySelector(".pd-page-risk-toast-close")?.addEventListener("click", () => {
    hidePageRiskToast();
  });
  document.documentElement.appendChild(pageRiskToast);
  return pageRiskToast;
}

function hidePageRiskToast() {
  if (!pageRiskToast) {
    return;
  }
  pageRiskToast.classList.remove("visible");
  if (pageRiskToastTimer) {
    clearTimeout(pageRiskToastTimer);
    pageRiskToastTimer = null;
  }
}

function showPageRiskToast(payload) {
  if (!payload?.url) {
    return;
  }

  const classification = classifyResult(payload.result || {});
  if (!currentSettings.pageToastEnabled) {
    return;
  }
  if (classification.state === "safe" && !currentSettings.showSafePageToast) {
    return;
  }
  const riskLevel = payload?.result?.risk_level || payload?.result?.riskLevel || classification.label;
  const score = getRiskScore(payload).toFixed(3);
  const signature = `${payload.url}::${classification.state}::${score}`;
  if (signature === lastToastSignature && pageRiskToast?.classList.contains("visible")) {
    return;
  }
  lastToastSignature = signature;
  const host = (() => {
    try {
      return new URL(payload.url).host || payload.url;
    } catch (_error) {
      return payload.url;
    }
  })();
  const statusText = payload?.result?.status_text || "";
  const toast = ensurePageRiskToast();
  toast.classList.remove("safe", "suspicious", "danger");
  toast.classList.add(classification.state);
  toast.querySelector(".pd-page-risk-toast-title-text").textContent = `页面安全提示：${classification.label}`;
  toast.querySelector(".pd-page-risk-toast-desc").textContent =
    classification.state === "danger"
      ? "当前页面风险较高，请谨慎输入账号、密码或验证码。"
      : classification.state === "suspicious"
        ? "当前页面存在可疑信号，建议先核对域名和证书信息。"
        : "当前页面暂未发现明显钓鱼风险。";
  toast.querySelector(".pd-page-risk-toast-url").textContent = host;
  toast.querySelector(".pd-toast-risk-level").textContent = riskLevel;
  toast.querySelector(".pd-toast-risk-score").textContent = score;
  toast.title = statusText || "";

  requestAnimationFrame(() => {
    toast.classList.add("visible");
  });

  if (pageRiskToastTimer) {
    clearTimeout(pageRiskToastTimer);
  }
  pageRiskToastTimer = window.setTimeout(() => {
    hidePageRiskToast();
  }, getPageToastDuration(classification.state));
}

function injectPageMonitorScript() {
  if (document.documentElement.dataset.pdMonitorInjected === "1") {
    return;
  }
  document.documentElement.dataset.pdMonitorInjected = "1";
  const script = document.createElement("script");
  script.src = chrome.runtime.getURL("page_monitor.js");
  script.async = false;
  script.onload = () => script.remove();
  script.onerror = () => script.remove();
  (document.head || document.documentElement).appendChild(script);
}

function formatMonitorTime(timestamp) {
  try {
    return new Date(timestamp || Date.now()).toLocaleTimeString("zh-CN", {
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
  } catch (_error) {
    return "";
  }
}

function ensureMonitorPanel() {
  if (monitorPanel?.isConnected) {
    return monitorPanel;
  }

  monitorPanel = document.createElement("aside");
  monitorPanel.className = "pd-monitor-panel";
  monitorPanel.innerHTML = `
    <div class="pd-monitor-panel-header">
      <div class="pd-monitor-panel-header-main">
        <h3 class="pd-monitor-panel-title">网站敏感行为监控</h3>
        <p class="pd-monitor-panel-subtitle">实时记录页面对敏感能力的调用请求</p>
      </div>
      <button class="pd-monitor-panel-close" type="button" aria-label="关闭">×</button>
    </div>
    <div class="pd-monitor-summary"></div>
    <div class="pd-monitor-filter-group">
      <div class="pd-monitor-filter-label">风险筛选</div>
      <div class="pd-monitor-filter-row pd-monitor-severity-filters"></div>
    </div>
    <div class="pd-monitor-filter-group">
      <div class="pd-monitor-filter-label">行为类型</div>
      <div class="pd-monitor-filter-row pd-monitor-category-filters"></div>
    </div>
    <div class="pd-monitor-actions">
      <button class="pd-monitor-action-btn pd-monitor-export-btn" type="button">导出本页行为记录</button>
      <button class="pd-monitor-action-btn pd-monitor-copy-btn" type="button">复制高危行为摘要</button>
      <button class="pd-monitor-action-btn pd-monitor-clear-btn" type="button">清空本页监控记录</button>
    </div>
    <div class="pd-monitor-action-status">可以按风险或行为类型筛选后，再导出或复制摘要。</div>
    <div class="pd-monitor-empty">当前筛选条件下还没有监控记录。</div>
    <div class="pd-monitor-event-list"></div>
  `;
  monitorPanel.querySelector(".pd-monitor-panel-close")?.addEventListener("click", () => {
    monitorPanel.classList.remove("visible");
  });
  monitorPanel.addEventListener("click", (event) => {
    const chip = event.target?.closest?.(".pd-monitor-filter-chip");
    if (chip) {
      const type = chip.getAttribute("data-filter-type");
      const value = chip.getAttribute("data-filter-value") || "all";
      if (!type || !["severity", "category"].includes(type)) {
        return;
      }
      monitorFilters[type] = value;
      renderMonitorPanel();
      return;
    }

    if (event.target?.closest?.(".pd-monitor-export-btn")) {
      exportMonitorEvents();
      return;
    }

    if (event.target?.closest?.(".pd-monitor-copy-btn")) {
      void copyDangerSummary();
      return;
    }

    if (event.target?.closest?.(".pd-monitor-clear-btn")) {
      clearMonitorEvents();
    }
  });
  document.documentElement.appendChild(monitorPanel);
  return monitorPanel;
}

function isMonitorEventEnabled(eventType = "") {
  if (!currentSettings.sensitiveMonitorEnabled) {
    return false;
  }
  const settingKey = MONITOR_SETTING_BY_EVENT[String(eventType || "").trim()];
  if (!settingKey) {
    return true;
  }
  return currentSettings[settingKey] !== false;
}

function getVisibleMonitorEvents() {
  return monitorEvents.filter((event) => isMonitorEventEnabled(event.type));
}

function getEventCategory(eventType = "") {
  return MONITOR_CATEGORY_BY_EVENT[String(eventType || "").trim()] || "other";
}

function applyMonitorFilters(events = []) {
  return events.filter((event) => {
    const severity = event.severity || "warn";
    if (monitorFilters.severity !== "all" && severity !== monitorFilters.severity) {
      return false;
    }
    if (monitorFilters.category !== "all" && getEventCategory(event.type) !== monitorFilters.category) {
      return false;
    }
    return true;
  });
}

function buildSeverityFilterMarkup(counts) {
  const items = [
    { key: "all", label: `全部 ${counts.total}` },
    { key: "danger", label: `高危 ${counts.danger}` },
    { key: "suspicious", label: `中危 ${counts.suspicious}` },
    { key: "warn", label: `一般 ${counts.warn}` }
  ];
  return items
    .map(
      (item) =>
        `<button class="pd-monitor-filter-chip${monitorFilters.severity === item.key ? " active" : ""}" type="button" data-filter-type="severity" data-filter-value="${item.key}">${item.label}</button>`
    )
    .join("");
}

function buildCategoryFilterMarkup(events = []) {
  const counts = {
    all: events.length,
    location: 0,
    media: 0,
    notification: 0,
    clipboard: 0,
    sms: 0,
    network: 0
  };
  events.forEach((event) => {
    const category = getEventCategory(event.type);
    if (Object.prototype.hasOwnProperty.call(counts, category)) {
      counts[category] += 1;
    }
  });
  return Object.entries(MONITOR_CATEGORY_LABELS)
    .map(([key, label]) => {
      const count = counts[key] || 0;
      return `<button class="pd-monitor-filter-chip${monitorFilters.category === key ? " active" : ""}" type="button" data-filter-type="category" data-filter-value="${key}">${label} ${count}</button>`;
    })
    .join("");
}

function setMonitorActionStatus(message, type = "") {
  const panel = ensureMonitorPanel();
  const status = panel.querySelector(".pd-monitor-action-status");
  if (!status) {
    return;
  }
  status.textContent = message;
  status.classList.remove("success", "error");
  if (type) {
    status.classList.add(type);
  }
}

function showMonitorStandbyHint() {
  if (!currentSettings.sensitiveMonitorEnabled) {
    return;
  }
  const panel = ensureMonitorPanel();
  const empty = panel.querySelector(".pd-monitor-empty");
  const list = panel.querySelector(".pd-monitor-event-list");
  const summary = panel.querySelector(".pd-monitor-summary");
  const severityFilters = panel.querySelector(".pd-monitor-severity-filters");
  const categoryFilters = panel.querySelector(".pd-monitor-category-filters");
  if (summary) {
    summary.innerHTML = `
      <span class="pd-monitor-summary-chip warn">监控已开启</span>
      <span class="pd-monitor-summary-chip suspicious">等待页面行为</span>
    `;
  }
  if (severityFilters) {
    severityFilters.innerHTML = "";
  }
  if (categoryFilters) {
    categoryFilters.innerHTML = "";
  }
  if (list) {
    list.innerHTML = "";
  }
  if (empty) {
    empty.style.display = "block";
    empty.textContent = "行为监控已开启，当前页面暂未发现定位、摄像头、短信验证码或网络探测等敏感行为。";
  }
  setMonitorActionStatus("行为监控已启动，检测到敏感行为后会自动升级提示。");
  requestAnimationFrame(() => {
    panel.classList.add("visible");
  });
  if (monitorStandbyTimer) {
    clearTimeout(monitorStandbyTimer);
  }
  monitorStandbyTimer = window.setTimeout(() => {
    if (monitorEvents.length === 0) {
      panel.classList.remove("visible");
    }
  }, 9000);
}

function getCurrentMonitorEventsForExport() {
  return applyMonitorFilters(getVisibleMonitorEvents());
}

function ensureMonitorDangerToast() {
  if (monitorDangerToast?.isConnected) {
    return monitorDangerToast;
  }
  monitorDangerToast = document.createElement("aside");
  monitorDangerToast.className = "pd-monitor-danger-toast";
  monitorDangerToast.innerHTML = `
    <div class="pd-monitor-danger-toast-header">
      <div class="pd-monitor-danger-toast-title">高危行为提醒</div>
      <button class="pd-monitor-danger-toast-close" type="button" aria-label="关闭">×</button>
    </div>
    <div class="pd-monitor-danger-toast-body"></div>
  `;
  monitorDangerToast.querySelector(".pd-monitor-danger-toast-close")?.addEventListener("click", () => {
    hideMonitorDangerToast();
  });
  document.documentElement.appendChild(monitorDangerToast);
  return monitorDangerToast;
}

function hideMonitorDangerToast() {
  if (!monitorDangerToast) {
    return;
  }
  monitorDangerToast.classList.remove("visible");
  if (monitorDangerToastTimer) {
    clearTimeout(monitorDangerToastTimer);
    monitorDangerToastTimer = null;
  }
}

function showMonitorDangerToast(eventPayload = {}) {
  if (!currentSettings.monitorDangerAlertEnabled) {
    return;
  }
  if ((eventPayload.severity || "warn") !== "danger") {
    return;
  }
  const signature = `${eventPayload.type || "danger"}::${eventPayload.detail || ""}`;
  if (signature === lastMonitorDangerSignature && monitorDangerToast?.classList.contains("visible")) {
    return;
  }
  lastMonitorDangerSignature = signature;
  const toast = ensureMonitorDangerToast();
  const body = toast.querySelector(".pd-monitor-danger-toast-body");
  body.textContent = `${eventPayload.title || "检测到高危行为"}：${eventPayload.detail || "当前页面触发了高危敏感行为。"} `;
  requestAnimationFrame(() => {
    toast.classList.add("visible");
  });
  if (monitorDangerToastTimer) {
    clearTimeout(monitorDangerToastTimer);
  }
  monitorDangerToastTimer = window.setTimeout(() => {
    hideMonitorDangerToast();
  }, 9000);
}

function clearMonitorEvents() {
  monitorEvents = [];
  monitorFilters = {
    severity: "all",
    category: "all"
  };
  hideMonitorDangerToast();
  if (monitorPanel?.isConnected) {
    monitorPanel.classList.remove("visible");
  }
  setMonitorActionStatus("已清空本页监控记录。", "success");
}

function buildDangerSummaryText() {
  const dangerEvents = getVisibleMonitorEvents().filter((event) => event.severity === "danger");
  if (!dangerEvents.length) {
    return "";
  }
  const pageTitle = document.title || "未命名页面";
  const url = window.location.href;
  const lines = [
    `页面标题：${pageTitle}`,
    `页面地址：${url}`,
    `高危行为数量：${dangerEvents.length}`,
    ""
  ];
  dangerEvents.forEach((event, index) => {
    lines.push(`${index + 1}. ${event.title || "高危行为"}`);
    lines.push(`时间：${formatMonitorTime(event.timestamp)}`);
    lines.push(`说明：${event.detail || "页面触发了高危敏感能力调用。"}`);
    lines.push("");
  });
  return lines.join("\n").trim();
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "readonly");
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  document.body.appendChild(textarea);
  textarea.select();
  const success = document.execCommand("copy");
  textarea.remove();
  if (!success) {
    throw new Error("浏览器未允许复制到剪贴板。");
  }
}

async function copyDangerSummary() {
  const summaryText = buildDangerSummaryText();
  if (!summaryText) {
    setMonitorActionStatus("当前页面还没有高危行为记录可复制。", "error");
    return;
  }
  try {
    await copyTextToClipboard(summaryText);
    setMonitorActionStatus("已复制高危行为摘要，可直接粘贴到工单或聊天窗口。", "success");
  } catch (error) {
    setMonitorActionStatus(error?.message || "复制失败，请稍后再试。", "error");
  }
}

function exportMonitorEvents() {
  const events = getCurrentMonitorEventsForExport();
  if (!events.length) {
    setMonitorActionStatus("当前筛选条件下没有可导出的行为记录。", "error");
    return;
  }
  const payload = {
    pageTitle: document.title || "",
    pageUrl: window.location.href,
    exportedAt: new Date().toISOString(),
    filter: { ...monitorFilters },
    total: events.length,
    events: events.map((event) => ({
      title: event.title || "",
      type: event.type || "",
      severity: event.severity || "warn",
      category: getEventCategory(event.type),
      time: formatMonitorTime(event.timestamp),
      timestamp: event.timestamp || Date.now(),
      detail: event.detail || ""
    }))
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
  const blobUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = blobUrl;
  anchor.download = `pd-monitor-${Date.now()}.json`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  setMonitorActionStatus(`已导出 ${events.length} 条行为记录。`, "success");
}

function renderMonitorPanel() {
  const sourceEvents = getVisibleMonitorEvents();
  if (!currentSettings.sensitiveMonitorEnabled || !sourceEvents.length) {
    if (monitorPanel?.isConnected) {
      monitorPanel.classList.remove("visible");
    }
    return;
  }

  const visibleEvents = applyMonitorFilters(sourceEvents);
  const panel = ensureMonitorPanel();
  const summary = panel.querySelector(".pd-monitor-summary");
  const severityFilters = panel.querySelector(".pd-monitor-severity-filters");
  const categoryFilters = panel.querySelector(".pd-monitor-category-filters");
  const empty = panel.querySelector(".pd-monitor-empty");
  const list = panel.querySelector(".pd-monitor-event-list");
  const counts = {
    total: sourceEvents.length,
    danger: sourceEvents.filter((event) => event.severity === "danger").length,
    suspicious: sourceEvents.filter((event) => event.severity === "suspicious").length,
    warn: sourceEvents.filter((event) => !event.severity || event.severity === "warn").length
  };
  summary.innerHTML = `
    <span class="pd-monitor-summary-chip danger">高危 ${counts.danger}</span>
    <span class="pd-monitor-summary-chip suspicious">中危 ${counts.suspicious}</span>
    <span class="pd-monitor-summary-chip warn">一般 ${counts.warn}</span>
  `;
  severityFilters.innerHTML = buildSeverityFilterMarkup(counts);
  categoryFilters.innerHTML = buildCategoryFilterMarkup(sourceEvents);
  list.innerHTML = "";
  empty.style.display = visibleEvents.length ? "none" : "block";
  if (!visibleEvents.length) {
    panel.classList.add("visible");
    return;
  }
  const fragment = document.createDocumentFragment();
  visibleEvents.slice(0, 8).forEach((event) => {
    const severity = event.severity || "warn";
    const badgeText = severity === "danger" ? "高危" : severity === "suspicious" ? "中危" : "一般";
    const item = document.createElement("div");
    item.className = `pd-monitor-event ${severity}`;
    item.innerHTML = `
      <div class="pd-monitor-event-row">
        <span class="pd-monitor-event-title">${event.title || "敏感行为"}</span>
        <span class="pd-monitor-event-badge ${severity}">${badgeText}</span>
      </div>
      <div class="pd-monitor-event-meta">
        <span class="pd-monitor-event-time">${formatMonitorTime(event.timestamp)}</span>
      </div>
      <div class="pd-monitor-event-detail">${event.detail || "页面触发了一个敏感能力调用。"}</div>
    `;
    fragment.appendChild(item);
  });
  list.appendChild(fragment);
  panel.classList.add("visible");
}

function addSensitiveMonitorEvent(eventPayload = {}) {
  if (!isMonitorEventEnabled(eventPayload.type)) {
    return;
  }

  const signature = `${eventPayload.type || "event"}::${eventPayload.detail || ""}`;
  const existing = monitorEvents[0];
  if (existing && existing.signature === signature && Date.now() - existing.timestamp < 4000) {
    return;
  }

  monitorEvents.unshift({
    signature,
    type: eventPayload.type || "generic",
    title: eventPayload.title || "敏感行为提醒",
    detail: eventPayload.detail || "页面触发了敏感能力调用。",
    severity: eventPayload.severity || "warn",
    timestamp: eventPayload.timestamp || Date.now()
  });
  monitorEvents = monitorEvents.slice(0, 12);
  showMonitorDangerToast(eventPayload);
  renderMonitorPanel();
}

async function detectCurrentPageRisk() {
  if (pageRiskDetected) {
    return;
  }
  pageRiskDetected = true;

  if (!/^https?:/i.test(window.location.href)) {
    return;
  }

  try {
    const settings = await buildLocalSettingsSnapshot();
    currentSettings = {
      ...DEFAULT_SETTINGS,
      ...settings
    };
    if (!currentSettings.pageToastEnabled) {
      return;
    }
    if (!settings.apiKey) {
      return;
    }

    const endpoint = new URL("/api/v1/detect", settings.apiBaseUrl || "http://127.0.0.1:8787").toString();
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": settings.apiKey
      },
      body: JSON.stringify({
        url: window.location.href,
        analysis_profile: "quick",
        save_history: false,
        client_source: "browser_extension_navigation",
        page_title: document.title || ""
      })
    });
    if (!response.ok) {
      return;
    }
    const payload = await response.json();
    showPageRiskToast({
      url: payload.url || window.location.href,
      result: payload.result || {}
    });
  } catch (_error) {
    // Ignore. The page toast should never block the page itself.
  }
}

function removeMark(anchor) {
  anchor.classList.remove("pd-link-safe", "pd-link-suspicious", "pd-link-danger");
  delete anchor.dataset.pdRisk;
  delete anchor.dataset.pdRiskState;
  delete anchor.dataset.pdRiskScore;
}

function applyMark(anchor, payload) {
  removeMark(anchor);

  const classification = classifyResult(payload?.result || {});
  if (classification.state === "safe" && !currentSettings.markSafeLinks) {
    return;
  }

  anchor.classList.add(`pd-link-${classification.state}`);
  anchor.dataset.pdRisk = classification.label;
  anchor.dataset.pdRiskState = classification.state;
  anchor.dataset.pdRiskScore = getRiskScore(payload).toFixed(3);

  const riskLevel = payload?.result?.risk_level || payload?.result?.riskLevel || classification.label;
  anchor.title = `Phishing Detector：${classification.label}（风险等级：${riskLevel}，得分：${getRiskScore(payload).toFixed(3)}）\n${anchor.href}`;
}

function enqueueAnchors(anchors) {
  anchors.forEach((anchor) => {
    const url = normalizeAnchorUrl(anchor);
    if (!url) {
      return;
    }

    const existing = processedUrls.get(url);
    if (existing) {
      applyMark(anchor, existing);
      return;
    }

    const bucket = pendingAnchors.get(url) || new Set();
    bucket.add(anchor);
    pendingAnchors.set(url, bucket);

    if (queuedUrls.has(url)) {
      return;
    }

    queue.push({ url, anchor });
    queuedUrls.add(url);
  });

  drainQueue();
}

async function detectLink(url) {
  const response = await sendRuntimeMessage({
    type: "detect-url",
    payload: {
      url,
      analysisProfile: "quick",
      source: "content",
      clientSource: "browser_extension_content",
      saveHistory: false
    }
  });

  if (!response?.ok) {
    return null;
  }
  return response;
}

async function workNext() {
  if (!queue.length || runningCount >= MAX_CONCURRENT_CHECKS) {
    return;
  }

  const task = queue.shift();
  if (!task) {
    return;
  }

  runningCount += 1;
  try {
    const result = await detectLink(task.url);
    if (result) {
      processedUrls.set(task.url, result);
      const anchors = pendingAnchors.get(task.url) || new Set([task.anchor]);
      anchors.forEach((anchor) => applyMark(anchor, result));
    }
  } catch (error) {
    console.debug("Phishing Detector content scan skipped", error.message);
  } finally {
    queuedUrls.delete(task.url);
    pendingAnchors.delete(task.url);
    runningCount -= 1;
    drainQueue();
  }
}

function drainQueue() {
  while (queue.length && runningCount < MAX_CONCURRENT_CHECKS) {
    void workNext();
  }
}

function scanDocumentInBatches(root = document, { force = false } = {}) {
  const anchors = force ? collectHttpAnchors(root) : collectAnchorsForAutoScan(root);
  if (!anchors.length) {
    return [];
  }

  for (let index = 0; index < anchors.length; index += SCAN_BATCH_SIZE) {
    enqueueAnchors(anchors.slice(index, index + SCAN_BATCH_SIZE));
  }
  return anchors;
}

function waitForQueueIdle(timeoutMs = SUMMARY_WAIT_MS) {
  return new Promise((resolve) => {
    const start = Date.now();
    const timer = window.setInterval(() => {
      if ((queue.length === 0 && runningCount === 0) || Date.now() - start >= timeoutMs) {
        clearInterval(timer);
        resolve();
      }
    }, 80);
  });
}

async function buildPageSummary() {
  const anchors = scanDocumentInBatches(document, { force: true });
  await waitForQueueIdle();

  const uniqueMap = new Map();
  let dangerCount = 0;
  let suspiciousCount = 0;
  let safeCount = 0;

  anchors.forEach((anchor) => {
    const url = normalizeAnchorUrl(anchor);
    if (!url) {
      return;
    }

    const payload = processedUrls.get(url);
    if (!payload) {
      return;
    }

    const classification = classifyResult(payload.result || {});
    const score = getRiskScore(payload);
    if (classification.state === "danger") {
      dangerCount += 1;
    } else if (classification.state === "suspicious") {
      suspiciousCount += 1;
    } else {
      safeCount += 1;
    }

    const existing = uniqueMap.get(url);
    if (!existing || score > existing.score) {
      uniqueMap.set(url, {
        url,
        state: classification.state,
        label: classification.label,
        riskLevel: payload.result?.risk_level || payload.result?.riskLevel || classification.label,
        score
      });
    }
  });

  const severityRank = { danger: 2, suspicious: 1, safe: 0 };
  const topRiskLinks = Array.from(uniqueMap.values())
    .filter((item) => item.state !== "safe")
    .sort((left, right) => (severityRank[right.state] - severityRank[left.state]) || (right.score - left.score))
    .slice(0, 5);

  return {
    totalLinks: anchors.length,
    uniqueLinks: uniqueMap.size,
    scannedLinks: processedUrls.size,
    dangerCount,
    suspiciousCount,
    safeCount,
    topRiskLinks
  };
}

function installObserver() {
  if (observer) {
    observer.disconnect();
  }

  observer = new MutationObserver((mutations) => {
    if (!currentSettings.autoScanLinks) {
      return;
    }

    if (mutationTimer) {
      clearTimeout(mutationTimer);
    }

    mutationTimer = window.setTimeout(() => {
      const anchors = [];
      mutations.forEach((mutation) => {
        mutation.addedNodes.forEach((node) => {
          if (!(node instanceof HTMLElement)) {
            return;
          }
          if (node.matches?.("a[href]")) {
            anchors.push(node);
          }
          anchors.push(...collectHttpAnchors(node));
        });
      });
      enqueueAnchors(anchors);
    }, 250);
  });

  observer.observe(document.documentElement, {
    childList: true,
    subtree: true
  });
}

document.addEventListener("click", (event) => {
  const link = event.target?.closest?.("a[href]");
  if (!link) {
    return;
  }
  const href = String(link.getAttribute("href") || "").trim().toLowerCase();
  if (href.startsWith("sms:")) {
    addSensitiveMonitorEvent({
      type: "sms-link",
      title: "页面尝试拉起短信",
      detail: `检测到页面正在调用短信链接：${link.getAttribute("href") || "sms:"}`,
      severity: "suspicious"
    });
  }
}, true);

window.addEventListener("message", (event) => {
  if (event.source !== window) {
    return;
  }
  const data = event.data;
  if (!data || data.source !== "pd-sensitive-monitor" || !data.event) {
    return;
  }
  addSensitiveMonitorEvent(data.event);
});

async function loadSettings() {
  try {
    const response = await sendRuntimeMessage({ type: "get-settings" });
    currentSettings = {
      ...DEFAULT_SETTINGS,
      ...(response?.settings || {})
    };
  } catch (error) {
    if (!isRuntimeBridgeError(error)) {
      throw error;
    }
    currentSettings = {
      ...DEFAULT_SETTINGS,
      ...(await buildLocalSettingsSnapshot())
    };
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "show-page-risk-toast") {
    showPageRiskToast(message.payload || {});
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type === "settings-updated") {
    currentSettings = {
      ...DEFAULT_SETTINGS,
      ...(message.settings || {})
    };

    if (!currentSettings.pageToastEnabled) {
      hidePageRiskToast();
    }
    if (!currentSettings.monitorDangerAlertEnabled) {
      hideMonitorDangerToast();
    }
    if (!currentSettings.sensitiveMonitorEnabled && monitorPanel?.isConnected) {
      monitorPanel.classList.remove("visible");
    }
    if (currentSettings.sensitiveMonitorEnabled) {
      if (
        monitorFilters.category !== "all" &&
        !getVisibleMonitorEvents().some((event) => getEventCategory(event.type) === monitorFilters.category)
      ) {
        monitorFilters.category = "all";
      }
      renderMonitorPanel();
      if (!getVisibleMonitorEvents().length) {
        showMonitorStandbyHint();
      }
    }

    if (currentSettings.autoScanLinks) {
      scanDocumentInBatches(document);
    } else {
      document.querySelectorAll(".pd-link-safe, .pd-link-suspicious, .pd-link-danger").forEach((anchor) => {
        removeMark(anchor);
      });
    }

    sendResponse({ ok: true });
    return true;
  }

  if (message?.type === "collect-page-summary") {
    buildPageSummary()
      .then((summary) => sendResponse({ ok: true, summary }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  return false;
});

async function bootstrap() {
  try {
    injectPageMonitorScript();
    await loadSettings();
    scanDocumentInBatches(document);
    installObserver();
    if (currentSettings.sensitiveMonitorEnabled) {
      showMonitorStandbyHint();
      window.setTimeout(() => {
        if (currentSettings.sensitiveMonitorEnabled && monitorEvents.length === 0) {
          showMonitorStandbyHint();
        }
      }, 1400);
    }
    await detectCurrentPageRisk();
    try {
      const response = await sendRuntimeMessage({ type: "get-navigation-risk" });
      if (response?.ok && response.payload) {
        showPageRiskToast(response.payload);
      }
    } catch (_error) {
      // Ignore; the page toast is a progressive enhancement.
    }
  } catch (error) {
    console.debug("Phishing Detector content script init failed", error.message);
  }
}

window.addEventListener("load", () => {
  if (currentSettings.sensitiveMonitorEnabled && monitorEvents.length === 0) {
    showMonitorStandbyHint();
  }
});

bootstrap();
