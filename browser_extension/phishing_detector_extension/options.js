const DEFAULT_SETTINGS = {
  apiBaseUrl: "http://127.0.0.1:8787",
  apiKey: "",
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
  markSafeLinks: false,
  reportUrl: ""
};

const SETTINGS_STORAGE_KEY = "pdExtensionSettings";
const RUNTIME_RETRY_LIMIT = 6;
const RUNTIME_RETRY_DELAY_MS = 300;

let currentSettings = { ...DEFAULT_SETTINGS };

const dom = {
  statusText: document.getElementById("status-text"),
  connectionChip: document.getElementById("connection-chip"),
  apiBaseUrlInput: document.getElementById("api-base-url-input"),
  apiKeyInput: document.getElementById("api-key-input"),
  managedKeyStatus: document.getElementById("managed-key-status"),
  managedKeyValue: document.getElementById("managed-key-value"),
  managedKeyExpiry: document.getElementById("managed-key-expiry"),
  managedKeyRemaining: document.getElementById("managed-key-remaining"),
  reportUrlInput: document.getElementById("report-url-input"),
  autoScanInput: document.getElementById("auto-scan-input"),
  pageToastInput: document.getElementById("page-toast-input"),
  showSafePageToastInput: document.getElementById("show-safe-page-toast-input"),
  sensitiveMonitorInput: document.getElementById("sensitive-monitor-input"),
  monitorDangerAlertInput: document.getElementById("monitor-danger-alert-input"),
  monitorGeolocationInput: document.getElementById("monitor-geolocation-input"),
  monitorMediaInput: document.getElementById("monitor-media-input"),
  monitorNotificationInput: document.getElementById("monitor-notification-input"),
  monitorClipboardInput: document.getElementById("monitor-clipboard-input"),
  monitorSmsInput: document.getElementById("monitor-sms-input"),
  monitorIpProbeInput: document.getElementById("monitor-ip-probe-input"),
  monitorWebRTCInput: document.getElementById("monitor-webrtc-input"),
  markSafeLinksInput: document.getElementById("mark-safe-links-input"),
  monitorSubgrid: document.getElementById("monitor-subgrid"),
  saveBtn: document.getElementById("save-btn"),
  resetBtn: document.getElementById("reset-btn"),
  testConnectionBtn: document.getElementById("test-connection-btn"),
  refreshManagedBtn: document.getElementById("refresh-managed-btn")
};

const monitorOptionInputs = [
  "monitorGeolocationInput",
  "monitorMediaInput",
  "monitorNotificationInput",
  "monitorClipboardInput",
  "monitorSmsInput",
  "monitorIpProbeInput",
  "monitorWebRTCInput"
];

function sleep(ms) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function setStatus(message, type = "warn") {
  dom.statusText.textContent = message;
  dom.connectionChip.classList.remove("ok", "warn", "error");
  dom.connectionChip.classList.add(type);
  dom.connectionChip.textContent =
    type === "ok" ? "API 可用" : type === "error" ? "连接失败" : "等待配置";
}

function storageGetDirect(keys) {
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

function storageSetDirect(items) {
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
  const stored = await storageGetDirect([SETTINGS_STORAGE_KEY]);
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

function applyManagedMode(settings) {
  const managed = Boolean(settings.managedByDesktop);
  dom.apiBaseUrlInput.disabled = managed;
  dom.apiKeyInput.disabled = managed;
  if (managed) {
    dom.apiBaseUrlInput.value = settings.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl;
    dom.apiKeyInput.value = "";
    dom.apiKeyInput.placeholder = `由桌面端自动下发：${settings.maskedManagedApiKey || "已配置"}`;
  } else {
    dom.apiKeyInput.placeholder = "输入后台管理里生成的 API Key";
  }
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

function syncMonitorOptionState() {
  const enabled = Boolean(dom.sensitiveMonitorInput.checked);
  monitorOptionInputs.forEach((key) => {
    if (dom[key]) {
      dom[key].disabled = !enabled;
    }
  });
  dom.monitorSubgrid?.querySelectorAll(".toggle-card-sub").forEach((card) => {
    card.classList.toggle("disabled", !enabled);
  });
}

function applySettingsToForm(settings) {
  dom.apiBaseUrlInput.value = settings.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl;
  dom.apiKeyInput.value = settings.managedByDesktop ? "" : (settings.apiKey || "");
  dom.reportUrlInput.value = settings.reportUrl || "";
  dom.autoScanInput.checked = Boolean(settings.autoScanLinks);
  dom.pageToastInput.checked = Boolean(settings.pageToastEnabled);
  dom.showSafePageToastInput.checked = Boolean(settings.showSafePageToast);
  dom.sensitiveMonitorInput.checked = Boolean(settings.sensitiveMonitorEnabled);
  dom.monitorDangerAlertInput.checked = Boolean(settings.monitorDangerAlertEnabled);
  dom.monitorGeolocationInput.checked = Boolean(settings.monitorGeolocationEnabled);
  dom.monitorMediaInput.checked = Boolean(settings.monitorMediaEnabled);
  dom.monitorNotificationInput.checked = Boolean(settings.monitorNotificationEnabled);
  dom.monitorClipboardInput.checked = Boolean(settings.monitorClipboardEnabled);
  dom.monitorSmsInput.checked = Boolean(settings.monitorSmsEnabled);
  dom.monitorIpProbeInput.checked = Boolean(settings.monitorIpProbeEnabled);
  dom.monitorWebRTCInput.checked = Boolean(settings.monitorWebRTCEnabled);
  dom.markSafeLinksInput.checked = Boolean(settings.markSafeLinks);
  applyManagedMode(settings);
  renderManagedKeyState(settings);
  renderManagedKeyLifetime(settings);
  syncMonitorOptionState();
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
  } catch (error) {
    runtimeAvailable = false;
    settings = await buildLocalSettingsSnapshot();
  }

  if ((!settings.managedByDesktop && !settings.apiKey) || !runtimeAvailable) {
    settings = await buildLocalSettingsSnapshot();
  }

  currentSettings = { ...settings };
  applySettingsToForm(settings);

  if (settings.assignmentStatus === "expired") {
    setStatus("当前浏览器扩展 API Key 已过期，请回到桌面端重新申请。", "error");
    return settings;
  }
  if (settings.assignmentStatus === "pending") {
    setStatus("你的 API Key 申请正在审核中，请等待管理员审核。", "warn");
    return settings;
  }
  if (!runtimeAvailable) {
    setStatus(
      hasUsableApiKey(settings)
        ? "已读取桌面端配置，扩展后台正在连接，你可以先直接测试 API。"
        : "已读取本地配置，但扩展后台暂未连接，请稍后刷新或重新加载扩展。",
      hasUsableApiKey(settings) ? "warn" : "error"
    );
    return settings;
  }
  if (settings.managedByDesktop && settings.maskedManagedApiKey) {
    setStatus(`桌面端已自动下发 API Key（${settings.maskedManagedApiKey}），你可以直接测试连接。`, "ok");
    return settings;
  }
  if (settings.apiKey) {
    setStatus("配置已加载。你可以先测试 API 连接，再保存修改。", "warn");
    return settings;
  }
  setStatus("还没有填写 API Key，请先在桌面端申请或发放。", "warn");
  return settings;
}

function collectSettings() {
  return {
    apiBaseUrl: dom.apiBaseUrlInput.disabled
      ? (currentSettings.apiBaseUrl || DEFAULT_SETTINGS.apiBaseUrl)
      : (dom.apiBaseUrlInput.value.trim() || DEFAULT_SETTINGS.apiBaseUrl),
    apiKey: dom.apiKeyInput.disabled
      ? (currentSettings.apiKey || "")
      : dom.apiKeyInput.value.trim(),
    autoScanLinks: dom.autoScanInput.checked,
    pageToastEnabled: dom.pageToastInput.checked,
    showSafePageToast: dom.showSafePageToastInput.checked,
    sensitiveMonitorEnabled: dom.sensitiveMonitorInput.checked,
    monitorDangerAlertEnabled: dom.monitorDangerAlertInput.checked,
    monitorGeolocationEnabled: dom.monitorGeolocationInput.checked,
    monitorMediaEnabled: dom.monitorMediaInput.checked,
    monitorNotificationEnabled: dom.monitorNotificationInput.checked,
    monitorClipboardEnabled: dom.monitorClipboardInput.checked,
    monitorSmsEnabled: dom.monitorSmsInput.checked,
    monitorIpProbeEnabled: dom.monitorIpProbeInput.checked,
    monitorWebRTCEnabled: dom.monitorWebRTCInput.checked,
    markSafeLinks: dom.markSafeLinksInput.checked,
    reportUrl: dom.reportUrlInput.value.trim()
  };
}

async function saveSettings() {
  const payload = collectSettings();
  try {
    const response = await sendRuntimeMessageWithRetry({
      type: "save-settings",
      payload
    });
    if (!response?.ok) {
      throw new Error(response?.error || "保存失败");
    }
    setStatus("设置已保存，弹窗、右键检测和页面实时扫描会立即使用新的配置。", "ok");
    return;
  } catch (error) {
    if (!isRuntimeBridgeError(error)) {
      throw error;
    }
  }

  const localSnapshot = await buildLocalSettingsSnapshot();
  const storedPayload = {
    pageToastEnabled: payload.pageToastEnabled,
    showSafePageToast: payload.showSafePageToast,
    sensitiveMonitorEnabled: payload.sensitiveMonitorEnabled,
    monitorDangerAlertEnabled: payload.monitorDangerAlertEnabled,
    monitorGeolocationEnabled: payload.monitorGeolocationEnabled,
    monitorMediaEnabled: payload.monitorMediaEnabled,
    monitorNotificationEnabled: payload.monitorNotificationEnabled,
    monitorClipboardEnabled: payload.monitorClipboardEnabled,
    monitorSmsEnabled: payload.monitorSmsEnabled,
    monitorIpProbeEnabled: payload.monitorIpProbeEnabled,
    monitorWebRTCEnabled: payload.monitorWebRTCEnabled,
    autoScanLinks: payload.autoScanLinks,
    markSafeLinks: payload.markSafeLinks,
    ...(localSnapshot.managedByDesktop
      ? {}
      : {
          apiBaseUrl: payload.apiBaseUrl,
          apiKey: payload.apiKey,
          reportUrl: payload.reportUrl
        })
  };
  await storageSetDirect({ [SETTINGS_STORAGE_KEY]: storedPayload });
  currentSettings = {
    ...localSnapshot,
    ...storedPayload
  };
  applySettingsToForm(currentSettings);
  setStatus("已保存到本地配置。扩展后台恢复后会自动应用新设置。", "warn");
}

async function testConnection() {
  const settings = collectSettings();
  if (currentSettings.assignmentStatus === "expired") {
    throw new Error("当前浏览器扩展 API Key 已过期，请回到桌面端重新申请。");
  }
  if (currentSettings.assignmentStatus === "pending") {
    throw new Error("你的 API Key 申请正在审核中，暂时还不能测试连接。");
  }
  if (!settings.apiBaseUrl) {
    throw new Error("请先填写 API 地址。");
  }
  if (!settings.apiKey) {
    throw new Error("请先填写 API Key。");
  }

  const healthUrl = new URL("/health", settings.apiBaseUrl).toString();
  let healthResponse;
  try {
    healthResponse = await fetch(healthUrl, {
      method: "GET",
      headers: {
        "X-API-Key": settings.apiKey
      }
    });
  } catch (_error) {
    throw new Error("无法连接本地 API，请先确认服务已经启动。");
  }

  if (!healthResponse.ok) {
    throw new Error(`本地 API 返回异常状态：${healthResponse.status}`);
  }

  let payload = {};
  try {
    payload = await healthResponse.json();
  } catch (_error) {
    payload = {};
  }
  setStatus(`API 连通正常：${payload.status || "ok"}。`, "ok");
}

async function resetDefaults() {
  dom.apiBaseUrlInput.value = DEFAULT_SETTINGS.apiBaseUrl;
  dom.apiKeyInput.value = "";
  dom.reportUrlInput.value = "";
  dom.autoScanInput.checked = DEFAULT_SETTINGS.autoScanLinks;
  dom.pageToastInput.checked = DEFAULT_SETTINGS.pageToastEnabled;
  dom.showSafePageToastInput.checked = DEFAULT_SETTINGS.showSafePageToast;
  dom.sensitiveMonitorInput.checked = DEFAULT_SETTINGS.sensitiveMonitorEnabled;
  dom.monitorDangerAlertInput.checked = DEFAULT_SETTINGS.monitorDangerAlertEnabled;
  dom.monitorGeolocationInput.checked = DEFAULT_SETTINGS.monitorGeolocationEnabled;
  dom.monitorMediaInput.checked = DEFAULT_SETTINGS.monitorMediaEnabled;
  dom.monitorNotificationInput.checked = DEFAULT_SETTINGS.monitorNotificationEnabled;
  dom.monitorClipboardInput.checked = DEFAULT_SETTINGS.monitorClipboardEnabled;
  dom.monitorSmsInput.checked = DEFAULT_SETTINGS.monitorSmsEnabled;
  dom.monitorIpProbeInput.checked = DEFAULT_SETTINGS.monitorIpProbeEnabled;
  dom.monitorWebRTCInput.checked = DEFAULT_SETTINGS.monitorWebRTCEnabled;
  dom.markSafeLinksInput.checked = DEFAULT_SETTINGS.markSafeLinks;
  syncMonitorOptionState();
  setStatus("已恢复默认值。记得点击“保存设置”。", "warn");
}

dom.sensitiveMonitorInput.addEventListener("change", () => {
  syncMonitorOptionState();
});

dom.saveBtn.addEventListener("click", async () => {
  try {
    await saveSettings();
  } catch (error) {
    setStatus(error.message || "保存失败", "error");
  }
});

dom.resetBtn.addEventListener("click", async () => {
  await resetDefaults();
});

dom.testConnectionBtn.addEventListener("click", async () => {
  try {
    await testConnection();
  } catch (error) {
    setStatus(error.message || "连接测试失败", "error");
  }
});

if (dom.refreshManagedBtn) {
  dom.refreshManagedBtn.addEventListener("click", async () => {
    try {
      await loadSettings();
      setStatus(
        currentSettings.statusMessage ||
          (hasUsableApiKey(currentSettings) ? "已重新读取桌面端状态。" : "已刷新状态，请稍后再试。"),
        hasUsableApiKey(currentSettings) ? "ok" : "warn"
      );
    } catch (error) {
      setStatus(
        isRuntimeBridgeError(error)
          ? "扩展后台暂未连接，请稍后再试或重新加载扩展。"
          : (error.message || "刷新失败"),
        "error"
      );
    }
  });
}

loadSettings().catch((error) => {
  setStatus(
    isRuntimeBridgeError(error)
      ? "扩展后台暂未连接，正在读取桌面端配置，请稍后刷新。"
      : (error.message || "设置页初始化失败"),
    "error"
  );
});
