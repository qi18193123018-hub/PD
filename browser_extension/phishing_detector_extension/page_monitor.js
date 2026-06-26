(function () {
  if (window.__PD_SENSITIVE_MONITOR_INSTALLED__) {
    return;
  }
  window.__PD_SENSITIVE_MONITOR_INSTALLED__ = true;

  const IP_PROBE_HOST_PATTERNS = [
    "ipify.org",
    "ipinfo.io",
    "ip-api.com",
    "ipapi.co",
    "api.ip.sb",
    "ifconfig.me",
    "ifconfig.co",
    "icanhazip.com",
    "myip.com",
    "geojs.io",
    "ipgeolocation.io",
    "ipwho.is",
    "api64.ipify.org"
  ];

  function emit(type, title, detail, severity) {
    window.postMessage(
      {
        source: "pd-sensitive-monitor",
        event: {
          type,
          title,
          detail,
          severity: severity || "warn",
          timestamp: Date.now()
        }
      },
      "*"
    );
  }

  function safeStringify(value) {
    try {
      return JSON.stringify(value);
    } catch (_error) {
      return String(value);
    }
  }

  function looksLikeIpProbe(urlLike) {
    try {
      const url = new URL(String(urlLike), window.location.href);
      const host = url.hostname.toLowerCase();
      if (IP_PROBE_HOST_PATTERNS.some((pattern) => host.includes(pattern))) {
        return true;
      }
      if (host.includes("cloudflare") && url.pathname.includes("/cdn-cgi/trace")) {
        return true;
      }
      return false;
    } catch (_error) {
      return false;
    }
  }

  function wrapMethod(target, key, onInvoke) {
    if (!target || typeof target[key] !== "function") {
      return;
    }
    const original = target[key];
    if (original.__pdWrapped__) {
      return;
    }

    function wrappedMethod(...args) {
      try {
        onInvoke.apply(this, args);
      } catch (_error) {
        // Ignore monitoring errors; never break the page.
      }
      return original.apply(this, args);
    }

    wrappedMethod.__pdWrapped__ = true;
    target[key] = wrappedMethod;
  }

  if (navigator.geolocation) {
    wrapMethod(navigator.geolocation, "getCurrentPosition", () => {
      emit("geolocation", "网站尝试读取定位信息", "页面调用了浏览器定位接口。", "suspicious");
    });
    wrapMethod(navigator.geolocation, "watchPosition", () => {
      emit("geolocation-watch", "网站持续监听定位信息", "页面开始持续监听你的位置信息。", "danger");
    });
  }

  if (navigator.mediaDevices && typeof navigator.mediaDevices.getUserMedia === "function") {
    wrapMethod(navigator.mediaDevices, "getUserMedia", (constraints) => {
      const video = Boolean(constraints && constraints.video);
      const audio = Boolean(constraints && constraints.audio);
      let title = "网站尝试访问设备";
      let detail = "页面请求访问摄像头或麦克风。";
      if (video && audio) {
        title = "网站尝试访问摄像头和麦克风";
        detail = "页面同时请求了摄像头和麦克风权限。";
      } else if (video) {
        title = "网站尝试访问摄像头";
        detail = "页面请求了摄像头权限。";
      } else if (audio) {
        title = "网站尝试访问麦克风";
        detail = "页面请求了麦克风权限。";
      }
      emit("media", title, `${detail} 参数：${safeStringify(constraints || {})}`, "danger");
    });
  }

  if (typeof Notification !== "undefined" && typeof Notification.requestPermission === "function") {
    wrapMethod(Notification, "requestPermission", () => {
      emit("notification", "网站尝试请求通知权限", "页面正在申请浏览器通知权限。", "warn");
    });
  }

  if (navigator.clipboard) {
    wrapMethod(navigator.clipboard, "readText", () => {
      emit("clipboard-read", "网站尝试读取剪贴板", "页面正在读取你的剪贴板文本内容。", "danger");
    });
    wrapMethod(navigator.clipboard, "writeText", (text) => {
      emit("clipboard-write", "网站尝试写入剪贴板", `页面正在写入剪贴板内容。长度：${String(text || "").length}`, "warn");
    });
  }

  if (navigator.credentials && typeof navigator.credentials.get === "function") {
    wrapMethod(navigator.credentials, "get", (options) => {
      const transports = options?.otp?.transport || [];
      if (Array.isArray(transports) && transports.includes("sms")) {
        emit("sms-otp", "网站尝试读取短信验证码", "页面调用了短信验证码自动读取能力（WebOTP）。", "danger");
      }
    });
  }

  if (typeof window.fetch === "function") {
    wrapMethod(window, "fetch", (input) => {
      const url = typeof input === "string" ? input : (input && input.url) || "";
      if (looksLikeIpProbe(url)) {
        emit("ip-probe", "网站尝试获取 IP / 地理信息", `页面正在请求：${url}`, "suspicious");
      }
    });
  }

  if (typeof XMLHttpRequest !== "undefined" && XMLHttpRequest.prototype) {
    wrapMethod(XMLHttpRequest.prototype, "open", function (_method, url) {
      if (looksLikeIpProbe(url)) {
        emit("ip-probe", "网站尝试获取 IP / 地理信息", `页面正在请求：${String(url || "")}`, "suspicious");
      }
    });
  }

  if (typeof window.open === "function") {
    wrapMethod(window, "open", (url) => {
      const value = String(url || "").trim().toLowerCase();
      if (value.startsWith("sms:")) {
        emit("sms-open", "网站尝试拉起短信应用", `页面尝试打开短信链接：${url}`, "suspicious");
      }
    });
  }

  if (typeof window.RTCPeerConnection === "function") {
    const OriginalRTCPeerConnection = window.RTCPeerConnection;

    function WrappedRTCPeerConnection(...args) {
      emit("webrtc", "网站尝试探测网络 / IP 信息", "页面创建了 WebRTC 连接，可能用于探测网络环境或 IP 信息。", "warn");
      return new OriginalRTCPeerConnection(...args);
    }

    WrappedRTCPeerConnection.prototype = OriginalRTCPeerConnection.prototype;
    Object.setPrototypeOf(WrappedRTCPeerConnection, OriginalRTCPeerConnection);
    window.RTCPeerConnection = WrappedRTCPeerConnection;
  }
})();
