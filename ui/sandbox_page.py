"""安全沙箱页面。

这个页面负责提供受限浏览、简单导航、风险检测和日志查看能力。
"""


# sandbox_page.py - 安全沙箱页面（毛玻璃效果+整合设置）

import importlib.util
import sqlite3
import sys
import os
import re
import time
import webbrowser
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
from qt_compat import (QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel,
                             QLineEdit, QPushButton, QTextEdit, QMessageBox,
                             QFrame, QListWidget, QListWidgetItem, 
                             QDialog, QCheckBox, QGroupBox, QTextBrowser,
                             QProgressBar, QSizePolicy, QMenu, QWidgetAction, QStackedWidget)
from qt_compat import Qt, QUrl, QThread, pyqtSignal, QTimer, QSize, QPropertyAnimation, QEasingCurve
from qt_compat import QFont, QColor, QPalette, QPainter, QPen, QBrush, QLinearGradient
from qt_compat import QGraphicsOpacityEffect
from i18n import get_locale, translate_literal_text
from theme import theme_palette
from url_utils import normalize_user_url
from visual_effects import HoverLiftButton, polish_glass_page

# WebEngine相关类 - 延迟导入但需要在模块级别可用
QWebEngineView = None
QWebEnginePage = None
QWebEngineProfile = None
QWebEngineSettings = None
QWebEngineUrlRequestInterceptor = None

def _has_non_ascii_path():
    python_path = os.path.dirname(sys.executable)
    try:
        python_path.encode('ascii')
        return False
    except UnicodeEncodeError:
        return True

def _find_webengine_process():
    project_root = Path(__file__).resolve().parent
    python_path = Path(sys.executable).resolve().parent
    candidate_roots = {
        python_path,
        python_path.parent,
        project_root / '.venv',
        project_root / 'venv',
    }

    for package_name in ('PySide6', 'PyQt5'):
        try:
            spec = importlib.util.find_spec(package_name)
        except (ImportError, AttributeError, ValueError):
            spec = None
        if spec is None:
            continue
        if spec.submodule_search_locations:
            package_root = Path(next(iter(spec.submodule_search_locations))).resolve()
        elif spec.origin:
            package_root = Path(spec.origin).resolve().parent
        else:
            continue
        candidate_roots.add(package_root)
        candidate_roots.add(package_root.parent)

    relative_candidates = (
        Path('Lib/site-packages/PySide6/Qt/libexec/QtWebEngineProcess.exe'),
        Path('Lib/site-packages/PySide6/QtWebEngineProcess.exe'),
        Path('Lib/site-packages/PyQt5/Qt5/bin/QtWebEngineProcess.exe'),
        Path('Lib/site-packages/PyQt5/Qt/bin/QtWebEngineProcess.exe'),
        Path('PySide6/Qt/libexec/QtWebEngineProcess.exe'),
        Path('PySide6/QtWebEngineProcess.exe'),
        Path('PyQt5/Qt5/bin/QtWebEngineProcess.exe'),
        Path('PyQt5/Qt/bin/QtWebEngineProcess.exe'),
        Path('QtWebEngineProcess.exe'),
    )

    for root in candidate_roots:
        for relative_path in relative_candidates:
            candidate = (root / relative_path).resolve()
            if candidate.exists():
                return str(candidate)

    return None


def _merge_webengine_flags(*flags):
    existing = os.environ.get('QTWEBENGINE_CHROMIUM_FLAGS', '')
    merged = [item for item in existing.split() if item]
    for flag in flags:
        if flag not in merged:
            merged.append(flag)
    os.environ['QTWEBENGINE_CHROMIUM_FLAGS'] = ' '.join(merged)


class WebEngineManager:
    """
    WebEngine管理器 - 检测和管理WebEngine可用性。
    
    在模块加载时检测WebEngine是否可用，避免运行时重复检测。
    使用类属性存储检测结果，提供统一的访问接口。
    """
    
    _is_available = False
    _error_message = "WebEngine不可用"
    _initialized = False
    
    @classmethod
    def initialize(cls):
        """初始化WebEngine检测"""
        global QWebEngineView, QWebEnginePage, QWebEngineProfile, QWebEngineSettings, QWebEngineUrlRequestInterceptor
        
        if cls._initialized:
            return
        
        cls._initialized = True
        
        if os.environ.get('QT_QPA_PLATFORM', '').lower() == 'offscreen':
            cls._error_message = "离屏模式下已主动禁用 WebEngine，沙箱将使用受限模式"
            return
        
        if _has_non_ascii_path():
            cls._error_message = "安装路径包含非英文字符，WebEngine不可用（受限模式运行）"
            return
        
        _webengine_process = _find_webengine_process()
        
        try:
            _merge_webengine_flags(
                '--ignore-gpu-blocklist',
                '--enable-unsafe-swiftshader',
                '--disable-features=CalculateNativeWinOcclusion',
                '--no-sandbox',
                '--disable-logging',
                '--log-level=3',
            )
            if _webengine_process:
                os.environ['QTWEBENGINEPROCESS_PATH'] = _webengine_process
                process_dir = str(Path(_webengine_process).resolve().parent)
                path_items = os.environ.get('PATH', '').split(os.pathsep)
                if process_dir not in path_items:
                    os.environ['PATH'] = process_dir + os.pathsep + os.environ.get('PATH', '')
            from qt_compat import QWebEngineView as _QWebEngineView
            from qt_compat import QWebEnginePage as _QWebEnginePage
            from qt_compat import QWebEngineProfile as _QWebEngineProfile
            from qt_compat import QWebEngineSettings as _QWebEngineSettings
            from qt_compat import QWebEngineUrlRequestInterceptor as _QWebEngineUrlRequestInterceptor
            QWebEngineView = _QWebEngineView
            QWebEnginePage = _QWebEnginePage
            QWebEngineProfile = _QWebEngineProfile
            QWebEngineSettings = _QWebEngineSettings
            QWebEngineUrlRequestInterceptor = _QWebEngineUrlRequestInterceptor
            cls._is_available = True
            cls._error_message = ""
        except ImportError as e:
            cls._error_message = f"导入失败: {str(e)[:50]}"
        except Exception as e:
            cls._error_message = f"初始化失败: {str(e)[:50]}"
        
        if not cls._is_available and not _webengine_process:
            cls._error_message = "QtWebEngineProcess.exe 未找到，沙箱将使用受限模式"
    
    @classmethod
    def is_available(cls):
        """检查WebEngine是否可用"""
        if not cls._initialized:
            cls.initialize()
        return cls._is_available
    
    @classmethod
    def get_error(cls):
        """获取错误信息"""
        if not cls._initialized:
            cls.initialize()
        return cls._error_message


# 兼容旧接口
HAS_WEBENGINE = WebEngineManager.is_available()
WEBENGINE_ERROR = WebEngineManager.get_error()


class DetectionWorker(QThread):
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)
    
    def __init__(self, url, detector=None, username=None):
        super().__init__()
        self.url = url
        self.detector = detector
        self.username = username
    
    def run(self):
        try:
            detector = self.detector
            if detector is None:
                from hybrid_detector import HybridDetector
                detector = HybridDetector()
            result = detector.detect(self.url, username=self.username)
            self.finished.emit(result)
        except ImportError as e:
            self.error.emit(str(e))


class WebContentFetcher(QThread):
    finished = pyqtSignal(str, str)
    error = pyqtSignal(str)
    
    def __init__(self, url):
        super().__init__()
        self.url = url
    
    def run(self):
        try:
            import requests
            try:
                requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
            except (sqlite3.Error, OSError):
                pass
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
            }
            response = requests.get(self.url, headers=headers, timeout=15, verify=False, allow_redirects=True)
            if response.status_code == 200:
                self.finished.emit(self.url, response.text)
            else:
                self.error.emit(f"HTTP错误: {response.status_code}")
        except requests.RequestException as e:
            self.error.emit(str(e))


class SafeWebPage:
    pass

if HAS_WEBENGINE:
    class SandboxRequestInterceptor(QWebEngineUrlRequestInterceptor):
        request_blocked = pyqtSignal(str, str)

        def __init__(self, parent=None):
            super().__init__(parent)
            self.blocked_schemes = {'file', 'ftp', 'data', 'javascript'}
            self.blocked_exts = (
                '.exe', '.msi', '.bat', '.cmd', '.ps1', '.vbs',
                '.scr', '.com', '.jar', '.apk'
            )

        def interceptRequest(self, info):
            try:
                req_url = info.requestUrl()
                url = req_url.toString()
                scheme = req_url.scheme().lower()
                path = req_url.path().lower()
                lower_url = url.lower()

                reason = None
                if scheme in self.blocked_schemes:
                    reason = f"阻止高风险协议: {scheme}"
                elif any(path.endswith(ext) for ext in self.blocked_exts):
                    reason = "阻止可执行文件下载"
                elif ("download=" in lower_url and
                      any(flag in lower_url for flag in ("setup", "installer", ".exe", ".msi", ".bat"))):
                    reason = "阻止疑似下载跳转"

                if reason:
                    info.block(True)
                    self.request_blocked.emit(url, reason)
            except requests.RequestException:
                # 拦截器必须稳定，任何异常都应静默处理
                return

    class SafeWebPage(QWebEnginePage):
        def __init__(self, profile, parent=None):
            super().__init__(profile, parent)
            self.log_callback = None
            self.block_downloads = True
            self.block_forms = False
            self.block_popups = False
            self.block_new_window = False
            self.url_change_callback = None
            self.form_input_callback = None
            self.reported_messages = set()  # 已报告的消息集合（去重）
        
        def javaScriptConsoleMessage(self, level, message, lineNumber, sourceID):
            if self.log_callback:
                # 过滤掉 Cookie SameSite 警告
                if 'SameSite' in message or 'cookie' in message.lower():
                    return
                
                # 只处理 PhishingDetector 的消息
                if '[PhishingDetector]' not in message:
                    return
                
                # 去重检查
                msg_key = message
                if msg_key in self.reported_messages:
                    return
                self.reported_messages.add(msg_key)
                
                # 限制集合大小，避免内存泄漏
                if len(self.reported_messages) > 50:
                    self.reported_messages.clear()
                
                # 处理敏感输入检测
                if 'SENSITIVE_INPUT' in message:
                    keyword = message.split('SENSITIVE_INPUT:')[1].strip() if 'SENSITIVE_INPUT:' in message else message
                    self.log_callback(f"⚠️ 敏感输入：{keyword}")
                
                # 处理登录注册表单检测
                elif 'AUTH_FORM' in message:
                    keyword = message.split('AUTH_FORM:')[1].strip() if 'AUTH_FORM:' in message else message
                    self.log_callback(f"🔐 登录/注册表单：{keyword}")
                
                # 处理验证码检测
                elif 'CAPTCHA' in message:
                    keyword = message.split('CAPTCHA:')[1].strip() if 'CAPTCHA:' in message else message
                    self.log_callback(f"🔢 验证码：{keyword}")
                
                # 其他 JS 消息不记录，避免日志过多
        
        def javaScriptAlert(self, securityOrigin, msg):
            if self.block_popups:
                if self.log_callback:
                    self.log_callback(f"🚫 拦截JS弹窗: {msg[:100]}")
                return
            super().javaScriptAlert(securityOrigin, msg)
        
        def javaScriptConfirm(self, securityOrigin, msg):
            if self.block_popups:
                if self.log_callback:
                    self.log_callback(f"🚫 拦截JS确认框: {msg[:100]}")
                return False
            return super().javaScriptConfirm(securityOrigin, msg)
        
        def acceptNavigationRequest(self, url, navigationType, isMainFrame):
            url_str = url.toString()
            target_host = url.host().lower()
            current = self.url().toString() if hasattr(self, 'url') else ''
            current_host = QUrl(current).host().lower() if current else ''
            same_host = bool(target_host and current_host and target_host == current_host)
            
            # 区分导航类型
            if navigationType == QWebEnginePage.NavigationTypeLinkClicked:
                # 用户点击链接 - 不拦截，只记录
                if self.url_change_callback:
                    self.url_change_callback(url_str, "用户点击链接")
                if self.log_callback and isMainFrame:
                    self.log_callback(f"✅ 用户点击：{url_str[:80]}...")
            
            elif navigationType == QWebEnginePage.NavigationTypeFormSubmitted:
                # 表单提交 - 根据设置决定是否拦截
                if self.block_forms:
                    if self.log_callback:
                        self.log_callback(f"🚫 拦截表单提交：{url_str[:100]}")
                    return False
                else:
                    if self.url_change_callback:
                        self.url_change_callback(url_str, "表单提交")
            
            elif navigationType == QWebEnginePage.NavigationTypeBackForward:
                # 前进/后退 - 不拦截
                if self.url_change_callback:
                    self.url_change_callback(url_str, "前进/后退")
            
            elif navigationType == QWebEnginePage.NavigationTypeReload:
                # 刷新 - 不拦截
                if self.url_change_callback:
                    self.url_change_callback(url_str, "页面刷新")
            
            elif navigationType == QWebEnginePage.NavigationTypeOther:
                # 其他类型通常是脚本跳转或站内自动重定向。
                # 站内主框架重定向默认放行，否则很多正常站点会卡在初始跳转阶段。
                if self.block_popups and not (isMainFrame and same_host):
                    if self.log_callback:
                        self.log_callback(f"🚫 拦截自动跳转：{url_str[:100]}")
                    return False
                else:
                    if self.url_change_callback:
                        self.url_change_callback(url_str, "自动跳转")
            
            elif navigationType == QWebEnginePage.NavigationTypeTyped:
                # 用户输入 URL - 不拦截
                if self.url_change_callback:
                    self.url_change_callback(url_str, "用户输入")
            
            return super().acceptNavigationRequest(url, navigationType, isMainFrame)
        
        def createWindow(self, windowType):
            if self.block_new_window:
                if self.log_callback:
                    self.log_callback("🚫 拦截新窗口/标签页打开请求")
                return None
            return super().createWindow(windowType)


FORM_DISABLE_JS = """
(function() {
    // 禁用所有表单输入
    console.log('[PhishingDetector] 禁用表单输入模式已启用');
    
    // 禁用所有输入框
    function disableAllInputs() {
        var inputs = document.getElementsByTagName('input');
        for (var i = 0; i < inputs.length; i++) {
            inputs[i].disabled = true;
            inputs[i].style.opacity = '0.5';
            inputs[i].style.cursor = 'not-allowed';
        }
        
        var textareas = document.getElementsByTagName('textarea');
        for (var j = 0; j < textareas.length; j++) {
            textareas[j].disabled = true;
            textareas[j].style.opacity = '0.5';
            textareas[j].style.cursor = 'not-allowed';
        }
        
        var selects = document.getElementsByTagName('select');
        for (var k = 0; k < selects.length; k++) {
            selects[k].disabled = true;
            selects[k].style.opacity = '0.5';
            selects[k].style.cursor = 'not-allowed';
        }
        
        // 禁用所有提交按钮
        var buttons = document.getElementsByTagName('button');
        for (var l = 0; l < buttons.length; l++) {
            if (buttons[l].type === 'submit') {
                buttons[l].disabled = true;
                buttons[l].style.opacity = '0.5';
                buttons[l].style.cursor = 'not-allowed';
            }
        }
        
        // 禁用所有表单提交
        var forms = document.getElementsByTagName('form');
        for (var m = 0; m < forms.length; m++) {
            forms[m].onsubmit = function(e) {
                e.preventDefault();
                alert('⚠️ 表单提交已被禁用（安全沙箱模式）');
                return false;
            };
        }
        
        console.log('[PhishingDetector] 已禁用 ' + inputs.length + ' 个输入框');
    }
    
    // 页面加载完成后禁用
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function() {
            setTimeout(disableAllInputs, 500);
        });
    } else {
        setTimeout(disableAllInputs, 500);
    }
    
    // 监听动态添加的元素
    var observer = new MutationObserver(function(mutations) {
        mutations.forEach(function(mutation) {
            if (mutation.addedNodes.length) {
                mutation.addedNodes.forEach(function(node) {
                    if (node.nodeType === 1) {
                        if (node.tagName === 'INPUT' || node.tagName === 'TEXTAREA' || 
                            node.tagName === 'SELECT' || node.tagName === 'BUTTON') {
                            node.disabled = true;
                            node.style.opacity = '0.5';
                            node.style.cursor = 'not-allowed';
                        }
                        
                        if (node.getElementsByTagName) {
                            var inputs = node.getElementsByTagName('input');
                            for (var i = 0; i < inputs.length; i++) {
                                inputs[i].disabled = true;
                                inputs[i].style.opacity = '0.5';
                                inputs[i].style.cursor = 'not-allowed';
                            }
                        }
                    }
                });
            }
        });
    });
    
    observer.observe(document.documentElement, {
        childList: true,
        subtree: true
    });
    
    console.log('[PhishingDetector] 表单禁用脚本已启用');
})();
"""


FORM_MONITOR_JS = """
(function() {
    // 防止重复注入
    if (window.__phishing_detector_injected) return;
    window.__phishing_detector_injected = true;
    
    console.log('[PhishingDetector] 监控脚本开始注入');
    
    // 已报告的元素集合（避免重复报告）
    var reportedElements = new Set();
    
    // 敏感关键词列表
    var sensitiveKeywords = [
        'password', 'passwd', 'pwd', 'pass',
        'card', 'credit', 'cvv', 'cvc', 'pan',
        'ssn', 'social', 'idcard', 'id_card', 'identity',
        'pin', 'secret', 'token', 'key',
        'account', 'bank', 'iban', 'swift'
    ];
    
    // 登录注册相关关键词（中英文）
    var authKeywords = [
        'login', 'signin', 'logon', 'authenticate', 'auth',
        'register', 'signup', 'sign-up', 'sign_up', 'reg',
        'username', 'user', 'email', 'phone', 'mobile',
        '密码', '登录', '注册', '账号', '用户', '邮箱', '手机',
        'account', 'email', 'telephone'
    ];
    
    // 验证码相关关键词（中英文）
    var captchaKeywords = [
        'captcha', 'verify', 'verification', 'code', 'vcode',
        'validation', 'confirm', 'otp', '2fa', 'mfa',
        '验证码', '验证', '校验', '确认码', '安全码'
    ];
    
    // 生成元素唯一标识
    function getElementId(element) {
        if (element.id) return 'id:' + element.id;
        if (element.name) return 'name:' + element.name;
        return 'path:' + getPath(element);
    }
    
    function getPath(element) {
        var path = [];
        var current = element;
        while (current && current.nodeType === 1) {
            var tagName = current.tagName.toLowerCase();
            path.unshift(tagName);
            current = current.parentNode;
        }
        return path.join(' > ');
    }
    
    // 检测敏感输入
    function checkSensitiveInput(input) {
        var elementId = getElementId(input);
        if (reportedElements.has('sensitive:' + elementId)) return;
        
        var name = (input.name || input.id || '').toLowerCase();
        var type = input.type ? input.type.toLowerCase() : 'text';
        var placeholder = (input.placeholder || '').toLowerCase();
        var ariaLabel = (input.getAttribute('aria-label') || '').toLowerCase();
        
        var isSensitive = false;
        var matchedKeyword = '';
        
        if (type === 'password') {
            isSensitive = true;
            matchedKeyword = '密码字段';
        } else {
            var checkStr = name + ' ' + placeholder + ' ' + ariaLabel;
            for (var i = 0; i < sensitiveKeywords.length; i++) {
                var keyword = sensitiveKeywords[i];
                if (checkStr.indexOf(keyword) !== -1) {
                    isSensitive = true;
                    matchedKeyword = keyword;
                    break;
                }
            }
        }
        
        if (isSensitive) {
            reportedElements.add('sensitive:' + elementId);
            console.warn('[PhishingDetector] SENSITIVE_INPUT: ' + matchedKeyword);
        }
    }
    
    // 检测登录注册表单
    function checkAuthForm(form) {
        var elementId = getElementId(form);
        if (reportedElements.has('auth:' + elementId)) return;
        
        var action = (form.action || '').toLowerCase();
        var className = (form.className || '').toLowerCase();
        var id = (form.id || '').toLowerCase();
        var name = (form.name || '').toLowerCase();
        
        var checkStr = action + ' ' + className + ' ' + id + ' ' + name;
        
        // 检查表单属性
        for (var i = 0; i < authKeywords.length; i++) {
            var keyword = authKeywords[i];
            if (checkStr.indexOf(keyword) !== -1) {
                reportedElements.add('auth:' + elementId);
                console.warn('[PhishingDetector] AUTH_FORM: ' + keyword);
                return;
            }
        }
        
        // 检测表单中是否有用户名/密码字段
        var inputs = form.getElementsByTagName('input');
        var hasUsername = false;
        var hasPassword = false;
        
        for (var j = 0; j < inputs.length; j++) {
            var input = inputs[j];
            var inputName = (input.name || input.id || '').toLowerCase();
            var inputType = input.type ? input.type.toLowerCase() : 'text';
            var inputPlaceholder = (input.placeholder || '').toLowerCase();
            
            var inputCheckStr = inputName + ' ' + inputPlaceholder;
            
            if (inputType === 'password') {
                hasPassword = true;
            }
            
            // 检查用户名相关字段
            for (var k = 0; k < authKeywords.length; k++) {
                var kw = authKeywords[k];
                if (inputCheckStr.indexOf(kw) !== -1) {
                    hasUsername = true;
                    break;
                }
            }
        }
        
        if (hasUsername && hasPassword) {
            reportedElements.add('auth:' + elementId);
            console.warn('[PhishingDetector] AUTH_FORM: 登录/注册表单');
        }
    }
    
    // 检测验证码
    function checkCaptcha(element) {
        var elementId = getElementId(element);
        if (reportedElements.has('captcha:' + elementId)) return;
        
        var text = (element.textContent || '').toLowerCase();
        var className = (element.className || '').toLowerCase();
        var id = (element.id || '').toLowerCase();
        var placeholder = (element.placeholder || '').toLowerCase();
        var title = (element.title || '').toLowerCase();
        var alt = (element.alt || '').toLowerCase();
        var ariaLabel = (element.getAttribute('aria-label') || '').toLowerCase();
        
        var checkStr = text + ' ' + className + ' ' + id + ' ' + placeholder + ' ' + title + ' ' + alt + ' ' + ariaLabel;
        
        for (var i = 0; i < captchaKeywords.length; i++) {
            var keyword = captchaKeywords[i];
            if (checkStr.indexOf(keyword) !== -1) {
                reportedElements.add('captcha:' + elementId);
                console.warn('[PhishingDetector] CAPTCHA: ' + keyword);
                return;
            }
        }
        
        // 检测验证码图片
        if (element.tagName === 'IMG') {
            var src = (element.src || '').toLowerCase();
            if (src.indexOf('captcha') !== -1 || src.indexOf('code') !== -1 ||
                src.indexOf('verify') !== -1) {
                reportedElements.add('captcha:' + elementId);
                console.warn('[PhishingDetector] CAPTCHA: 验证码图片 (src)');
            }
        }
        
        // 检测验证码输入框（6 位数字）
        if (element.tagName === 'INPUT') {
            var inputType = element.type ? element.type.toLowerCase() : 'text';
            var maxLength = element.maxLength || 0;
            
            if (inputType === 'text' && maxLength > 0 && maxLength <= 6) {
                if (placeholder.indexOf('码') !== -1 || 
                    placeholder.indexOf('code') !== -1 ||
                    placeholder.indexOf('verify') !== -1) {
                    reportedElements.add('captcha:' + elementId);
                    console.warn('[PhishingDetector] CAPTCHA: 验证码输入框');
                }
            }
        }
    }
    
    // 扫描页面元素
    function scanPage() {
        console.log('[PhishingDetector] 开始扫描页面...');
        
        // 扫描所有输入框
        var inputs = document.getElementsByTagName('input');
        console.log('[PhishingDetector] 找到 ' + inputs.length + ' 个输入框');
        for (var i = 0; i < inputs.length; i++) {
            checkSensitiveInput(inputs[i]);
            checkCaptcha(inputs[i]);
        }
        
        // 扫描所有表单
        var forms = document.getElementsByTagName('form');
        console.log('[PhishingDetector] 找到 ' + forms.length + ' 个表单');
        for (var j = 0; j < forms.length; j++) {
            checkAuthForm(forms[j]);
        }
        
        // 扫描可能包含验证码的元素
        var divs = document.getElementsByTagName('div');
        for (var k = 0; k < divs.length; k++) {
            checkCaptcha(divs[k]);
        }
        
        var spans = document.getElementsByTagName('span');
        for (var l = 0; l < spans.length; l++) {
            checkCaptcha(spans[l]);
        }
        
        var imgs = document.getElementsByTagName('img');
        for (var m = 0; m < imgs.length; m++) {
            checkCaptcha(imgs[m]);
        }
        
        var labels = document.getElementsByTagName('label');
        for (var n = 0; n < labels.length; n++) {
            checkCaptcha(labels[n]);
        }
    }
    
    // 页面加载完成后立即扫描
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function() {
            setTimeout(scanPage, 500);
        });
    } else {
        setTimeout(scanPage, 500);
    }
    
    // 使用 MutationObserver 监听动态添加的元素
    var observer = new MutationObserver(function(mutations) {
        mutations.forEach(function(mutation) {
            if (mutation.addedNodes.length) {
                mutation.addedNodes.forEach(function(node) {
                    if (node.nodeType === 1) { // Element node
                        if (node.tagName === 'INPUT') {
                            checkSensitiveInput(node);
                            checkCaptcha(node);
                        } else if (node.tagName === 'FORM') {
                            checkAuthForm(node);
                        } else if (node.tagName === 'DIV' || node.tagName === 'SPAN' || 
                                   node.tagName === 'IMG' || node.tagName === 'LABEL') {
                            checkCaptcha(node);
                        }
                        
                        // 扫描子元素
                        if (node.getElementsByTagName) {
                            var inputs = node.getElementsByTagName('input');
                            for (var i = 0; i < inputs.length; i++) {
                                checkSensitiveInput(inputs[i]);
                                checkCaptcha(inputs[i]);
                            }
                            
                            var forms = node.getElementsByTagName('form');
                            for (var j = 0; j < forms.length; j++) {
                                checkAuthForm(forms[j]);
                            }
                            
                            var divs = node.getElementsByTagName('div');
                            for (var k = 0; k < divs.length; k++) {
                                checkCaptcha(divs[k]);
                            }
                        }
                    }
                });
            }
        });
    });
    
    observer.observe(document.documentElement, {
        childList: true,
        subtree: true
    });
    
    console.log('[PhishingDetector] 监控脚本已启用，等待页面加载...');
})();
"""


class GlassPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
    
    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        panel = QColor(str(tokens.get('panel_bg', 'rgba(8,20,38,240)')))
        if not panel.isValid():
            panel = QColor('#0b213a')
        surface = QColor(str(tokens.get('surface', tokens.get('panel_bg', 'rgba(9,27,48,245)'))))
        if not surface.isValid():
            surface = QColor('#15324d')
        accent = QColor(str(tokens.get('accent', '#20d6b5')))
        if not accent.isValid():
            accent = QColor('#20d6b5')

        gradient = QLinearGradient(0, 0, 0, self.height())
        top = QColor(surface)
        mid = QColor(panel)
        bottom = QColor(panel)
        if mode == 'light':
            top = top.lighter(108)
            mid = mid.lighter(104)
            bottom = bottom.lighter(102)
            top.setAlpha(252)
            mid.setAlpha(248)
            bottom.setAlpha(244)
        else:
            top.setAlpha(250)
            mid.setAlpha(245)
            bottom.setAlpha(250)
        gradient.setColorAt(0, top)
        gradient.setColorAt(0.5, mid)
        gradient.setColorAt(1, bottom)

        painter.setBrush(QBrush(gradient))
        border = QColor(accent)
        border.setAlpha(46 if mode == 'light' else 30)
        painter.setPen(QPen(border, 1))
        painter.drawRoundedRect(self.rect().adjusted(1, 1, -1, -1), 10, 10)
        
        super().paintEvent(event)




class LoadingOverlay(QFrame):
    """加载状态遮罩层组件 - 支持进度显示和超时提示"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._timer = None
        self._timeout_sec = 15
        self._setup_ui()
    
    def _setup_ui(self):
        self.setStyleSheet(
            'QFrame{background:rgba(3,12,25,0.88);border:none;border-radius:12px;}'
        )

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignCenter)
        layout.setSpacing(16)
        
        self.spinner_label = QLabel('')
        self.spinner_label.setAlignment(Qt.AlignCenter)
        self.spinner_label.setStyleSheet(
            'background:transparent;font-size:36px;border:none;'
        )
        layout.addWidget(self.spinner_label)
        
        self.status_label = QLabel('Loading...')
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setStyleSheet(
            'background:transparent;color:#8de6ff;font-size:14px;'
            'font-weight:700;border:none;padding:4px;'
        )
        layout.addWidget(self.status_label)
        
        progress_container = QHBoxLayout()
        progress_container.setContentsMargins(40, 0, 40, 0)
        
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setFixedHeight(6)
        self.progress_bar.setStyleSheet(
            'QProgressBar{background:rgba(63,159,255,20);border:none;border-radius:3px;'
            'text-align:center;color:#7ca5c9;font-size:10px;}'
            'QProgressBar::chunk{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,'
            'stop:0 #00d4ff,stop:1 #3f9fff);border-radius:3px;}'
        )
        progress_container.addWidget(self.progress_bar)
        layout.addLayout(progress_container)
        
        self.hint_label = QLabel('')
        self.hint_label.setAlignment(Qt.AlignCenter)
        self.hint_label.setStyleSheet(
            'background:transparent;color:#7ea7ca;font-size:11px;border:none;'
        )
        layout.addWidget(self.hint_label)
        
        self.hide()
        self._update_spinner()
    
    def _update_spinner(self):
        frames = ['\u26f6', '\u25cf', '\u25a1', '\u25cb']
        idx = 0
        def animate():
            nonlocal idx
            if hasattr(self, 'spinner_label'):
                self.spinner_label.setText(frames[idx % len(frames)])
            idx += 1
        from qt_compat import QTimer
        self._anim_timer = QTimer(self)
        self._anim_timer.timeout.connect(animate)
        self._anim_timer.start(300)
        animate()
    
    def show_loading(self, message='Loading...', url=None):
        self.show()
        self.raise_()
        self.status_label.setText(message)
        self.progress_bar.setValue(0)
        hint_text = f'URL: {url[:50]}...' if url and len(url) > 50 else (url or '')
        self.hint_label.setText(hint_text)
        self._start_timeout_check()
    
    def update_progress(self, value):
        self.progress_bar.setValue(value)
        pct_text = f'{value}%' if value < 100 else 'Complete'
        self.status_label.setText(f'Loading {pct_text}')
    
    def hide_loading(self, success=True):
        if hasattr(self, '_timer') and self._timer:
            self._timer.stop()
        self.progress_bar.setValue(100)
        if success:
            self.status_label.setText('Loaded successfully')
        else:
            self.status_label.setText('Load failed')
        from qt_compat import QTimer
        QTimer.singleShot(500, self.hide)
    
    def _start_timeout_check(self):
        from qt_compat import QTimer
        if hasattr(self, '_timer') and self._timer:
            self._timer.stop()
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._on_timeout)
        self._timer.start(self._timeout_sec * 1000)
    
    def _on_timeout(self):
        self.hint_label.setText('Loading is taking longer than expected...')
        self.hint_label.setStyleSheet(
            'background:transparent;color:#ffbe56;font-size:11px;border:none;'
        )

class SandboxPage(QWidget):
    """安全沙箱主页面。

    这里会把浏览区、当前 URL、跳转历史和检测入口组合在一起，
    方便用户在受限环境里查看网页并执行风险分析。
    """
    def __init__(self, parent=None, detector=None):
        super().__init__(parent)
        self.parent_window = parent
        self.detector = detector
        self.visit_history = []
        self.redirect_history = []
        self.web_view = None
        self.web_page = None
        self.profile = None
        self.request_interceptor = None
        self._webengine_initialized = False
        self.current_url = ""
        self.previous_url = ""
        self._last_requested_browser_url = ""
        self._last_committed_browser_url = ""
        self._last_browser_progress = 0
        self._last_browser_success = False
        self._browser_view_ready = False
        self.current_domain = ""
        self.detection_result = None
        self.detection_worker = None
        self.fetcher = None
        self._active_workers = []
        self._last_detect_url = ""
        self._last_detect_ts = 0.0
        self._navigation_token = 0
        self.blocked_request_count = 0
        
        self.block_new_window = False
        self.block_forms = False
        self.block_popups = False
        self.auto_detect = False
        self.isolation_mode = False
        self.disable_form_input = False  # 禁用表单输入
        
        self.init_ui()
        self.refresh_theme_styles()
        self._refresh_runtime_summary()

    def _register_worker(self, attr_name, worker):
        self._active_workers.append(worker)
        setattr(self, attr_name, worker)
        return worker

    def _release_worker_later(self, attr_name, worker, attempts=20):
        if worker is None:
            return
        if worker.isRunning():
            if attempts > 0:
                QTimer.singleShot(75, lambda name=attr_name, current=worker, remaining=attempts - 1: self._release_worker_later(name, current, remaining))
                return
            print(f'[WARN] worker thread still running after callback: {attr_name}')
            return
        active_workers = getattr(self, '_active_workers', None)
        if active_workers is not None:
            while worker in active_workers:
                active_workers.remove(worker)
        if getattr(self, attr_name, None) is worker:
            setattr(self, attr_name, None)
        try:
            worker.deleteLater()
        except (RuntimeError, AttributeError):
            pass

    def _iter_workers(self):
        seen = set()
        for attr_name in ('detection_worker', 'fetcher'):
            worker = getattr(self, attr_name, None)
            if worker is None:
                continue
            worker_id = id(worker)
            if worker_id in seen:
                continue
            seen.add(worker_id)
            yield attr_name, worker
        for worker in list(getattr(self, '_active_workers', [])):
            if worker is None:
                continue
            worker_id = id(worker)
            if worker_id in seen:
                continue
            seen.add(worker_id)
            yield worker.__class__.__name__, worker

    def _stop_worker(self, worker, label):
        if worker is None:
            return True
        if worker.isRunning():
            worker.requestInterruption()
            worker.quit()
            remaining_ms = 5500
            while worker.isRunning() and remaining_ms > 0:
                wait_ms = min(250, remaining_ms)
                worker.wait(wait_ms)
                remaining_ms -= wait_ms
            if worker.isRunning():
                print(f'[WARN] worker thread still running during cleanup: {label} ({worker.__class__.__name__})')
                return False
        return True
    
    def init_ui(self):
        main_layout = QHBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        left_panel = GlassPanel()
        self.left_panel = left_panel
        left_panel.setFixedWidth(500)
        left_layout = QVBoxLayout(left_panel)
        left_layout.setSpacing(10)
        left_layout.setContentsMargins(15, 15, 15, 15)
        
        title_label = QLabel("安全沙箱")
        self.page_title_label = title_label
        title_label.setStyleSheet("color: #00ffc8; font-size: 24px; font-weight: bold; background: transparent;")
        title_label.setAlignment(Qt.AlignCenter)
        left_layout.addWidget(title_label)
        
        self.risk_indicator = QLabel("等待检测")
        self.risk_indicator.setAlignment(Qt.AlignCenter)
        self.risk_indicator.setMinimumHeight(32)
        self.risk_indicator.setMaximumHeight(34)
        self.risk_indicator.setWordWrap(False)
        self.risk_indicator.setMinimumWidth(0)
        self.risk_indicator.hide()
        
        nav_group = QGroupBox("网址导航")
        self.nav_group = nav_group
        nav_group.setStyleSheet("""
            QGroupBox {
                color: #00ffc8;
                font-weight: bold;
                border: 1px solid rgba(0, 255, 200, 51);
                border-radius: 10px;
                margin-top: 12px;
                background: rgba(0, 255, 200, 8);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 6px;
            }
        """)
        nav_layout = QVBoxLayout(nav_group)
        nav_layout.setSpacing(8)
        
        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText("输入网址...")
        self.url_input.setStyleSheet("""
            QLineEdit {
                background: rgba(0, 0, 0, 76);
                border: 1px solid rgba(0, 255, 200, 51);
                border-radius: 8px;
                padding: 10px 14px;
                color: white;
                font-size: 13px;
            }
            QLineEdit:focus {
                border: 2px solid #00ffc8;
            }
        """)
        self.url_input.returnPressed.connect(self.navigate_to_url)
        nav_layout.addWidget(self.url_input)
        
        nav_btn_layout = QGridLayout()
        nav_btn_layout.setHorizontalSpacing(10)
        nav_btn_layout.setVerticalSpacing(10)
        nav_btn_layout.setContentsMargins(0, 5, 0, 0)
        
        self.go_btn = HoverLiftButton("前往")
        self.go_btn.setMinimumHeight(34)
        self.go_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #00ffc8, stop:1 #00d4ff);
                border: none;
                border-radius: 8px;
                color: #050810;
                font-weight: bold;
                padding: 5px 15px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #00ffdd, stop:1 #00e5ff);
            }
        """)
        self.go_btn.clicked.connect(self.navigate_to_url)
        nav_btn_layout.addWidget(self.go_btn, 0, 0, 1, 1)

        self.detect_btn = HoverLiftButton("检测")
        self.detect_btn.setMinimumHeight(34)
        self.detect_btn.setStyleSheet("""
            QPushButton {
                background: rgba(0, 212, 255, 38);
                border: 1px solid rgba(0, 212, 255, 89);
                border-radius: 8px;
                color: #b8ecff;
                font-weight: bold;
                padding: 5px 12px;
            }
            QPushButton:hover {
                background: rgba(0, 212, 255, 64);
            }
        """)
        self.detect_btn.clicked.connect(lambda: self.start_detection(self.url_input.text().strip()))
        nav_btn_layout.addWidget(self.detect_btn, 0, 1)
        
        self.browser_btn = HoverLiftButton("浏览器")
        self.browser_btn.setMinimumSize(100, 34)
        self.browser_btn.setStyleSheet("""
            QPushButton {
                background: rgba(0, 255, 136, 26);
                border: 1px solid rgba(0, 255, 136, 76);
                border-radius: 8px;
                color: #00ff88;
                font-weight: bold;
            }
            QPushButton:hover {
                background: rgba(0, 255, 136, 51);
            }
        """)
        self.browser_btn.clicked.connect(self.open_in_browser)
        nav_btn_layout.addWidget(self.browser_btn, 1, 0)
        
        self.tools_btn = HoverLiftButton("工具")
        self.tools_btn.setMinimumSize(86, 34)
        self.tools_btn.setStyleSheet("""
            QPushButton {
                background: rgba(0, 212, 255, 26);
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 8px;
                color: #00d4ff;
                font-weight: bold;
            }
            QPushButton:hover {
                background: rgba(0, 212, 255, 51);
            }
        """)
        self.tools_btn.clicked.connect(self.show_tools_menu)
        nav_btn_layout.addWidget(self.tools_btn, 1, 1)
        nav_btn_layout.setColumnStretch(0, 1)
        nav_btn_layout.setColumnStretch(1, 1)
        
        nav_layout.addLayout(nav_btn_layout)
        left_layout.addWidget(nav_group)
        
        current_url_group = QGroupBox("当前URL")
        self.current_url_group = current_url_group
        current_url_group.setStyleSheet("""
            QGroupBox {
                color: #00ffc8;
                font-weight: bold;
                border: 1px solid rgba(0, 255, 200, 51);
                border-radius: 10px;
                margin-top: 12px;
                background: rgba(0, 255, 200, 8);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 6px;
            }
        """)
        current_url_layout = QVBoxLayout(current_url_group)
        
        self.current_url_label = QLabel("无")
        self.current_url_label.setStyleSheet("color: #d7e3f5; font-size: 12px; background: transparent; padding: 4px 0;")
        self.current_url_label.setWordWrap(True)
        current_url_layout.addWidget(self.current_url_label)
        
        self.protocol_label = QLabel("协议: -")
        self.protocol_label.setStyleSheet("color: rgba(180, 220, 255, 242); font-size: 12px; background: transparent; padding-bottom: 4px;")
        current_url_layout.addWidget(self.protocol_label)
        
        left_layout.addWidget(current_url_group)
        
        redirect_title = QLabel("跳转历史")
        redirect_title.setStyleSheet("color: #00ffc8; font-weight: bold; font-size: 13px; background: transparent; padding: 4px 0;")
        left_layout.addWidget(redirect_title)
        
        self.redirect_list = QListWidget()
        self.redirect_list.setMaximumHeight(180)
        self.redirect_list.setStyleSheet("""
            QListWidget {
                background: rgba(0, 20, 40, 180);
                border: 1px solid rgba(0, 255, 200, 30);
                border-radius: 8px;
                color: #ffffff;
                font-size: 12px;
                font-family: 'Microsoft YaHei', 'Segoe UI', Consolas, monospace;
                padding: 5px;
            }
            QListWidget::item {
                padding: 8px;
                border-bottom: 1px solid rgba(0, 255, 200, 26);
                border-radius: 4px;
            }
            QListWidget::item:hover {
                background: rgba(0, 255, 200, 26);
            }
            QListWidget::item:selected {
                background: rgba(0, 255, 200, 51);
                color: #00ffc8;
            }
            QScrollBar:vertical {
                background: rgba(0, 0, 0, 76);
                width: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical {
                background: rgba(0, 212, 255, 128);
                border-radius: 4px;
                min-height: 20px;
            }
            QScrollBar::handle:vertical:hover {
                background: rgba(180, 220, 255, 242);
            }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
                height: 0px;
            }
        """)
        left_layout.addWidget(self.redirect_list)
        
        main_layout.addWidget(left_panel)
        
        right_panel = GlassPanel()
        self.right_panel = right_panel
        right_panel.setObjectName("right_panel")
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(15, 15, 15, 15)
        right_layout.setSpacing(10)
        
        status_bar = QHBoxLayout()
        self.status_label = QLabel("沙箱模式 - 安全浏览")
        self.status_label.setWordWrap(False)
        self.status_label.setMinimumHeight(34)
        status_bar.addWidget(self.status_label)
        self.blocked_label = QLabel("拦截资源：0")
        self.blocked_label.setStyleSheet("color: #87d9ff; font-size: 12px; background: transparent;")
        status_bar.addWidget(self.blocked_label)
        status_bar.addStretch()
        
        self.clear_btn = HoverLiftButton("清空日志")
        self.clear_btn.setStyleSheet("""
            QPushButton {
                background: rgba(255, 71, 87, 38);
                border: 1px solid rgba(255, 71, 87, 76);
                border-radius: 6px;
                color: #ff4757;
                font-size: 11px;
                padding: 6px 12px;
            }
            QPushButton:hover {
                background: rgba(255, 71, 87, 64);
            }
        """)
        self.clear_btn.clicked.connect(self.clear_log)
        status_bar.addWidget(self.clear_btn)
        
        right_layout.addLayout(status_bar)
        self.runtime_summary_label = QLabel("模式：等待初始化 | 视图：安全预览 | 跳转 0 | 拦截 0")
        self.runtime_summary_label.setWordWrap(True)
        self.runtime_summary_label.setStyleSheet("color:#9fd4ff;font-size:12px;background:transparent;padding:2px 0 6px 0;")
        right_layout.addWidget(self.runtime_summary_label)
        
        self.content_browser = QTextBrowser()
        self.content_browser.setOpenExternalLinks(False)
        self.content_browser.setStyleSheet("""
            QTextBrowser {
                background: rgba(6, 18, 35, 245);
                border: 1px solid rgba(0, 255, 200, 56);
                border-radius: 10px;
                color: #eef8ff;
                font-size: 12px;
                padding: 12px;
            }
        """)
        self.content_browser.anchorClicked.connect(self.on_link_clicked)
        self.browser_stack = QStackedWidget()
        self.browser_stack.setMinimumHeight(420)
        self.browser_stack.setStyleSheet("background:rgba(5, 18, 35, 46);border:1px solid rgba(0, 255, 200, 31);border-radius:12px;")
        self.browser_placeholder = QWidget()
        self.browser_placeholder.setAttribute(Qt.WA_StyledBackground, True)
        self.browser_placeholder.setStyleSheet("background:transparent;border:none;")
        self.browser_stack.addWidget(self.browser_placeholder)
        self.browser_stack.setCurrentWidget(self.browser_placeholder)
        
        self.log_text = QTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setMaximumHeight(150)
        self.log_text.setStyleSheet("""
            QTextEdit {
                background: rgba(0, 0, 0, 76);
                border: 1px solid rgba(0, 255, 200, 38);
                border-radius: 8px;
                color: #ffffff;
                font-size: 13px;
                font-family: 'Microsoft YaHei', 'Segoe UI', Consolas, monospace;
                padding: 8px;
                line-height: 1.6;
            }
            QTextEdit:hover {
                border: 1px solid rgba(0, 255, 200, 76);
            }
        """)
        # 设置日志的 HTML 格式
        self.log_text.setHtml(translate_literal_text("""
            <div style="color: #00ffc8; font-weight: bold; margin-bottom: 5px;">
                📋 安全日志 - 实时监控所有操作
            </div>
        """))
        
        self.init_web_view(right_layout)
        
        log_group = QGroupBox("安全日志")
        self.log_group = log_group
        log_group.setStyleSheet("""
            QGroupBox {
                color: #00ffc8;
                font-weight: bold;
                border: 1px solid rgba(0, 255, 200, 51);
                border-radius: 10px;
                margin-top: 12px;
                background: rgba(0, 255, 200, 8);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
                padding: 0 6px;
            }
        """)
        log_layout = QVBoxLayout(log_group)
        
        log_layout.addWidget(self.log_text)
        
        right_layout.addWidget(log_group, 1)

        main_layout.addWidget(right_panel, 1)

        self._set_risk_indicator("等待检测", 'neutral')
        self._set_status_banner("沙箱模式 - 安全浏览", 'neutral')
        self._glass_effects = polish_glass_page(self)
        self.log_message("安全沙箱已初始化")
        if HAS_WEBENGINE:
            self.log_message("✅ WebEngine模式已启用")
            self.log_message("✅ 隔离渲染已启用（独立Cookie/存储）")
            self.log_message("✅ 新窗口拦截已启用")
            self.log_message("✅ 表单监控已启用")
        else:
            self.log_message(f"⚠️ 使用受限模式: {WEBENGINE_ERROR}")

    def warm_up(self):
        if HAS_WEBENGINE:
            QTimer.singleShot(0, self._ensure_web_view)

    def _animate_label(self, label):
        if label is None:
            return
        if label in (getattr(self, 'risk_indicator', None), getattr(self, 'status_label', None)):
            return
        effect = label.graphicsEffect()
        if not isinstance(effect, QGraphicsOpacityEffect):
            effect = QGraphicsOpacityEffect(label)
            label.setGraphicsEffect(effect)
        effect.setOpacity(0.55)
        anim = QPropertyAnimation(effect, b'opacity', self)
        anim.setDuration(240)
        anim.setStartValue(0.55)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        anim.start()
        self._status_anim = anim

    def _set_status_banner(self, text, tone='neutral'):
        palette = {
            'neutral': ('rgba(0, 255, 200, 41)', '#dff9f2', 'rgba(0, 255, 200, 56)'),
            'loading': ('rgba(0, 212, 255, 51)', '#d8f0ff', 'rgba(0, 212, 255, 71)'),
            'success': ('rgba(76, 217, 100, 51)', '#e9ffe9', 'rgba(76, 217, 100, 71)'),
            'warning': ('rgba(255, 165, 2, 56)', '#fff4d8', 'rgba(255, 165, 2, 76)'),
            'danger': ('rgba(255, 71, 87, 56)', '#ffe2e7', 'rgba(255, 71, 87, 76)'),
        }
        bg, fg, border = palette.get(tone, palette['neutral'])
        self.status_label.setText(text)
        self.status_label.setStyleSheet(
            f"color:{fg}; font-size:13px; font-weight:bold; background:{bg}; "
            f"border:1px solid {border}; border-radius:12px; padding:8px 12px;"
        )
        self._animate_label(self.status_label)

    def _set_risk_indicator(self, text, tone='neutral'):
        self.risk_indicator.setText(text)
        self.risk_indicator.setToolTip(text)
        if self.risk_indicator.parentWidget() is not None and self.risk_indicator.parentWidget().layout() is not None:
            self.risk_indicator.hide()
            self.risk_indicator.setMinimumHeight(0)
            self.risk_indicator.setMaximumHeight(0)
        if text and text != "等待检测":
            self.status_label.setToolTip(text)
        if text == "等待检测" and tone == 'neutral':
            return
        palette = {
            'neutral': ('rgba(100, 100, 100, 76)', '#d7e3f5'),
            'loading': ('rgba(0, 212, 255, 76)', '#b8ecff'),
            'success': ('rgba(76, 217, 100, 64)', '#e6ffe9'),
            'warning': ('rgba(255, 165, 2, 76)', '#fff1c8'),
            'danger': ('rgba(255, 71, 87, 76)', '#ffe1e7'),
        }
        _bg, fg = palette.get(tone, palette['neutral'])
        self.blocked_label.setStyleSheet(f"color: {fg}; font-size: 12px; background: transparent;")

    def _refresh_runtime_summary(self):
        if not hasattr(self, 'runtime_summary_label'):
            return
        mode_text = '隔离' if self.isolation_mode else '共享'
        if hasattr(self, 'browser_stack') and getattr(self, 'content_browser', None) is not None and self.browser_stack.currentWidget() is self.content_browser:
            view_text = '安全预览'
        elif HAS_WEBENGINE and self.web_view is not None:
            view_text = 'QWebEngineView'
        else:
            view_text = 'QTextBrowser'
        progress_text = f'{int(self._last_browser_progress or 0)}%'
        current_url = str(self.current_url or self._resolve_browser_url()).strip()
        domain = urlparse(current_url).netloc or '-'
        self.runtime_summary_label.setText(
            f"模式：{mode_text} | 视图：{view_text} | 域名：{domain} | "
            f"跳转 {len(self.redirect_history)} | 拦截 {self.blocked_request_count} | 进度 {progress_text}"
        )
    
    def show_tools_menu(self):
        menu = QMenu(self)
        menu.setStyleSheet("""
            QMenu {
                background: rgba(5, 8, 16, 250);
                color: #ffffff;
                border: 1px solid rgba(0, 255, 200, 76);
                border-radius: 12px;
                padding: 8px;
                min-width: 200px;
            }
            QMenu::item {
                padding: 12px 35px;
                border-radius: 8px;
            }
            QMenu::item:selected {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #00ffc8, stop:1 #00d4ff);
                color: #050810;
            }
            QMenu::separator {
                height: 1px;
                background: rgba(0, 255, 200, 51);
                margin: 5px 10px;
            }
        """)
        
        # 安全设置子菜单
        security_menu = menu.addMenu("🛡️ 安全设置")
        
        new_window_widget = QWidget()
        new_window_layout = QHBoxLayout(new_window_widget)
        new_window_layout.setContentsMargins(0, 0, 0, 0)
        self.new_window_cb = QCheckBox("拦截新窗口")
        self.new_window_cb.setChecked(self.block_new_window)
        self.new_window_cb.stateChanged.connect(self.toggle_new_window)
        new_window_layout.addWidget(self.new_window_cb)
        new_window_action = QWidgetAction(security_menu)
        new_window_action.setDefaultWidget(new_window_widget)
        security_menu.addAction(new_window_action)
        
        popup_widget = QWidget()
        popup_layout = QHBoxLayout(popup_widget)
        popup_layout.setContentsMargins(0, 0, 0, 0)
        self.popup_cb = QCheckBox("拦截JS弹窗")
        self.popup_cb.setChecked(self.block_popups)
        self.popup_cb.stateChanged.connect(self.toggle_popup)
        popup_layout.addWidget(self.popup_cb)
        popup_action = QWidgetAction(security_menu)
        popup_action.setDefaultWidget(popup_widget)
        security_menu.addAction(popup_action)
        
        form_widget = QWidget()
        form_layout = QHBoxLayout(form_widget)
        form_layout.setContentsMargins(0, 0, 0, 0)
        self.form_cb = QCheckBox("监控表单输入")
        self.form_cb.setChecked(self.block_forms)
        self.form_cb.stateChanged.connect(self.toggle_form_monitor)
        form_layout.addWidget(self.form_cb)
        form_action = QWidgetAction(security_menu)
        form_action.setDefaultWidget(form_widget)
        security_menu.addAction(form_action)
        
        # 添加禁用表单输入选项
        disable_form_widget = QWidget()
        disable_form_layout = QHBoxLayout(disable_form_widget)
        disable_form_layout.setContentsMargins(0, 0, 0, 0)
        self.disable_form_cb = QCheckBox("禁用表单输入")
        self.disable_form_cb.setChecked(self.disable_form_input)
        self.disable_form_cb.stateChanged.connect(self.toggle_disable_form_input)
        disable_form_layout.addWidget(self.disable_form_cb)
        disable_form_action = QWidgetAction(security_menu)
        disable_form_action.setDefaultWidget(disable_form_widget)
        security_menu.addAction(disable_form_action)
        
        # 检测设置子菜单
        detect_menu = menu.addMenu("🔍 检测设置")
        
        auto_detect_widget = QWidget()
        auto_detect_layout = QHBoxLayout(auto_detect_widget)
        auto_detect_layout.setContentsMargins(0, 0, 0, 0)
        self.auto_detect_cb = QCheckBox("自动检测URL")
        self.auto_detect_cb.setChecked(self.auto_detect)
        self.auto_detect_cb.stateChanged.connect(self.toggle_auto_detect)
        auto_detect_layout.addWidget(self.auto_detect_cb)
        auto_detect_action = QWidgetAction(detect_menu)
        auto_detect_action.setDefaultWidget(auto_detect_widget)
        detect_menu.addAction(auto_detect_action)
        
        isolation_widget = QWidget()
        isolation_layout = QHBoxLayout(isolation_widget)
        isolation_layout.setContentsMargins(0, 0, 0, 0)
        self.isolation_cb = QCheckBox("隔离模式")
        self.isolation_cb.setChecked(self.isolation_mode)
        self.isolation_cb.stateChanged.connect(self.toggle_isolation)
        isolation_layout.addWidget(self.isolation_cb)
        isolation_action = QWidgetAction(detect_menu)
        isolation_action.setDefaultWidget(isolation_widget)
        detect_menu.addAction(isolation_action)

        action_deep_detect = detect_menu.addAction("🧪 立即深度检测")
        action_deep_detect.triggered.connect(
            lambda: self.start_detection(self.current_url or self.url_input.text().strip())
        )
        
        menu.addSeparator()
        
        action_reinit = menu.addAction("🔄 重新初始化WebEngine")
        action_reinit.triggered.connect(self.reinit_webengine)
        
        action_clear = menu.addAction("🗑️ 清空历史")
        action_clear.triggered.connect(self.clear_history)
        
        action_about = menu.addAction("ℹ️ 关于沙箱")
        action_about.triggered.connect(self.show_about)
        
        cb_style = """QCheckBox { color: #ffffff; spacing: 8px; font-size: 13px; }
            QCheckBox::indicator { width: 16px; height: 16px; border-radius: 3px; border: 1px solid #555; background: #1a1a2e; }
            QCheckBox::indicator:checked { background: #00ffc8; border-color: #00ffc8; }"""
        for cb in [self.new_window_cb, self.popup_cb, self.form_cb, self.disable_form_cb,
                    self.auto_detect_cb, self.isolation_cb]:
            if hasattr(cb, 'setStyleSheet'):
                cb.setStyleSheet(cb_style)
        
        pos = self.tools_btn.mapToGlobal(self.tools_btn.rect().bottomLeft())
        menu.exec_(pos)
    
    def toggle_new_window(self):
        self.block_new_window = bool(self.new_window_cb.isChecked()) if hasattr(self, 'new_window_cb') else not self.block_new_window
        if self.web_page:
            self.web_page.block_new_window = self.block_new_window
        self.log_message(f"⚙️ 新窗口拦截: {'启用' if self.block_new_window else '禁用'}")
    
    def toggle_popup(self):
        self.block_popups = bool(self.popup_cb.isChecked()) if hasattr(self, 'popup_cb') else not self.block_popups
        if self.web_page:
            self.web_page.block_popups = self.block_popups
        self.log_message(f"⚙️ JS弹窗拦截: {'启用' if self.block_popups else '禁用'}")
    
    def toggle_form_monitor(self):
        self.block_forms = bool(self.form_cb.isChecked()) if hasattr(self, 'form_cb') else not self.block_forms
        if self.web_page:
            self.web_page.block_forms = self.block_forms
        self.log_message(f"⚙️ 表单监控: {'启用' if self.block_forms else '禁用'}")
    
    def toggle_disable_form_input(self):
        self.disable_form_input = bool(self.disable_form_cb.isChecked()) if hasattr(self, 'disable_form_cb') else not self.disable_form_input
        if self.disable_form_input:
            self.log_message("🚫 表单输入已禁用")
            # 注入禁用脚本
            if self.web_view and self.web_view.page():
                self.web_view.page().runJavaScript(FORM_DISABLE_JS)
        else:
            self.log_message("✅ 表单输入已启用")
            # 刷新页面恢复输入
            if self.web_view:
                self.web_view.reload()
    
    def toggle_auto_detect(self):
        self.auto_detect = bool(self.auto_detect_cb.isChecked()) if hasattr(self, 'auto_detect_cb') else not self.auto_detect
        self.log_message(f"⚙️ 自动检测: {'启用' if self.auto_detect else '禁用'}")
    
    def toggle_isolation(self):
        self.isolation_mode = bool(self.isolation_cb.isChecked()) if hasattr(self, 'isolation_cb') else not self.isolation_mode
        self.log_message(f"⚙️ 隔离模式: {'启用' if self.isolation_mode else '禁用'}")
        self.log_message("⚠️ 需要重新初始化WebEngine才能生效")
    
    def reinit_webengine(self):
        if HAS_WEBENGINE:
            self.log_message("🔄 正在重新初始化WebEngine...")
            
            if self.web_view:
                # 停止并清理旧视图
                self.web_view.stop()
                
                # 从布局中移除
                parent_panel = self.findChild(QWidget, "right_panel")
                if parent_panel and parent_panel.layout():
                    parent_panel.layout().removeWidget(self.web_view)
                
                # 异步删除
                self.web_view.page().deleteLater()
                self.web_view.deleteLater()
                self.web_view = None
                self.web_page = None
            
            # 延迟初始化新视图，确保旧视图已开始清理
            QTimer.singleShot(100, self._do_reinit)
        else:
            self.log_message("⚠️ WebEngine不可用，无法重新初始化")

    def _do_reinit(self):
        right_panel = self.findChild(QWidget, "right_panel")
        if right_panel and right_panel.layout():
            self.init_web_view(right_panel.layout())
            self.log_message("✅ WebEngine重新初始化完成")

    def init_web_view(self, layout):
        if hasattr(self, "browser_stack") and self.browser_stack.parent() is None:
            layout.addWidget(self.browser_stack, 3)
        if self.browser_stack.indexOf(self.content_browser) == -1:
            self.browser_stack.addWidget(self.content_browser)
        if HAS_WEBENGINE:
            self.log_message("🌐 浏览器引擎待命，首次导航时再初始化")
            self.browser_stack.setCurrentWidget(self.browser_placeholder)
            return
        self.content_browser.setHtml(self._build_webengine_unavailable_html())
        if self.browser_stack.indexOf(self.content_browser) == -1:
            self.browser_stack.addWidget(self.content_browser)
        self.browser_stack.setCurrentWidget(self.content_browser)

    def _build_webengine_unavailable_html(self):
        if get_locale() == 'en_US':
            return f"""
            <div style='padding: 20px; text-align: center;'>
                <h2 style='color: #ff6b6b;'>⚠️ WebEngine unavailable</h2>
                <p style='color: #666;'>Sandbox is running in restricted mode</p>
                <p style='color: #999; font-size: 11px;'>Error: {WEBENGINE_ERROR[:100] if WEBENGINE_ERROR else "Unknown error"}</p>
                <hr style='margin: 20px 0;'>
                <p style='color: #333;'>Available safe browsing options:</p>
                <ul style='text-align: left; color: #555;'>
                    <li>Enter a URL and click "Go" to fetch page content</li>
                    <li>Click "🌐 Browser" to open in the system browser</li>
                    <li>All form submissions and scripts will be blocked</li>
                </ul>
            </div>
            """
        return translate_literal_text(f"""
        <div style='padding: 20px; text-align: center;'>
            <h2 style='color: #ff6b6b;'>⚠️ WebEngine不可用</h2>
            <p style='color: #666;'>沙箱功能使用受限模式运行</p>
            <p style='color: #999; font-size: 11px;'>错误: {WEBENGINE_ERROR[:100] if WEBENGINE_ERROR else "未知错误"}</p>
            <hr style='margin: 20px 0;'>
            <p style='color: #333;'>可用的安全浏览方式:</p>
            <ul style='text-align: left; color: #555;'>
                <li>输入网址后点击"前往"获取网页内容</li>
                <li>点击"🌐 浏览器"在系统浏览器中打开</li>
                <li>所有表单提交和脚本将被拦截</li>
            </ul>
        </div>
        """)

    def _ensure_web_view(self):
        if self._webengine_initialized and self.web_view is not None and self.web_view.page() is not None:
            return True
        if not HAS_WEBENGINE:
            return False
        try:
            self.web_view = QWebEngineView()
            self.web_view.setStyleSheet("""
                QWebEngineView {
                    background: #030508;
                    border: 1px solid rgba(0, 255, 200, 26);
                    border-radius: 10px;
                }
            """)
            if self.isolation_mode:
                self.profile = QWebEngineProfile("SandboxProfile_" + str(id(self)), self.web_view)
                self.profile.setHttpCacheType(QWebEngineProfile.MemoryHttpCache)
                self.profile.setPersistentCookiesPolicy(QWebEngineProfile.NoPersistentCookies)
                self.profile.setPersistentStoragePath("")
                self.profile.setCachePath("")
                self.log_message("🔒 使用隔离 Profile（不共享 Cookie/缓存，无磁盘存储）")
            else:
                self.profile = QWebEngineProfile.defaultProfile()
                self.log_message("🌐 使用系统浏览器 Profile（提升兼容性与加载速度）")
            try:
                self.request_interceptor = SandboxRequestInterceptor(self)
                self.request_interceptor.request_blocked.connect(self.on_request_blocked)
                interceptor_setter = (
                    getattr(self.profile, 'setUrlRequestInterceptor', None)
                    or getattr(self.profile, 'setRequestInterceptor', None)
                )
                if callable(interceptor_setter):
                    interceptor_setter(self.request_interceptor)
                    self.log_message("🧱 已启用资源拦截器（协议/可执行下载）")
                else:
                    self.log_message("⚠️ 当前 Qt 绑定不支持请求拦截器接口")
            except Exception as interceptor_err:
                self.log_message(f"⚠️ 资源拦截器启用失败: {str(interceptor_err)[:80]}")
            self.settings = self.web_view.settings()
            self.settings.setAttribute(QWebEngineSettings.PluginsEnabled, False)
            self.settings.setAttribute(QWebEngineSettings.JavascriptEnabled, True)
            self.settings.setAttribute(QWebEngineSettings.LocalStorageEnabled, True)
            self.settings.setAttribute(QWebEngineSettings.AllowRunningInsecureContent, False)
            for attr_name, attr_value in (
                ('JavascriptCanOpenWindows', False),
                ('LocalContentCanAccessRemoteUrls', False),
                ('XSSAuditingEnabled', True),
            ):
                attr = getattr(QWebEngineSettings, attr_name, None)
                if attr is not None:
                    self.settings.setAttribute(attr, attr_value)
            self.web_page = SafeWebPage(self.profile, self.web_view)
            self.web_page.log_callback = self.log_message
            self.web_page.url_change_callback = self.on_url_redirect
            self.web_page.block_new_window = self.block_new_window
            self.web_page.block_popups = self.block_popups
            self.web_page.block_forms = self.block_forms
            self.web_view.setPage(self.web_page)
            self.web_view.urlChanged.connect(self.on_url_changed)
            self.web_view.loadStarted.connect(self.on_load_started)
            self.web_view.loadProgress.connect(self.on_load_progress)
            self.web_view.loadFinished.connect(self.on_load_finished)
            self.web_view.renderProcessTerminated.connect(self.on_render_crash)
            if self.browser_stack.indexOf(self.web_view) == -1:
                self.browser_stack.addWidget(self.web_view)
            self.web_view.show()

            if not hasattr(self, '_loading_overlay'):
                pass

            self._webengine_initialized = True
            self.log_message("✅ WebEngine组件初始化成功")
            return True
        except Exception as exc:
            self.log_message(f"⚠️ WebEngine初始化失败: {str(exc)[:50]}")
            self.web_view = None
            self.web_page = None
            self.profile = None
            self._webengine_initialized = False
            return False
    
    def update_security_settings(self):
        if self.web_page:
            self.web_page.block_new_window = self.block_new_window
            self.web_page.block_popups = self.block_popups
            self.web_page.block_forms = self.block_forms
            self.log_message(f"⚙️ 安全设置已更新")

    def set_detector(self, detector):
        """注入全局检测器，避免沙箱内重复初始化。"""
        self.detector = detector
        if detector is not None:
            self.log_message("✅ 沙箱检测器已切换为共享引擎")

    def on_request_blocked(self, url, reason):
        self.blocked_request_count += 1
        if hasattr(self, 'blocked_label'):
            self.blocked_label.setText(f"🧱 拦截资源: {self.blocked_request_count}")
        self._refresh_runtime_summary()

        # 避免日志刷屏：前 10 条全部记录，之后每 5 条记录一次
        if self.blocked_request_count <= 10 or self.blocked_request_count % 5 == 0:
            self.log_message(f"🚫 已拦截资源请求: {reason} | {url[:90]}")
    
    def log_message(self, msg):
        msg = translate_literal_text(msg)
        timestamp = datetime.now().strftime('%H:%M:%S')
        
        # 根据消息类型设置颜色和图标
        if "✅" in msg or "成功" in msg:
            color = "#00ff88"
            icon = "✔️"
        elif "⚠️" in msg or "警告" in msg or "受限" in msg:
            color = "#ffa502"
            icon = "⚡"
        elif "❌" in msg or "错误" in msg or "失败" in msg:
            color = "#ff4757"
            icon = "✖️"
        elif "🔄" in msg or "重新" in msg:
            color = "#00d4ff"
            icon = "🔁"
        elif "⚙️" in msg or "配置" in msg:
            color = "#7b2cbf"
            icon = "⚙️"
        elif "🔒" in msg or "安全" in msg:
            color = "#00ffc8"
            icon = "🔒"
        elif "🌐" in msg or "浏览器" in msg:
            color = "#00d4ff"
            icon = "🌐"
        elif "📋" in msg:
            color = "#ffd93d"
            icon = "📋"
        elif "🗑️" in msg:
            color = "#ff6b6b"
            icon = "🗑️"
        else:
            color = "#e0f2fe"
            icon = "ℹ️"
        
        # 使用 HTML 格式化日志消息
        html_msg = f"""
        <div style="margin: 3px 0; padding: 2px 0; border-bottom: 1px solid rgba(0, 255, 200, 26);">
            <span style="color: #bccde4; font-size: 11px;">[{timestamp}]</span>
            <span style="color: {color}; margin-left: 5px;">{icon} {msg}</span>
        </div>
        """
        self.log_text.append(html_msg)
        scrollbar = self.log_text.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())
    
    def clear_log(self):
        self.log_text.clear()
        self.log_message("📋 日志已清空")
    
    def clear_history(self):
        self.redirect_list.clear()
        self.redirect_history = []
        self.visit_history = []
        self.blocked_request_count = 0
        if hasattr(self, 'blocked_label'):
            self.blocked_label.setText("🧱 拦截资源: 0")
        self._refresh_runtime_summary()
        self.log_message("🗑️ 历史记录已清空")
    
    def show_about(self):
        about_text = """
        <h2 style='color: #00ffc8;'>安全沙箱</h2>
        <p><b style='color: #00d4ff;'>版本：</b>2.0</p>
        <p><b style='color: #00d4ff;'>功能：</b></p>
        <ul>
            <li>隔离浏览环境</li>
            <li>实时钓鱼检测</li>
            <li>表单监控与拦截</li>
            <li>危险元素过滤</li>
            <li>URL跳转追踪</li>
        </ul>
        <p><b style='color: #00d4ff;'>提示：</b>沙箱模式下所有操作均被监控，敏感信息输入会被警告。</p>
        """
        QMessageBox.about(self, "关于安全沙箱", about_text)
    
    def navigate_to_url(self, url=None):
        if isinstance(url, bool) or url is None:
            url = self.url_input.text().strip()

        if not url:
            self.log_message("\u8bf7\u5148\u8f93\u5165\u7f51\u5740")
            return

        normalized_url, error = normalize_user_url(url, default_scheme='https')
        if error:
            self.log_message(f"⚠️ 输入网址无效：{error}")
            QMessageBox.warning(self, '网址无效', error)
            return
        if normalized_url != url:
            self.log_message(f"自动规范化网址：{normalized_url}")
        url = normalized_url

        self.previous_url = self.current_url
        self.current_url = url
        self._navigation_token += 1
        navigation_token = self._navigation_token

        self.url_input.setText(url)
        self.update_current_url_display(url)
        self.add_to_redirect_history(url, "\u7528\u6237\u5bfc\u822a")
        self._set_risk_indicator("\u7b49\u5f85\u68c0\u6d4b", 'neutral')
        self._set_status_banner("\u6b63\u5728\u52a0\u8f7d\u9875\u9762", 'loading')
        self.log_message(f"\u5f00\u59cb\u52a0\u8f7d\uff1a{url}")

        if self.auto_detect:
            QTimer.singleShot(900, lambda token=navigation_token, target=url: self._start_auto_detect_if_current(token, target))

        if HAS_WEBENGINE and self._ensure_web_view():
            try:
                if hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.web_view) >= 0:
                    self.browser_stack.setCurrentWidget(self.web_view)
                self.web_view.show()
                self.web_view.raise_()
                qurl = QUrl(url)
                self._last_requested_browser_url = qurl.toString()
                self._last_browser_progress = 0
                self._last_browser_success = False
                self._browser_view_ready = False
                self.web_view.setUrl(qurl)
                QTimer.singleShot(2400, lambda token=navigation_token, target=url: self._stabilize_browser_state(token, target))
                QTimer.singleShot(700, self.inject_form_monitor_safe)
                return
            except Exception as exc:
                self.log_message(f"\u6d4f\u89c8\u5668\u52a0\u8f7d\u5931\u8d25\uff1a{str(exc)[:80]}")
                self._set_status_banner("\u6d4f\u89c8\u5668\u6a21\u5f0f\u542f\u52a8\u5931\u8d25", 'danger')

        if hasattr(self, 'content_browser') and self.content_browser:
            loading_html = f"""
            <div style='display:flex;align-items:center;justify-content:center;height:100%;min-height:280px;'>
                <div style='text-align:center;color:#dff8ff;font-family:\"Microsoft YaHei UI\",sans-serif;'>
                    <div style='font-size:18px;font-weight:800;margin-bottom:10px;'>\u6b63\u5728\u52a0\u8f7d\u5b89\u5168\u9884\u89c8</div>
                    <div style='color:#86b6d8;font-size:12px;'>{url}</div>
                </div>
            </div>
            """
            self.content_browser.setHtml(loading_html)
            self.fetch_web_content(url)
            if hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.content_browser) >= 0:
                self.browser_stack.setCurrentWidget(self.content_browser)
            self.log_message("\u5df2\u5207\u6362\u5230\u5b89\u5168\u9884\u89c8\u6a21\u5f0f")
        else:
            self.log_message("\u5f53\u524d\u65e0\u6cd5\u521d\u59cb\u5316\u9884\u89c8\u7ec4\u4ef6")
            QMessageBox.warning(self, "\u63d0\u793a", "\u5f53\u524d\u65e0\u6cd5\u6253\u5f00\u8be5\u9875\u9762")

    def _start_auto_detect_if_current(self, token, url):
        if token != self._navigation_token:
            return
        if not self.auto_detect:
            return
        current_text = (self.url_input.text() or '').strip()
        if current_text and current_text != url:
            return
        self.start_detection(url)
    
    def inject_form_monitor(self):
        if self.web_view and self.block_forms:
            try:
                self.web_view.page().runJavaScript(FORM_MONITOR_JS)
                self.log_message("✅ 表单监控脚本已注入")
            except Exception as e:
                self.log_message(f"⚠️ 表单监控注入失败：{str(e)[:30]}")
    
    def inject_form_monitor_safe(self):
        """安全的表单监控注入（带错误处理）"""
        try:
            if self.web_view and self.web_view.page() and self.block_forms:
                # 等待页面加载完成后再注入
                def do_inject():
                    try:
                        self.web_view.page().runJavaScript(FORM_MONITOR_JS)
                        self.log_message("✅ 增强监控脚本已注入")
                    except Exception as e:
                        self.log_message(f"⚠️ 监控脚本注入失败：{str(e)[:40]}")
                
                # 延迟注入，确保页面已加载
                QTimer.singleShot(1500, do_inject)
        except Exception as e:
            pass  # 静默失败，避免影响用户体验
    
    def start_detection(self, url):
        normalized_url, error = normalize_user_url(url, default_scheme='https')
        if error:
            self.log_message(f"⚠️ 无法检测当前网址：{error}")
            return
        url = normalized_url
        if not url:
            self.log_message("⚠️ 无可检测URL")
            return

        now = time.time()
        if url == self._last_detect_url and (now - self._last_detect_ts) < 3.0:
            self.log_message("⏱️ 跳过重复检测请求（3秒内同URL）")
            return

        if self.detection_worker and self.detection_worker.isRunning():
            self.log_message("⏳ 上一轮检测尚未完成，已忽略本次触发")
            return

        self._last_detect_url = url
        self._last_detect_ts = now
        self._set_risk_indicator("正在检测", 'loading')
        
        username = getattr(self.parent_window, 'username', None)
        self._register_worker('detection_worker', DetectionWorker(url, detector=self.detector, username=username))
        self.detection_worker.finished.connect(self.on_detection_finished)
        self.detection_worker.error.connect(self.on_detection_error)
        self.detection_worker.start()
    
    def on_detection_finished(self, result):
        self._release_worker_later('detection_worker', self.sender() or self.detection_worker)
        self.detection_result = result
        risk_level = result.get('risk_level', '未知')
        final_score = result.get('final_score', 0)
        
        if risk_level == "高":
            msg = f"高风险 {final_score:.1%}"
        elif risk_level == "中":
            msg = f"中风险 {final_score:.1%}"
        elif risk_level == "低":
            msg = f"低风险 {final_score:.1%}"
        else:
            msg = f"安全 {final_score:.1%}"
        
        tone = 'danger' if risk_level == '高' else 'warning' if risk_level in ('中', '低') else 'success'
        self._set_risk_indicator(msg, tone)
        
        self.log_message(f"🔍 检测完成: {risk_level}风险 ({final_score:.1%})")
        
        if risk_level == "高":
            self.show_warning_banner(f"⚠️ 此页面被检测为钓鱼网站，风险评分 {final_score:.1%}")
    
    def on_detection_error(self, error):
        self._release_worker_later('detection_worker', self.sender() or self.detection_worker)
        self._set_risk_indicator("检测失败", 'danger')
        self.log_message(f"❌ 检测失败: {error}")
    
    def show_warning_banner(self, message):
        if HAS_WEBENGINE and self.web_view:
            js = f"""
            (function() {{
                var banner = document.createElement('div');
                banner.id = 'phishing-warning-banner';
                banner.style.cssText = 'position:fixed;top:0;left:0;right:0;background:linear-gradient(135deg,#ff4757,#c0392b);color:white;padding:15px;text-align:center;z-index:2147483647;font-size:14px;font-weight:bold;box-shadow:0 4px 15px rgba(0, 0, 0, 102);animation:pulse 2s infinite;';
                banner.innerHTML = '{message} <button onclick="this.parentElement.remove()" style="margin-left:15px;padding:5px 15px;border:none;border-radius:4px;cursor:pointer;background:white;color:#ff4757;font-weight:bold;">关闭</button>';
                document.body.insertBefore(banner, document.body.firstChild);
                
                var style = document.createElement('style');
                style.textContent = '@keyframes pulse {{ 0%, 100% {{ opacity: 1; }} 50% {{ opacity: 0.8; }} }}';
                document.head.appendChild(style);
            }})();
            """
            self.web_view.page().runJavaScript(js)
    
    def update_current_url_display(self, url):
        self.current_url_label.setText(url)
        
        parsed = urlparse(url)
        protocol = parsed.scheme.upper()
        is_https = parsed.scheme == 'https'
        
        if is_https:
            self.protocol_label.setText(f"协议: 🔒 {protocol} (安全)")
            self.protocol_label.setStyleSheet("color: #00ff88; font-size: 11px; background: transparent;")
        else:
            self.protocol_label.setText(f"协议: ⚠️ {protocol} (不安全)")
            self.protocol_label.setStyleSheet("color: #ffa502; font-size: 11px; background: transparent;")
        self._refresh_runtime_summary()
    
    def on_url_redirect(self, url, reason):
        self.log_message(f"🔀 URL跳转: {reason}")
        self.add_to_redirect_history(url, reason)
        self.check_protocol_downgrade(url)
        self.check_domain_change(url)
    
    def check_protocol_downgrade(self, new_url):
        if self.current_url.startswith('https://') and new_url.startswith('http://'):
            self.log_message("⚠️ 警告: 检测到HTTPS降级为HTTP!")
            QMessageBox.warning(self, "安全警告", 
                "检测到从HTTPS降级到HTTP！\n您的连接可能被劫持，请谨慎操作。")
    
    def check_domain_change(self, new_url):
        try:
            old_domain = urlparse(self.current_url).netloc
            new_domain = urlparse(new_url).netloc
            
            if old_domain and new_domain and old_domain != new_domain:
                self.log_message(f"⚠️ 域名变更: {old_domain} → {new_domain}")
        except (ValueError, AttributeError) as exc:
            self.log_message(f"域名解析失败: {exc}")
    
    def add_to_redirect_history(self, url, reason):

        timestamp = datetime.now().strftime('%H:%M:%S')
        
        # 根据原因设置图标和颜色
        if "跳转" in reason or "redirect" in reason.lower():
            icon = "🔀"
            color = "#00d4ff"
        elif "输入" in reason or "input" in reason.lower():
            icon = "⌨️"
            color = "#00ffc8"
        elif "导航" in reason or "navigation" in reason.lower():
            icon = "🧭"
            color = "#7b2cbf"
        else:
            icon = "ℹ️"
            color = "#e0f2fe"
        
        # 创建纯文本项（QListWidgetItem 不支持 HTML）
        display_text = f"[{timestamp}] {icon} {reason}: {url[:40]}..."
        item = QListWidgetItem(display_text)
        item.setForeground(QColor(color))  # 设置文字颜色
        item.setToolTip(f"{reason}: {url}")
        item.setData(Qt.UserRole, url)
        item.setSizeHint(QSize(0, 28))  # 增加行高
        self.redirect_list.insertItem(0, item)
        
        self.redirect_history.append({
            'url': url,
            'reason': reason,
            'time': timestamp
        })
        self._refresh_runtime_summary()
    
    def fetch_web_content(self, url):
        self._set_status_banner("沙箱模式 - 正在获取网页内容", 'loading')
        self.log_message(f"📥 正在从 {url} 获取内容...")
        
        self._register_worker('fetcher', WebContentFetcher(url))
        self.fetcher.finished.connect(self.on_content_fetched)
        self.fetcher.error.connect(self.on_fetch_error)
        self.fetcher.start()
    
    def on_content_fetched(self, url, content):
        self._release_worker_later('fetcher', self.sender() or self.fetcher)
        self._set_status_banner("沙箱模式 - 安全预览已加载", 'success')
        self.log_message(f"✅ 成功获取网页内容 ({len(content)} 字节)")
        
        safe_content = self.sanitize_html(content, url)
        self.content_browser.setHtml(safe_content)
        if hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.content_browser) >= 0:
            self.browser_stack.setCurrentWidget(self.content_browser)
        self.log_message("✅ 网页内容已加载 (已过滤危险元素)")

    def on_fetch_error(self, error):
        self._release_worker_later('fetcher', self.sender() or self.fetcher)
        self._set_status_banner("沙箱模式 - 获取失败", 'danger')
        self.log_message(f"❌ 获取失败: {error}")
        
        error_html = f"""
        <div style='padding: 20px; text-align: center;'>
            <h2 style='color: #ff6b6b;'>❌ 无法获取网页</h2>
            <p style='color: #666;'>错误: {error}</p>
        </div>
        """
        self.content_browser.setHtml(error_html)
        if hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.content_browser) >= 0:
            self.browser_stack.setCurrentWidget(self.content_browser)
    
    def sanitize_html(self, html, base_url):
        html = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.IGNORECASE | re.DOTALL)
        html = re.sub(r'<script[^>]*/>', '', html, flags=re.IGNORECASE)
        html = re.sub(r'<iframe[^>]*>.*?</iframe>', '', html, flags=re.IGNORECASE | re.DOTALL)
        html = re.sub(r'<object[^>]*>.*?</object>', '', html, flags=re.IGNORECASE | re.DOTALL)
        html = re.sub(r'<embed[^>]*>', '', html, flags=re.IGNORECASE)
        html = re.sub(r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]*>', '', html, flags=re.IGNORECASE)
        html = re.sub(r'<link[^>]+rel\s*=\s*["\']?prefetch["\']?[^>]*>', '', html, flags=re.IGNORECASE)
        html = re.sub(r'on\w+\s*=', 'data-blocked=', html, flags=re.IGNORECASE)
        html = re.sub(r'target\s*=\s*["\']?_blank["\']?', 'target="_self"', html, flags=re.IGNORECASE)
        html = re.sub(r'<form\b', '<form onsubmit="return false;"', html, flags=re.IGNORECASE)
        
        safe_style = """
        <style>
            body { font-family: 'Microsoft YaHei', Arial, sans-serif; margin: 10px; }
            img { max-width: 100%; height: auto; }
            a { color: #0066cc; }
            .blocked-warning { 
                background: #fff3cd; 
                border: 1px solid #ffc107; 
                padding: 10px; 
                margin: 10px 0; 
                border-radius: 5px;
            }
        </style>
        """
        
        warning = """
        <div class="blocked-warning">
            ⚠️ 安全提示: 此页面已在沙箱中打开，危险元素已被过滤。<br>
            所有脚本、表单提交和新窗口打开已被拦截。
        </div>
        """
        
        return safe_style + warning + html
    
    def on_link_clicked(self, url):
        new_url = url.toString()
        self.log_message(f"🔗 点击链接: {new_url}")
        self.navigate_to_url(new_url)
    
    def open_in_browser(self):
        url = self.url_input.text().strip()
        if not url:
            QMessageBox.warning(self, "提示", "请先输入网址")
            return
        
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        self.log_message(f"🌐 在系统浏览器中打开: {url}")
        webbrowser.open(url)
    
    def on_url_changed(self, url):
        new_url = url.toString()
        self.url_input.setText(new_url)
        self.update_current_url_display(new_url)
        if new_url:
            self._last_committed_browser_url = new_url
        if self._mark_browser_view_ready(new_url):
            self._set_status_banner("浏览器视图已打开", 'neutral')
        if HAS_WEBENGINE and self.web_view and hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.web_view) >= 0:
            self.browser_stack.setCurrentWidget(self.web_view)
        
        if self.current_url and new_url != self.current_url:
            self.on_url_redirect(new_url, "页面跳转")
            self.current_url = new_url
            
            if self.auto_detect:
                self.start_detection(new_url)
        self._refresh_runtime_summary()

    def on_load_started(self):
        self._last_browser_progress = 0
        self._last_browser_success = False
        if HAS_WEBENGINE and self.web_view and hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.web_view) >= 0:
            self.browser_stack.setCurrentWidget(self.web_view)
        current_url = self._resolve_browser_url()
        if hasattr(self, '_loading_overlay'):
            self._loading_overlay.show_loading('Analyzing page...', current_url)
        if current_url:
            self.update_current_url_display(current_url)
        if self._mark_browser_view_ready(current_url):
            self._set_status_banner("浏览器视图已打开", 'neutral')
        else:
            self._set_status_banner("浏览器页面加载中", 'loading')

        self._refresh_runtime_summary()

    def on_load_progress(self, progress):
        progress = max(0, min(int(progress or 0), 100))
        if progress <= 0:
            return
        self._last_browser_progress = progress
        if self._mark_browser_view_ready():
            self._set_status_banner("浏览器视图已打开，等待页面完成", 'neutral')
        elif progress >= 90:
            self._set_status_banner("浏览器视图已打开，等待页面完成", 'neutral')
        else:
            self._set_status_banner(f"浏览器页面加载中 {progress}%", 'loading')
    
        self._refresh_runtime_summary()

    def on_load_finished(self, success):
        self._last_browser_success = bool(success)
        current_url = self._resolve_browser_url()
        if current_url:
            self.current_url = current_url
            self._last_committed_browser_url = current_url
            self._mark_browser_view_ready(current_url)
            self.url_input.setText(current_url)
            self.update_current_url_display(current_url)
        if success:
            self._set_status_banner("\u9875\u9762\u5df2\u52a0\u8f7d", 'success')
            self.log_message("\u9875\u9762\u52a0\u8f7d\u5b8c\u6210")
            if hasattr(self, '_loading_overlay'):
                self._loading_overlay.hide_loading(success=True)
            if HAS_WEBENGINE and self.web_view and hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.web_view) >= 0:
                self.browser_stack.setCurrentWidget(self.web_view)
            if self.web_view and self.block_forms:
                self.inject_form_monitor()
            self._refresh_runtime_summary()
            return

        if HAS_WEBENGINE and self.web_view and hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.web_view) >= 0:
            self.browser_stack.setCurrentWidget(self.web_view)
        if not current_url or current_url == 'about:blank':
            self._set_status_banner("\u9875\u9762\u52a0\u8f7d\u5931\u8d25", 'danger')
            self.log_message("\u9875\u9762\u52a0\u8f7d\u5931\u8d25")
            if hasattr(self, '_loading_overlay'):
                self._loading_overlay.hide_loading(success=False)
            self._refresh_runtime_summary()
            return

        self._set_status_banner(f"\u9875\u9762\u90e8\u5206\u52a0\u8f7d\uff1a{current_url[:42]}", 'warning')
        self.log_message(f"\u9875\u9762\u672a\u5b8c\u6574\u52a0\u8f7d\uff1a{current_url[:50]}")
        self._refresh_runtime_summary()

    def _resolve_browser_url(self, fallback=''):
        if self.web_view is not None:
            try:
                resolved = self.web_view.url().toString()
            except Exception:
                resolved = ''
            if resolved:
                return resolved
        return (
            str(fallback or '').strip()
            or str(self._last_committed_browser_url or '').strip()
            or str(self._last_requested_browser_url or '').strip()
            or str(self.current_url or '').strip()
        )

    def _mark_browser_view_ready(self, url=''):
        candidate = str(url or self._resolve_browser_url()).strip().lower()
        if candidate and candidate != 'about:blank':
            self._browser_view_ready = True
        return self._browser_view_ready

    def _stabilize_browser_state(self, token, fallback_url=''):
        if token != self._navigation_token:
            return
        if not (HAS_WEBENGINE and self.web_view):
            return
        if hasattr(self, 'browser_stack') and self.browser_stack.currentWidget() is not self.web_view:
            return
        current_url = self._resolve_browser_url(fallback_url)
        if current_url:
            self.current_url = current_url
            self.url_input.setText(current_url)
            self.update_current_url_display(current_url)
            self._mark_browser_view_ready(current_url)
        if self._last_browser_success:
            self._set_status_banner("页面已加载", 'success')
            return
        if self._browser_view_ready and current_url and self._last_browser_progress >= 80:
            self._set_status_banner("浏览器视图已打开，等待页面完成", 'neutral')
        elif self._browser_view_ready and current_url:
            self._set_status_banner("浏览器视图已打开", 'neutral')

    def _image_is_unusable(self, image):
        if image.isNull():
            return True
        width = max(1, image.width())
        height = max(1, image.height())
        step_x = max(1, width // 24)
        step_y = max(1, height // 24)
        total = 0
        dark = 0
        bright = 0
        min_level = 255
        max_level = 0
        for y in range(0, height, step_y):
            for x in range(0, width, step_x):
                color = image.pixelColor(x, y)
                level = int((color.red() + color.green() + color.blue()) / 3)
                total += 1
                min_level = min(min_level, level)
                max_level = max(max_level, level)
                if level <= 20:
                    dark += 1
                if level >= 245:
                    bright += 1
        if total == 0:
            return True
        dark_ratio = dark / total
        bright_ratio = bright / total
        return (dark_ratio >= 0.9 and max_level <= 45) or (bright_ratio >= 0.88) or ((max_level - min_level) <= 18)

    def _switch_to_content_preview(self, url, reason):
        if reason:
            self.log_message(reason)
        if url:
            self.fetch_web_content(url)
        if hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.content_browser) >= 0:
            self.browser_stack.setCurrentWidget(self.content_browser)

    def _fallback_if_browser_not_ready(self, token, url):
        if token != self._navigation_token:
            return
        if not hasattr(self, 'browser_stack'):
            return
        if self.browser_stack.currentWidget() is self.web_view:
            return
        if self.browser_stack.currentWidget() is self.content_browser:
            plain = self.content_browser.toPlainText().strip()
            if not plain or '正在加载网页' in plain:
                self._switch_to_content_preview(url, '⚠️ 浏览器视图加载超时，已切换到安全预览')
            return
        self._switch_to_content_preview(url, '⚠️ 浏览器视图加载超时，已切换到安全预览')

    def _fallback_if_surface_invalid(self, token, url):
        if token != self._navigation_token:
            return
        if not (HAS_WEBENGINE and self.web_view):
            return
        if hasattr(self, 'browser_stack') and self.browser_stack.currentWidget() is not self.web_view:
            return
        try:
            pixmap = self.web_view.grab()
            if pixmap.isNull() or self._image_is_unusable(pixmap.toImage()):
                self._switch_to_content_preview(url, '⚠️ 浏览器视图未正确渲染，已切换到安全预览')
        except ImportError:
            self._switch_to_content_preview(url, '⚠️ 浏览器视图渲染异常，已切换到安全预览')
    
    def _probe_loaded_page(self):
        if not (HAS_WEBENGINE and self.web_view and self.web_view.page()):
            return
        current_url = self.web_view.url().toString() or self.current_url
        def handle_probe(result):
            if isinstance(result, str) and result.strip():
                if hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.web_view) >= 0:
                    self.browser_stack.setCurrentWidget(self.web_view)
                return
            if current_url:
                self.log_message('⚠️ 浏览器视图未返回正文，已回退到 HTML 预览')
                self.fetch_web_content(current_url)
                if hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.content_browser) >= 0:
                    self.browser_stack.setCurrentWidget(self.content_browser)
        self.web_view.page().runJavaScript("document.body ? document.body.innerText.trim().slice(0, 120) : ''", handle_probe)

    def on_render_crash(self, terminationType, exitCode):
        self.log_message(f"❌ 渲染进程崩溃: {terminationType}, 退出码: {exitCode}")
        self._set_status_banner("沙箱模式 - 浏览器渲染异常", 'danger')
        if hasattr(self, 'browser_stack') and self.browser_stack.indexOf(self.content_browser) >= 0:
            self.content_browser.setHtml(
                "<div style='padding:20px;color:#eef8ff;'>浏览器渲染出现异常，已切换到安全预览模式。</div>"
            )
            self.browser_stack.setCurrentWidget(self.content_browser)

    def refresh_theme_styles(self):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        accent = tokens.get('accent', '#28c9ff')
        accent_soft = tokens.get('accent_soft', 'rgba(40, 201, 255, 184)')
        panel_bg = tokens.get('panel_bg', 'rgba(8, 20, 38, 199)')
        text_main = tokens.get('text_main', '#eaf4ff')
        text_muted = tokens.get('text_muted', '#88a5c7')
        secondary_text = '#4b6279' if mode == 'light' else '#bfdced'
        input_bg = tokens.get('input_bg', 'rgba(9, 22, 40, 235)')
        header_bg = tokens.get('header_bg', panel_bg)
        window_bg = tokens.get('window_bg', '#f3f7fb')
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setStyleSheet(f'background:{window_bg};')
        if hasattr(self, 'page_title_label'):
            self.page_title_label.setStyleSheet(
                f'color:{accent}; font-size: 24px; font-weight: bold; background: transparent;'
            )
        group_style = (
            f'QGroupBox{{color:{accent};font-weight:bold;border:1px solid {accent_soft};'
            f'border-radius:10px;margin-top:12px;background:{panel_bg};}}'
            'QGroupBox::title{subcontrol-origin:margin;left:12px;padding:0 6px;}'
        )
        for group in (
            getattr(self, 'nav_group', None),
            getattr(self, 'current_url_group', None),
            getattr(self, 'redirect_group', None),
            getattr(self, 'log_group', None),
        ):
            if group is not None:
                group.setStyleSheet(group_style)
        self.url_input.setStyleSheet(
            f"QLineEdit{{background:{input_bg};border:1px solid {accent_soft};border-radius:8px;padding:10px 14px;color:{text_main};font-size:13px;}}"
            f"QLineEdit:hover{{border-color:{accent};}}"
            f"QLineEdit:focus{{border:2px solid {accent};background:{panel_bg};}}"
        )
        self.browser_stack.setStyleSheet(
            f"background:{panel_bg};border:1px solid {accent_soft};border-radius:12px;"
        )
        if hasattr(self, 'browser_placeholder'):
            self.browser_placeholder.setStyleSheet(f'background:{input_bg};border:none;')
        if hasattr(self, 'content_browser'):
            self.content_browser.setStyleSheet(
                f'QTextBrowser{{background:{input_bg};border:1px solid {accent_soft};border-radius:10px;'
                f'color:{text_main};font-size:12px;padding:12px;}}'
            )
        if hasattr(self, 'log_text'):
            self.log_text.setStyleSheet(
                f'QTextEdit{{background:{input_bg};border:1px solid {accent_soft};border-radius:8px;'
                f'color:{text_main};font-size:13px;padding:8px;line-height:1.6;}}'
                f'QTextEdit:hover{{border:1px solid {accent};}}'
            )
        if hasattr(self, 'status_label'):
            self.status_label.setStyleSheet(f'color:{text_main};font-size:14px;font-weight:800;background:transparent;')
        if hasattr(self, 'blocked_label'):
            self.blocked_label.setStyleSheet(f'color:{secondary_text}; font-size: 12px; font-weight:700; background: transparent;')
        if hasattr(self, 'runtime_summary_label'):
            self.runtime_summary_label.setStyleSheet(
                f'color:{secondary_text};font-size:12px;font-weight:700;background:transparent;padding:2px 0 6px 0;'
            )
        self.current_url_label.setStyleSheet(f"color:{text_main}; font-size: 12px; background: transparent; padding: 4px 0;")
        if hasattr(self, 'protocol_label'):
            self.protocol_label.setStyleSheet(
                f'color:{secondary_text}; font-size: 12px; font-weight:700; background: transparent; padding-bottom: 4px;'
            )
        self.redirect_list.setStyleSheet(
            f"QListWidget{{background:{input_bg};border:1px solid {accent_soft};border-radius:8px;color:{text_main};font-size:12px;padding:5px;}}"
            f"QListWidget::item{{padding:8px;border-bottom:1px solid {accent_soft};border-radius:4px;}}"
            f"QListWidget::item:hover{{background:{panel_bg};}}"
            f"QListWidget::item:selected{{background:{accent_soft};color:#ffffff;}}"
        )
        if hasattr(self, 'clear_btn'):
            self.clear_btn.update()
        for button in self.findChildren(HoverLiftButton):
            button.update()
    
    def load_url(self, url):
        self.url_input.setText(url)
        self.navigate_to_url(url)

    def cleanup(self):
        for name, worker in list(self._iter_workers()):
            self._stop_worker(worker, name)
        self.detection_worker = None
        self.fetcher = None
        self._active_workers = []
        for name in ('_status_timer', '_detect_timer'):
            timer = getattr(self, name, None)
            if timer is not None:
                try:
                    timer.stop()
                except (RuntimeError, AttributeError):
                    pass
        if getattr(self, 'web_view', None) is not None:
            try:
                self.web_view.stop()
            except (sqlite3.Error, OSError):
                pass
        if getattr(self, 'browser_stack', None) is not None:
            target = None
            if getattr(self, 'browser_placeholder', None) is not None and self.browser_stack.indexOf(self.browser_placeholder) >= 0:
                target = self.browser_placeholder
            elif getattr(self, 'content_browser', None) is not None and self.browser_stack.indexOf(self.content_browser) >= 0:
                target = self.content_browser
            if target is not None:
                try:
                    self.browser_stack.setCurrentWidget(target)
                except (RuntimeError, AttributeError):
                    pass

        web_view = getattr(self, 'web_view', None)
        web_page = getattr(self, 'web_page', None)
        request_interceptor = getattr(self, 'request_interceptor', None)
        profile = getattr(self, 'profile', None)
        self.web_view = None
        self.web_page = None
        self.request_interceptor = None
        self.profile = None
        self._webengine_initialized = False

        if profile is not None:
            try:
                interceptor_setter = (
                    getattr(profile, 'setUrlRequestInterceptor', None)
                    or getattr(profile, 'setRequestInterceptor', None)
                )
                if callable(interceptor_setter):
                    interceptor_setter(None)
            except Exception:
                pass

        if web_view is not None:
            try:
                web_view.urlChanged.disconnect(self.on_url_changed)
            except Exception:
                pass
            try:
                web_view.loadStarted.disconnect(self.on_load_started)
            except Exception:
                pass
            try:
                web_view.loadProgress.disconnect(self.on_load_progress)
            except Exception:
                pass
            try:
                web_view.loadFinished.disconnect(self.on_load_finished)
            except Exception:
                pass
            try:
                web_view.renderProcessTerminated.disconnect(self.on_render_crash)
            except Exception:
                pass
            if getattr(self, 'browser_stack', None) is not None and self.browser_stack.indexOf(web_view) >= 0:
                try:
                    self.browser_stack.removeWidget(web_view)
                except (RuntimeError, AttributeError):
                    pass

        if web_page is not None:
            try:
                web_page.deleteLater()
            except (RuntimeError, AttributeError):
                pass
        if request_interceptor is not None:
            try:
                request_interceptor.deleteLater()
            except (RuntimeError, AttributeError):
                pass
        if web_view is not None:
            try:
                web_view.setParent(None)
            except (RuntimeError, AttributeError):
                pass
            try:
                web_view.deleteLater()
            except (RuntimeError, AttributeError):
                pass
        if profile is not None and profile is not QWebEngineProfile.defaultProfile():
            try:
                profile.deleteLater()
            except (RuntimeError, AttributeError):
                pass

    def refresh_language(self):
        """刷新界面语言。"""
        from i18n import tr, translate_widget_tree
        if hasattr(self, 'url_input'):
            self.url_input.setPlaceholderText(tr('sandbox.url_input', '输入URL进行安全浏览'))
        if hasattr(self, 'go_btn'):
            self.go_btn.setText(tr('sandbox.go', '访问'))
        if hasattr(self, 'back_btn'):
            self.back_btn.setText(tr('sandbox.back', '后退'))
        if hasattr(self, 'forward_btn'):
            self.forward_btn.setText(tr('sandbox.forward', '前进'))
        if hasattr(self, 'refresh_btn'):
            self.refresh_btn.setText(tr('sandbox.refresh', '刷新'))
        if hasattr(self, 'content_browser') and hasattr(self, 'browser_stack') and self.browser_stack.currentWidget() is self.content_browser:
            self.content_browser.setHtml(self._build_webengine_unavailable_html())
        translate_widget_tree(self)
        QTimer.singleShot(0, lambda: translate_widget_tree(self))

