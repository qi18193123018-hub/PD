"""
================================================================================
  首页检测模(HomePage) PhishingDetector 的主界面
================================================================================

【文件作用
这是用户打开程序后看到的主页面——整个应用最核心、最常用的界面
用户在这里输入URL进行钓鱼链接检测（单个或批量），查看检测结果，
访问历史记录，以及进行各种检测相关操作

【主要功能区域
  ┌──────────────────────────────────────────────────────────────
  顶部: URL输入+ 检测按+ 快捷操作                        
  ├──────────────────────────────────────────────────────────────
  左侧: 检测结果面板（风险评分/特征匹配/详细报告             
  右侧: 网页预览/截图预览/安全沙箱入口                         
  ├──────────────────────────────────────────────────────────────
  底部: 批量检测区域（导入URL列表/进度导出结果            
  └──────────────────────────────────────────────────────────────

【包含的类按出现顺
  - SoftPanel              基础面板容器（带毛玻璃效果的QFrame
  - MetricCard             数据卡片（显示统计数字，已检测XX
  - SingleDetectionThread  单URL检测线程（后台执行不卡界面
  - DetectionSupplementThread 补充信息获取线程（截whois等）
  - BatchDetectionThread   批量检测线程（同时检测多个URL
  - ScreenshotLoaderThread 截图加载线程（从网络/本地加载网页截图
  - LocalScreenshotCapture 本地截图捕获器（用QtWebEngine截取网页
  - PreviewPane            预览面板（显示网页截安全预览
  - ScreenshotPreviewDialog 截图全屏预览对话
  - RecentShotCard         最近截图卡片组
  - HomePage               主页面类 ★（聚合以上所有组件）

【数据流向
  用户输入URL SingleDetectionThread/BatchDetectionThread(后台检
            结果回传到UI展示 可 DetectionSupplementThread(补充截图
            用户可导查看历史

【关键常量
  DB_PATH     = phishing.db路径（SQLite数据库文件）
  CONFIG_FILE = config.ini路径（用户配置文件）
"""

import configparser
import csv
import html
import json
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from urllib.parse import quote

import requests

from qt_compat import QDate, QEasingCurve, QObject, QPropertyAnimation, QSize, Qt, QThread, QTimer, QUrl, pyqtProperty, pyqtSignal
from qt_compat import QColor, QImage, QLinearGradient, QPainter, QPen, QPixmap, QTextCursor
from qt_compat import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDateEdit,
    QDialog,
    QFrame,
    QFileDialog,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressBar,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QTextEdit,
    QVBoxLayout,
    QWidget,
    QSizePolicy,
)
from qt_compat import QListView, QApplication
from theme import Theme, _color_from_token, apply_glass_shadow, normalize_stylesheet, polish_combo_popup_view, theme_palette
from url_utils import coerce_user_url

try:
    from hybrid_detector import HybridDetector
except ImportError:
    HybridDetector = None

from visual_effects import GlossyHoverPanel, HoverLiftButton, HudOverlay
from ui_components import (TransitionManager, ToastNotification, EmptyStateWidget,
    AnimatedButton, create_empty_state_detection, create_empty_state_blacklist)

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
CONFIG_FILE = os.path.join(os.path.dirname(__file__), 'config.ini')
HOME_QWEBENGINE_PAGE = None
HOME_QWEBENGINE_SETTINGS = None
HOME_QWEBENGINE_VIEW = None
HOME_HAS_WEBENGINE = False
HOME_WEBENGINE_ERROR = ''

try:
    from sandbox_page import WebEngineManager as _HomeWebEngineManager
except Exception:
    _HomeWebEngineManager = None
else:
    HOME_HAS_WEBENGINE = bool(_HomeWebEngineManager.is_available())
    HOME_WEBENGINE_ERROR = _HomeWebEngineManager.get_error()
    if HOME_HAS_WEBENGINE:
        from sandbox_page import QWebEnginePage as HOME_QWEBENGINE_PAGE
        from sandbox_page import QWebEngineSettings as HOME_QWEBENGINE_SETTINGS
        from sandbox_page import QWebEngineView as HOME_QWEBENGINE_VIEW


if HOME_HAS_WEBENGINE and HOME_QWEBENGINE_PAGE is not None:
    class LocalScreenshotPage(HOME_QWEBENGINE_PAGE):
        def javaScriptConsoleMessage(self, level, message, lineNumber, sourceID):
            return

        def certificateError(self, error):
            return True
else:
    LocalScreenshotPage = None


def _screenshot_is_blank_image(image):
    if image.isNull():
        return True
    sample = image.convertToFormat(QImage.Format_RGB32)
    width = max(1, sample.width())
    height = max(1, sample.height())
    step_x = max(1, width // 24)
    step_y = max(1, height // 24)
    total = 0
    bright = 0
    detail = 0
    min_level = 255
    max_level = 0
    for y in range(0, height, step_y):
        for x in range(0, width, step_x):
            color = sample.pixelColor(x, y)
            total += 1
            level = int((color.red() + color.green() + color.blue()) / 3)
            min_level = min(min_level, level)
            max_level = max(max_level, level)
            if level >= 245:
                bright += 1
            if level <= 220:
                detail += 1
    if total == 0:
        return True
    bright_ratio = bright / total
    detail_ratio = detail / total
    if detail_ratio >= 0.025 or (max_level - min_level) >= 40:
        return False
    return (
        bright_ratio >= 0.97
        or ((max_level - min_level) <= 8 and min_level >= 240)
        or (bright_ratio >= 0.93 and detail_ratio <= 0.01 and min_level >= 232)
    )


def _trim_screenshot_uniform_borders(image):
    if image.isNull():
        return image
    sample = image.convertToFormat(QImage.Format_RGB32)
    width = sample.width()
    height = sample.height()
    if width < 80 or height < 80:
        return image

    def row_is_blank(y):
        bright = 0
        total = 0
        for x in range(0, width, max(1, width // 48)):
            color = sample.pixelColor(x, y)
            total += 1
            if (color.red() + color.green() + color.blue()) / 3 >= 242:
                bright += 1
        return total > 0 and (bright / total) >= 0.94

    def col_is_blank(x):
        bright = 0
        total = 0
        for y in range(0, height, max(1, height // 48)):
            color = sample.pixelColor(x, y)
            total += 1
            if (color.red() + color.green() + color.blue()) / 3 >= 242:
                bright += 1
        return total > 0 and (bright / total) >= 0.94

    top = 0
    bottom = height - 1
    left = 0
    right = width - 1
    max_trim_y = int(height * 0.18)
    max_trim_x = int(width * 0.12)

    while top < max_trim_y and row_is_blank(top):
        top += 1
    while bottom > height - 1 - max_trim_y and row_is_blank(bottom):
        bottom -= 1
    while left < max_trim_x and col_is_blank(left):
        left += 1
    while right > width - 1 - max_trim_x and col_is_blank(right):
        right -= 1

    cropped_width = right - left + 1
    cropped_height = bottom - top + 1
    if cropped_width < int(width * 0.72) or cropped_height < int(height * 0.72):
        return image
    if top == 0 and bottom == height - 1 and left == 0 and right == width - 1:
        return image
    return QImage(sample.copy(left, top, cropped_width, cropped_height))


def _crop_screenshot_content_bbox(image):
    if image.isNull():
        return image
    sample = image.convertToFormat(QImage.Format_RGB32)
    width = sample.width()
    height = sample.height()
    if width < 100 or height < 100:
        return image

    step_x = max(1, width // 180)
    step_y = max(1, height // 180)
    min_x, min_y = width, height
    max_x, max_y = -1, -1
    for y in range(0, height, step_y):
        for x in range(0, width, step_x):
            color = sample.pixelColor(x, y)
            if (color.red() + color.green() + color.blue()) / 3 < 240:
                min_x = min(min_x, x)
                min_y = min(min_y, y)
                max_x = max(max_x, x)
                max_y = max(max_y, y)
    if max_x <= min_x or max_y <= min_y:
        return image

    pad_x = max(12, width // 40)
    pad_y = max(12, height // 40)
    left = max(0, min_x - pad_x)
    top = max(0, min_y - pad_y)
    right = min(width - 1, max_x + pad_x)
    bottom = min(height - 1, max_y + pad_y)
    cropped_width = right - left + 1
    cropped_height = bottom - top + 1
    if cropped_width < int(width * 0.18) or cropped_height < int(height * 0.18):
        return image
    return QImage(sample.copy(left, top, cropped_width, cropped_height))


class SoftPanel(QFrame):
    """
    【柔和面板组件】带渐变背景和圆角边框的面板容器（QFrame子类）

    【用途】作为其他UI组件"容器底板"，提供统一的视觉风格
    类似于卡片的外壳——你把内容放在这个面板里面，它自动给
    漂亮的渐变背景、圆角边框和毛玻璃效果

    【视觉效果】从上到下的线性渐+ 半透明蓝色边框 + 圆角
    【继承自】QFrame（Qt的基础容器控件
    """
    def __init__(self, tone_top, tone_bottom, border_alpha=34, parent=None):
        """
        初始化柔和面板
        
        参数:
            tone_top: 顶部渐变颜色
            tone_bottom: 底部渐变颜色
            border_alpha: 边框透明
            parent: 父组
        """
        super().__init__(parent)
        self.tone_top = QColor(tone_top)
        self.tone_bottom = QColor(tone_bottom)
        self.border_alpha = border_alpha
        self.setObjectName('SoftPanel')

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        mode = tokens.get('mode', 'dark')
        top_color = _color_from_token(tokens.get('surface'), self.tone_top.name())
        bottom_color = _color_from_token(tokens.get('panel_bg'), self.tone_bottom.name())
        border_color = _color_from_token(
            tokens.get('border_mid', tokens.get('accent_soft', '#20d6b5')),
            '#20d6b5',
        )
        if mode == 'light':
            top_color = top_color.lighter(104)
            bottom_color = bottom_color.lighter(101)
            top_color.setAlpha(252)
            bottom_color.setAlpha(246)
        else:
            top_color.setAlpha(max(top_color.alpha(), 236))
            bottom_color.setAlpha(max(bottom_color.alpha(), 232))
        gradient = QLinearGradient(0, 0, 0, self.height())
        gradient.setColorAt(0, top_color)
        gradient.setColorAt(1, bottom_color)
        painter.setBrush(gradient)
        border_color.setAlpha((52 if mode == 'light' else self.border_alpha) + 10)
        painter.setPen(QPen(border_color, 1))
        rect = self.rect().adjusted(1, 1, -1, -1)
        painter.drawRoundedRect(rect, 20, 20)
        gloss = QLinearGradient(0, rect.top(), 0, rect.center().y())
        gloss.setColorAt(0, QColor(255, 255, 255, 56 if mode == 'light' else 28))
        gloss.setColorAt(1, QColor(255, 255, 255, 0))
        painter.setBrush(gloss)
        painter.setPen(Qt.NoPen)
        painter.drawRoundedRect(rect.adjusted(2, 2, -2, -rect.height() // 2), 18, 18)


class MetricCard(SoftPanel):
    """
    【指标卡片组件】用于显示统计数字的卡片（继承自SoftPanel）

    【用途】在首页顶部显示关键统计数据，例如：
    - "今日检" 128
    - "发现风险: 23"
    - "准确 96.5%"

    【外观】带图标的数+ 标签文字，有渐变背景和发光效
    【继承自】SoftPanel（自动获得渐变背圆角边框
    """
    def __init__(self, title, accent, parent=None):
        """
        初始化指标卡片
        
        参数:
            title: 卡片标题
            accent: 强调
            parent: 父组
        """
        super().__init__(QColor(8, 25, 46, 236), QColor(4, 14, 29, 232), parent=parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(6)
        self.title_label = QLabel(title)
        self.title_label.setStyleSheet(f'color:{accent};font-size:11px;font-weight:700;')
        layout.addWidget(self.title_label)
        self.value_label = QLabel('0')
        self.value_label.setStyleSheet('color:#eef8ff;font-size:24px;font-weight:800;')
        layout.addWidget(self.value_label)
        self.sub_label = QLabel('当前区间')
        self.sub_label.setStyleSheet('color:#7c9cc0;font-size:11px;')
        layout.addWidget(self.sub_label)

    def set_data(self, value, subtext):
        self.value_label.setText(str(value))
        self.sub_label.setText(subtext)


class SingleDetectionThread(QThread):
    """
    【单URL检测线程】在后台执行单个URL的钓鱼检测，不阻塞界面

    【为什么需要线程？
    钓鱼检测需要访问网络（查询在线API、获取页面内容等），可能需要几秒钟
    如果在主线程（UI线程）中执行，界面会"卡死"——用户无法点击任何按钮
    用QThread把检测任务放到后台运行，界面保持流畅响应

    【工作流程
    1. 接收URL 2. 调用HybridDetector检3. 通过信号返回结果

    【信号
    - result_ready: 检测成功，携带完整结果字典
    - failed:      检测失败，携带错误信息字符
    """
    result_ready = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, detector, url, username, options):
        """
        初始化单URL检测线程
        
        参数:
            detector: 检测器实例
            url: 待检测的URL
            username: 用户
            options: 检测选项
        """
        super().__init__()
        self.detector = detector
        self.url = url
        self.username = username
        self.options = options

    def run(self):
        try:
            self.result_ready.emit(self.detector.detect(self.url, username=self.username, **self.options))
        except (OSError, IOError, PermissionError) as exc:
            self.failed.emit(str(exc))


class DetectionSupplementThread(QThread):
    """
    【检测补充信息线程】在基础检测完成后，获取额外的补充信息

    【用途】基础检测只判断"是不是钓鱼链"，这个线程负责获取更多信息：
    - 网页截图（让用户看到目标网站长什么样
    - WHOIS域名信息（注册者、注册时间等
    - SSL证书信息
    - 页面标题和描

    【为什么单独一个线程？
    这些操作需要网络请求，可能较慢（几秒到十几秒）
    先快速显示基础检测结果，再异步加载补充信息，用户体验更好
    """
    result_ready = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, detector, url, username, base_result, timeout_seconds=5.0):
        """
        初始化检测补充线程
        
        参数:
            detector: 检测器实例
            url: 待检测的URL
            username: 用户
            base_result: 基础检测结
            timeout_seconds: 超时时间（秒
        """
        super().__init__()
        self.detector = detector
        self.url = url
        self.username = username
        self.base_result = dict(base_result or {})
        self.timeout_seconds = float(timeout_seconds or 5.0)

    def run(self):
        try:
            merged = self.detector.detect_extensions(
                self.url,
                base_result=self.base_result,
                username=self.username,
                save_history=True,
                timeout=self.timeout_seconds,
            )
            self.result_ready.emit(merged)
        except (OSError, IOError, PermissionError) as exc:
            self.failed.emit(str(exc))


class BatchDetectionThread(QThread):
    """
    【批量检测线程】在后台同时检测多个URL，支持暂取消/进度报告

    【与SingleDetectionThread的区别
    - SingleDetectionThread: 一次只检个URL
    - BatchDetectionThread:   一次检测一批URL（几十到几千个）

    【功能特性
    - 使用线程ThreadPoolExecutor)并发检测多个URL（加速）
    - 实时报告进度（已检测X共Y个）
    - 支持暂停（暂停后可继续）
    - 支持取消（中途停止）
    - 检测完一个就立即显示结果（不用等全部完成

    【信号
    - progress:  进度更新 (current, total, result)
    - finished: 全部检测完
    - failed:    检测失
    """
    row_ready = pyqtSignal(int, dict)
    progress = pyqtSignal(int, int)
    done = pyqtSignal(int, bool)
    failed = pyqtSignal(str)

    def __init__(self, detector, urls, username, options, max_workers):
        """
        初始化批量检测线程
        
        参数:
            detector: 检测器实例
            urls: URL列表
            username: 用户
            options: 检测选项
            max_workers: 最大并发数
        """
        super().__init__()
        self.detector = detector
        self.urls = list(urls)
        self.username = username
        self.options = dict(options)
        self.max_workers = max(1, int(max_workers))
        self._cancel = False
        self._paused = False

    def cancel(self):
        self._cancel = True

    def pause(self):
        self._paused = True

    def resume(self):
        self._paused = False

    def _detect_one(self, url):
        kwargs = dict(self.options)
        kwargs['username'] = self.username
        kwargs['save_history'] = True
        return self.detector.detect(url, **kwargs)

    def run(self):
        total = len(self.urls)
        finished = 0
        try:
            if hasattr(self.detector, 'detect_batch_fast'):
                def _on_progress(index, result, done_count, total_count):
                    nonlocal finished
                    while self._paused and not self._cancel:
                        time.sleep(0.5)
                    if self._cancel:
                        return
                    finished = done_count
                    self.row_ready.emit(index, result)
                    self.progress.emit(done_count, total_count)

                self.detector.detect_batch_fast(
                    self.urls,
                    username=self.username,
                    max_workers=self.max_workers,
                    progress_callback=_on_progress,
                    cancel_check=lambda: self._cancel,
                    **self.options,
                )
            else:
                results = []
                executor = ThreadPoolExecutor(max_workers=self.max_workers)
                
                # Chunking and rate limiting to prevent memory issues and API blocks
                chunk_size = 50
                for i in range(0, total, chunk_size):
                    if self._cancel:
                        break
                    while self._paused and not self._cancel:
                        time.sleep(0.5)
                    
                    chunk_urls = self.urls[i:i+chunk_size]
                    future_map = {executor.submit(self._detect_one, url): (i + j, url) for j, url in enumerate(chunk_urls)}
                    
                    try:
                        for future in as_completed(future_map):
                            index, url = future_map[future]
                            if self._cancel:
                                break
                            try:
                                result = future.result()
                            except Exception as exc:
                                result = {
                                    'url': url,
                                    'risk_level': '未知',
                                    'final_score': 0.0,
                                    'elapsed': 0.0,
                                    'used_engines': [],
                                    'details': {'error': str(exc)},
                                }
                            results.append(result)
                            finished += 1
                            self.row_ready.emit(index, result)
                            self.progress.emit(finished, total)
                    except Exception:
                        pass
                    
                    # Rate limiting sleep between chunks
                    if not self._cancel and i + chunk_size < total:
                        time.sleep(1.0)
                        
                executor.shutdown(wait=False, cancel_futures=True)

                if hasattr(self.detector, '_save_to_db'):
                    for result in results:
                        try:
                            self.detector._save_to_db(result, self.username)
                        except (sqlite3.Error, OSError):
                            pass
        except (OSError, IOError, PermissionError) as exc:
            self.failed.emit(str(exc))
            return
        self.done.emit(finished, self._cancel)


class ScreenshotLoaderThread(QThread):
    """
    截图加载线程
    
    在后台从多个截图服务加载网页截图
    自动选择可用的截图源
    """
    image_ready = pyqtSignal(str, QPixmap)
    failed = pyqtSignal(str)

    def __init__(self, screenshot_url, page_url='', parent=None):
        """
        初始化截图加载线程
        
        参数:
            screenshot_url: 截图URL
            page_url: 页面URL
            parent: 父组
        """
        super().__init__(parent)
        self.screenshot_url = screenshot_url
        self.page_url = page_url
        self._cancel_requested = False
        
        # Check config to see if cloud screenshot is enabled
        config = configparser.ConfigParser()
        config_file = os.path.join(os.path.dirname(__file__), 'config.ini')
        self._cloud_enabled = True
        if os.path.exists(config_file):
            try:
                config.read(config_file, encoding='utf-8')
            except UnicodeDecodeError:
                config.read(config_file, encoding='gbk')
            if 'Settings' in config:
                self._cloud_enabled = config.getboolean('Settings', 'enable_cloud_screenshot', fallback=True)

    def cancel(self):
        self._cancel_requested = True

    def _should_stop(self):
        return self._cancel_requested or self.isInterruptionRequested()

    def _candidate_urls(self):
        candidates = []
        if self._cloud_enabled and self.page_url:
            normalized = self.page_url if self.page_url.startswith(('http://', 'https://')) else f'https://{self.page_url}'
            candidates.append(f'https://image.thum.io/get/width/1280/crop/900/noanimate/{normalized}')
            candidates.append(f'https://image.thum.io/get/width/1280/noanimate/{normalized}')
            encoded = quote(normalized, safe='')
            candidates.append(f'https://s0.wp.com/mshots/v1/{encoded}?w=1280')
            candidates.append(f'https://mini.s-shot.ru/1366x768/JPEG/1366/Z100/?{normalized}')
        if self.screenshot_url:
            if 'urlscan.io/screenshots/' in self.screenshot_url:
                candidates.append(self.screenshot_url)
            else:
                candidates.insert(0, self.screenshot_url)
        return candidates

    def _is_blank_image(self, image):
        return _screenshot_is_blank_image(image)

    def _trim_uniform_borders(self, image):
        return _trim_screenshot_uniform_borders(image)

    def _crop_content_bbox(self, image):
        return _crop_screenshot_content_bbox(image)

    def run(self):
        last_error = '截图加载失败'
        for candidate in self._candidate_urls():
            if self._should_stop():
                return
            try:
                resp = requests.get(
                    candidate,
                    headers={
                        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
                        'Accept': 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8',
                        'Accept-Language': 'zh-CN,zh;q=0.9,en;q=0.8',
                    },
                    timeout=(3.2, 6.5),
                    allow_redirects=True,
                )
                resp.raise_for_status()
                if self._should_stop():
                    return
                image = QImage.fromData(resp.content)
                if image.isNull():
                    raise ValueError('截图数据无法解析')
                image = self._trim_uniform_borders(image)
                refined = self._crop_content_bbox(image)
                if not refined.isNull():
                    image = refined
                if self._should_stop():
                    return
                if self._is_blank_image(image):
                    last_error = '截图内容为空'
                    continue
                self.image_ready.emit(candidate, QPixmap.fromImage(image))
                return
            except (OSError, IOError, PermissionError, ValueError) as exc:
                last_error = str(exc)
        self.failed.emit(last_error if self._candidate_urls() else '未提供截图地址')

class LocalScreenshotCapture(QObject):
    image_ready = pyqtSignal(int, str, QPixmap)
    failed = pyqtSignal(int, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._view = None
        self._page = None
        self._request_token = 0
        self._page_url = ''
        self._capture_attempts = 0
        self._timeout_timer = QTimer(self)
        self._timeout_timer.setSingleShot(True)
        self._timeout_timer.timeout.connect(self._on_timeout)
        self._capture_timer = QTimer(self)
        self._capture_timer.setSingleShot(True)
        self._capture_timer.timeout.connect(self._capture_current)

    @staticmethod
    def is_available():
        return bool(HOME_HAS_WEBENGINE and HOME_QWEBENGINE_VIEW is not None)

    def _ensure_view(self):
        if self._view is not None:
            return True
        if not self.is_available():
            return False
        self._view = HOME_QWEBENGINE_VIEW()
        self._view.setWindowFlags(Qt.Tool | Qt.FramelessWindowHint)
        try:
            self._view.setAttribute(Qt.WA_ShowWithoutActivating, True)
        except AttributeError:
            pass
        self._view.resize(1280, 900)
        self._view.move(-24000, -24000)
        if LocalScreenshotPage is not None:
            self._page = LocalScreenshotPage(self._view)
            self._view.setPage(self._page)
        else:
            self._page = self._view.page()
        settings = self._view.settings()
        if settings is not None and HOME_QWEBENGINE_SETTINGS is not None:
            for attr_name, attr_value in (
                ('PluginsEnabled', False),
                ('JavascriptEnabled', True),
                ('LocalStorageEnabled', True),
                ('AllowRunningInsecureContent', False),
            ):
                attr = getattr(HOME_QWEBENGINE_SETTINGS, attr_name, None)
                if attr is not None:
                    settings.setAttribute(attr, attr_value)
        if self._page is not None:
            try:
                self._page.setBackgroundColor(QColor('#ffffff'))
            except (RuntimeError, AttributeError):
                pass
        self._view.loadFinished.connect(self._on_load_finished)
        return True

    def capture(self, token, page_url):
        normalized = str(page_url or '').strip()
        if not normalized:
            self.failed.emit(int(token), '未提供截图网址')
            return
        if not normalized.startswith(('http://', 'https://')):
            normalized = f'https://{normalized}'
        self.cancel()
        if not self._ensure_view():
            self.failed.emit(int(token), HOME_WEBENGINE_ERROR or '本地浏览器截图不可用')
            return
        self._request_token = int(token)
        self._page_url = normalized
        self._capture_attempts = 0
        self._timeout_timer.start(14000)
        try:
            self._view.stop()
        except (RuntimeError, AttributeError):
            pass
        self._view.resize(1280, 900)
        self._view.move(0, 0)
        
        # Keep view hidden, QWebEngineView can still load pages when hidden if WA_DontShowOnScreen is set,
        # but in PyQt5 we can just keep it offscreen properly or hide it.
        # Actually hiding it might prevent rendering. A better approach is to show it but keep it tiny or transparent.
        # Let's just use move to a safe offscreen coordinate that doesn't cause black screen, like -2000, -2000
        # or use QWebEnginePage to render directly if possible.
        self._view.move(-2000, -2000)
        self._view.show()
        self._view.setUrl(QUrl(normalized))

    def _schedule_capture(self, delay_ms):
        if not self._request_token:
            return
        self._capture_timer.stop()
        self._capture_timer.start(max(120, int(delay_ms)))

    def _prepare_capture(self, delay_ms):
        if not self._request_token:
            return
        if self._page is None:
            self._schedule_capture(delay_ms)
            return
        script = """
            (() => {
                try {
                    if (document.documentElement) {
                        document.documentElement.style.scrollBehavior = 'auto';
                    }
                    window.scrollTo(0, 0);
                    return document.readyState || '';
                } catch (err) {
                    return '';
                }
            })();
        """
        try:
            self._page.runJavaScript(script, lambda _state: self._schedule_capture(delay_ms))
        except (RuntimeError, AttributeError):
            self._schedule_capture(delay_ms)

    def _on_load_finished(self, ok):
        if not self._request_token:
            return
        if not ok and self._capture_attempts >= 2:
            self._emit_failed('本地浏览器加载页面失')
            return
        self._prepare_capture(900 if ok else 420)

    def _capture_current(self):
        if not self._request_token or self._view is None:
            return
        try:
            pixmap = self._view.grab()
        except (RuntimeError, AttributeError):
            self._emit_failed('本地浏览器截图失')
            return
        if pixmap.isNull():
            self._retry_or_fail('本地浏览器截图为空白')
            return
        image = _trim_screenshot_uniform_borders(pixmap.toImage())
        refined = _crop_screenshot_content_bbox(image)
        if not refined.isNull():
            image = refined
        if _screenshot_is_blank_image(image):
            self._retry_or_fail('本地浏览器页面尚未渲染完')
            return
        token = self._request_token
        page_url = self._page_url
        self.cancel()
        self.image_ready.emit(token, page_url, QPixmap.fromImage(image))

    def _retry_or_fail(self, message):
        self._capture_attempts += 1
        if self._capture_attempts < 4:
            self._prepare_capture(360 + self._capture_attempts * 280)
            return
        self._emit_failed(message)

    def _emit_failed(self, message):
        token = self._request_token
        self.cancel()
        if token:
            self.failed.emit(token, str(message or '本地浏览器截图失'))

    def _on_timeout(self):
        if self._request_token:
            self._emit_failed('本地浏览器截图超')

    def cancel(self):
        self._timeout_timer.stop()
        self._capture_timer.stop()
        self._capture_attempts = 0
        self._request_token = 0
        self._page_url = ''
        if self._view is not None:
            try:
                self._view.stop()
            except (RuntimeError, AttributeError):
                pass
            try:
                self._view.hide()
            except (RuntimeError, AttributeError):
                pass

    def cleanup(self):
        self.cancel()
        if self._view is not None:
            try:
                self._view.setUrl(QUrl('about:blank'))
            except (RuntimeError, AttributeError):
                pass
            try:
                self._view.deleteLater()
            except (RuntimeError, AttributeError):
                pass
            self._view = None
            self._page = None


class PreviewPane(QFrame):
    """
    预览面板组件 - 显示网页截图预览
    
    支持缩放查看和光晕动画效果
    """
    zoomRequested = pyqtSignal(QPixmap)

    def __init__(self, parent=None):
        """初始化预览面板"""
        super().__init__(parent)
        self._glow = 0.0
        self._accent = QColor('#4ac6ff')
        self._hud_tick = 0
        self._glow_anim = QPropertyAnimation(self, b'glowStrength', self)
        self._glow_anim.setDuration(420)
        self._glow_anim.setStartValue(0.18)
        self._glow_anim.setEndValue(1.0)
        self._glow_anim.setEasingCurve(QEasingCurve.OutCubic)
        self._last_pixmap = QPixmap()
        self._display_pixmap = QPixmap()
        self.setAttribute(Qt.WA_StyledBackground, True)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        self.media_label = QLabel('暂无可用截图')
        self.media_label.setAlignment(Qt.AlignCenter)
        self.media_label.setStyleSheet('background-color:transparent;color:#7ca5c9;font-size:14px;')
        effect = QGraphicsOpacityEffect(self.media_label)
        effect.setOpacity(1.0)
        self.media_label.setGraphicsEffect(effect)
        layout.addWidget(self.media_label)
        self.media_label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Ignored)
        self.media_label.setMinimumSize(0, 0)
        self.media_label.setScaledContents(False)
        self._hud_timer = QTimer(self)
        self._hud_timer.setInterval(220)
        self._hud_timer.timeout.connect(self._advance_hud)
        self._hud_timer.start()

    def _content_rect(self):
        rect = self.rect().adjusted(2, 2, -2, -2)
        hud_rect = rect.adjusted(8, 8, -8, -8)
        return hud_rect.adjusted(4, 4, -4, -4)

    def _advance_hud(self):
        self._hud_tick = (self._hud_tick + 1) % 10000
        self.update()

    def getGlowStrength(self):
        return self._glow

    def setGlowStrength(self, value):
        self._glow = float(value)
        self.update()

    glowStrength = pyqtProperty(float, getGlowStrength, setGlowStrength)

    def set_accent(self, color_value):
        self._accent = QColor(color_value)
        self._glow_anim.stop()
        self._glow_anim.start()
        self.update()

    def set_text_color(self, color):
        self.media_label.setStyleSheet(f'background-color:transparent;color:{color};font-size:14px;')

    def set_message(self, text):
        self._last_pixmap = QPixmap()
        self._display_pixmap = QPixmap()
        self.media_label.setText(text)
        self.media_label.show()
        self.update()

    def set_pixmap(self, pixmap):
        self._last_pixmap = pixmap or QPixmap()
        self._apply_scaled_pixmap()
        self.media_label.hide()
        effect = self.media_label.graphicsEffect()
        if isinstance(effect, QGraphicsOpacityEffect):
            anim = QPropertyAnimation(effect, b'opacity', self)
            anim.setDuration(240)
            anim.setStartValue(0.18)
            anim.setEndValue(1.0)
            anim.setEasingCurve(QEasingCurve.OutCubic)
            anim.start()
            self._fade_anim = anim

    def _apply_scaled_pixmap(self):
        if self._last_pixmap and not self._last_pixmap.isNull():
            target_size = self._content_rect().size()
            if target_size.width() <= 2 or target_size.height() <= 2:
                return
            self._display_pixmap = self._last_pixmap
            self.media_label.setText('')
            self.update()

    def _cover_source_rect(self, target_rect):
        pixmap = self._display_pixmap
        if not pixmap or pixmap.isNull():
            return None
        source_rect = pixmap.rect()
        target_width = max(1, target_rect.width())
        target_height = max(1, target_rect.height())
        source_width = max(1, source_rect.width())
        source_height = max(1, source_rect.height())
        target_ratio = target_width / target_height
        source_ratio = source_width / source_height
        if source_ratio > target_ratio:
            crop_width = max(1, int(round(source_height * target_ratio)))
            offset_x = max(0, (source_width - crop_width) // 2)
            return source_rect.adjusted(offset_x, 0, -(source_width - crop_width - offset_x), 0)
        crop_height = max(1, int(round(source_width / target_ratio)))
        offset_y = max(0, (source_height - crop_height) // 2)
        return source_rect.adjusted(0, offset_y, 0, -(source_height - crop_height - offset_y))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._apply_scaled_pixmap()

    def mouseDoubleClickEvent(self, event):
        if self._last_pixmap and not self._last_pixmap.isNull():
            self.zoomRequested.emit(self._last_pixmap)
            event.accept()
            return
        super().mouseDoubleClickEvent(event)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect().adjusted(1, 1, -1, -1)
        bg = QLinearGradient(0, 0, self.width(), self.height())
        bg.setColorAt(0, QColor(10, 31, 57, 235))
        bg.setColorAt(1, QColor(4, 13, 28, 242))
        painter.setBrush(bg)
        border = QColor(self._accent)
        border.setAlpha(70 + int(110 * self._glow))
        painter.setPen(QPen(border, 1.5))
        painter.drawRoundedRect(rect, 18, 18)
        aura = QColor(self._accent)
        aura.setAlpha(18 + int(42 * self._glow))
        painter.setBrush(aura)
        painter.setPen(Qt.NoPen)
        painter.drawRoundedRect(rect.adjusted(4, 4, -4, -4), 16, 16)

        hud_rect = rect.adjusted(10, 10, -10, -10)
        for y in range(hud_rect.top(), hud_rect.bottom(), 13):
            alpha = 6 + ((y + self._hud_tick * 3) % 18)
            painter.fillRect(hud_rect.left(), y, hud_rect.width(), 1, QColor(self._accent.red(), self._accent.green(), self._accent.blue(), alpha))

        painter.setPen(QPen(QColor(self._accent.red(), self._accent.green(), self._accent.blue(), 110), 1.2))
        corner = 18
        painter.drawLine(hud_rect.left(), hud_rect.top() + corner, hud_rect.left(), hud_rect.top())
        painter.drawLine(hud_rect.left(), hud_rect.top(), hud_rect.left() + corner, hud_rect.top())
        painter.drawLine(hud_rect.right() - corner, hud_rect.top(), hud_rect.right(), hud_rect.top())
        painter.drawLine(hud_rect.right(), hud_rect.top(), hud_rect.right(), hud_rect.top() + corner)
        painter.drawLine(hud_rect.left(), hud_rect.bottom() - corner, hud_rect.left(), hud_rect.bottom())
        painter.drawLine(hud_rect.left(), hud_rect.bottom(), hud_rect.left() + corner, hud_rect.bottom())
        painter.drawLine(hud_rect.right() - corner, hud_rect.bottom(), hud_rect.right(), hud_rect.bottom())
        painter.drawLine(hud_rect.right(), hud_rect.bottom() - corner, hud_rect.right(), hud_rect.bottom())

        for idx in range(3):
            stream_y = hud_rect.top() + 26 + idx * max(hud_rect.height() // 4, 30)
            stream_x = hud_rect.left() + ((self._hud_tick * (5 + idx)) % max(hud_rect.width(), 1))
            stream = QLinearGradient(stream_x - 100, stream_y, stream_x + 100, stream_y)
            stream.setColorAt(0.0, QColor(self._accent.red(), self._accent.green(), self._accent.blue(), 0))
            stream.setColorAt(0.5, QColor(self._accent.red(), self._accent.green(), self._accent.blue(), 26))
            stream.setColorAt(1.0, QColor(self._accent.red(), self._accent.green(), self._accent.blue(), 0))
            painter.fillRect(int(stream_x - 100), stream_y, 200, 2, stream)
        if self._display_pixmap and not self._display_pixmap.isNull():
            target = self._content_rect()
            pix = self._display_pixmap
            source_rect = self._cover_source_rect(target)
            painter.save()
            painter.setClipRect(target)
            if source_rect is not None:
                painter.drawPixmap(target, pix, source_rect)
            else:
                painter.drawPixmap(target, pix)
            painter.restore()
        super().paintEvent(event)

    def cleanup(self):
        if hasattr(self, '_hud_timer') and self._hud_timer.isActive():
            self._hud_timer.stop()
        if hasattr(self, '_glow_anim'):
            self._glow_anim.stop()


class ScreenshotPreviewDialog(QDialog):
    """
    截图预览对话- 全屏查看网页截图
    
    支持缩放和拖拽查看大图
    """
    def __init__(self, pixmap, title='', parent=None):
        """
        初始化截图预览对话框
        
        参数:
            pixmap: 截图像素
            title: 对话框标
            parent: 父组
        """
        super().__init__(parent)
        self.setWindowTitle(title or '截图预览')
        self.resize(1120, 760)
        self._source_pixmap = pixmap if pixmap and not pixmap.isNull() else QPixmap()
        self._zoom_factor = 1.0
        self._min_zoom = 0.5
        self._max_zoom = 3.0
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        self._image_label = QLabel()
        self._image_label.setAlignment(Qt.AlignCenter)
        self._image_label.setStyleSheet(
            'background-color:rgba(5,18,35,0.92);border:1px solid rgba(90,208,255,0.30);'
            'border-radius:18px;color:#dff6ff;font-size:13px;'
        )
        self._image_label.setScaledContents(False)
        self._image_label.setMinimumSize(1, 1)
        layout.addWidget(self._image_label, 1)
        hint_label = QLabel('提示：滚轮缩| 双击还原')
        hint_label.setAlignment(Qt.AlignCenter)
        hint_label.setStyleSheet('color:#7ca5c9;font-size:11px;background:transparent;')
        layout.addWidget(hint_label)
        self._apply_pixmap()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._apply_pixmap()

    def wheelEvent(self, event):
        delta = event.angleDelta().y()
        if delta > 0:
            new_zoom = min(self._zoom_factor * 1.1, self._max_zoom)
        else:
            new_zoom = max(self._zoom_factor / 1.1, self._min_zoom)
        if new_zoom != self._zoom_factor:
            self._zoom_factor = new_zoom
            self._apply_pixmap()
        event.accept()

    def mouseDoubleClickEvent(self, event):
        if self._zoom_factor != 1.0:
            self._zoom_factor = 1.0
            self._apply_pixmap()
        event.accept()

    def _apply_pixmap(self):
        if self._source_pixmap.isNull():
            self._image_label.setPixmap(QPixmap())
            self._image_label.setText('暂无可放大的截图')
            return
        target = self._image_label.size()
        if target.width() <= 20 or target.height() <= 20:
            return
        scaled_size = target * self._zoom_factor
        scaled = self._source_pixmap.scaled(
            scaled_size,
            Qt.KeepAspectRatio,
            Qt.SmoothTransformation,
        )
        self._image_label.setPixmap(scaled)
        self._image_label.setText('')


class RecentShotCard(GlossyHoverPanel):
    """
    最近截图卡片组- 显示最近检测的URL截图卡片
    
    用于在首页展示最近检测记录的缩略图卡片
    """
    def __init__(self, url, risk, detection_time, screenshot_url='', parent=None):
        """
        初始化最近截图卡片
        
        参数:
            url: URL
            risk: 风险等级
            detection_time: 检测时
            screenshot_url: 截图URL
            parent: 父组
        """
        super().__init__(parent)
        self.url = url
        self.risk = risk
        self.screenshot_url = screenshot_url
        self._pixmap = QPixmap()
        self._selected = False
        self._pulse = 0.0
        self._thumb_scale = 0.0
        self._thumb_anim = QPropertyAnimation(self, b'thumbScale', self)
        self._thumb_anim.setDuration(180)
        self._thumb_anim.setEasingCurve(QEasingCurve.OutCubic)
        self._pulse_timer = QTimer(self)
        self._pulse_timer.setInterval(44)
        self._pulse_timer.timeout.connect(self._advance_pulse)
        self.setMinimumSize(198, 168)
        self.setMaximumWidth(212)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        self.thumb = QLabel('\u622a\u56fe')
        self.thumb.setMinimumHeight(92)
        self.thumb.setAlignment(Qt.AlignCenter)
        self.thumb.setStyleSheet('background-color:rgba(10, 31, 57, 219);border:1px solid rgba(74, 198, 255, 51);border-radius:14px;color:#7ca5c9;font-size:12px;')
        layout.addWidget(self.thumb)
        self.risk_badge = QLabel(risk, self.thumb)
        self.risk_badge.setAlignment(Qt.AlignCenter)
        self.risk_badge.setFixedSize(44, 24)
        self.risk_badge.setStyleSheet(
            f'background-color:{self._risk_color()};border:1px solid rgba(255, 255, 255, 46);'
            'border-radius:12px;color:#f7fbff;font-size:11px;font-weight:800;'
        )
        self.risk_badge.raise_()

        self.url_label = QLabel(url)
        self.url_label.setWordWrap(True)
        self.url_label.setStyleSheet('color:#eef8ff;font-size:13px;font-weight:700;')
        layout.addWidget(self.url_label)
        self.meta_label = QLabel(detection_time)
        self.meta_label.setStyleSheet('color:#7ca5c9;font-size:11px;')
        layout.addWidget(self.meta_label)
        self.risk_label = QLabel(f'\u98ce\u9669\u7b49\u7ea7\uff1a{risk}')
        self.risk_label.setStyleSheet('color:#95dcff;font-size:11px;font-weight:700;')
        layout.addWidget(self.risk_label)
        layout.addStretch()

    def _risk_color(self):
        palette = {
            '\u9ad8': 'rgba(255, 102, 96, 235)',
            '\u4e2d': 'rgba(255, 190, 86, 235)',
            '\u4f4e': 'rgba(74, 198, 255, 235)',
            '\u6b63\u5e38': 'rgba(52, 235, 190, 235)',
        }
        return palette.get(self.risk, 'rgba(122, 171, 215, 235)')

    def sizeHint(self):
        return QSize(206, 176)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.risk_badge.move(max(8, self.thumb.width() - self.risk_badge.width() - 10), 10)
        self._apply_thumbnail()

    def enterEvent(self, event):
        self._animate_thumb(1.0)
        super().enterEvent(event)

    def leaveEvent(self, event):
        self._animate_thumb(0.0)
        super().leaveEvent(event)

    def _animate_thumb(self, target):
        self._thumb_anim.stop()
        self._thumb_anim.setStartValue(self._thumb_scale)
        self._thumb_anim.setEndValue(target)
        self._thumb_anim.start()

    def getThumbScale(self):
        return self._thumb_scale

    def setThumbScale(self, value):
        self._thumb_scale = float(value)
        self._apply_thumbnail()
        self.update()

    thumbScale = pyqtProperty(float, getThumbScale, setThumbScale)

    def _advance_pulse(self):
        self._pulse = (self._pulse + 0.08) % 1.0
        self.update()

    def set_selected(self, selected):
        self._selected = bool(selected)
        if self._selected:
            if not self._pulse_timer.isActive():
                self._pulse_timer.start()
        else:
            self._pulse_timer.stop()
            self._pulse = 0.0
        self.update()

    def set_thumbnail(self, pixmap):
        self._pixmap = pixmap or QPixmap()
        self._apply_thumbnail()

    def _apply_thumbnail(self):
        if self._pixmap and not self._pixmap.isNull():
            scale = 1.0 + 0.06 * self._thumb_scale
            target_size = QSize(max(1, int(self.thumb.width() * scale)), max(1, int(self.thumb.height() * scale)))
            scaled = self._pixmap.scaled(target_size, Qt.KeepAspectRatioByExpanding, Qt.SmoothTransformation)
            self.thumb.setText('')
            self.thumb.setPixmap(scaled)
        else:
            self.thumb.setPixmap(QPixmap())
            self.thumb.setText('\u622a\u56fe')

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect().adjusted(2, 2, -2, -2)
        if self._selected:
            pulse_alpha = 88 + int(70 * abs(0.5 - self._pulse) * 2)
            painter.setPen(QPen(QColor(83, 228, 255, pulse_alpha), 2))
            painter.setBrush(Qt.NoBrush)
            painter.drawRoundedRect(rect, 22, 22)

    def cleanup(self):
        if hasattr(self, '_pulse_timer') and self._pulse_timer.isActive():
            self._pulse_timer.stop()
        if hasattr(self, '_pulse_anim'):
            self._pulse_anim.stop()
        if hasattr(self, '_thumb_anim'):
            self._thumb_anim.stop()


class HomePage(QWidget):
    """
    ★★检测首页（HomePage）系统的核心主界面 ★★

    【这是什么？
    用户登录后看到的第一个页面，也是使用最频繁的页面
    整个钓鱼检测系统的"前台"——用户在这里完成90%的操作

    【界面布局从上到下)
    ┌─────────────────────────────────────────────────────
     [URL输入框]  [检测按钮]  [批量导入]  [设置]        输入
    ├──────────────────────┬──────────────────────────────
                                                      
     检测结果面        预览面板                     主工作区
     - 风险评分/等级      - 网页截图                   
     - 特征匹配详情      - 安全预览(沙箱)            
     - 建议操作          - 最近截图列              
                                                      
    ├──────────────────────┴──────────────────────────────
     批量检测区 [导入] [进度条XXXX%] [暂停] [导出]    批量
    └─────────────────────────────────────────────────────

    【核心功能方法
    - _build_ui():           构建整个界面的所有控件和布局
    - _on_detect():          处理单URL检测按钮点启动SingleDetectionThread
    - _on_batch_detect():    处理批量检启动BatchDetectionThread
    - _show_result():        接收检测结果并展示在结果面板中
    - export_batch_results():导出批量检测结果为CSV/JSON/TXT
    - refresh_theme_styles():当主题切换时更新所有控件样
    - refresh_language():    当语言切换时更新所有文

    【继承自】QWidget（Qt的基础窗口控件
    """
    def __init__(self, parent=None, detector=None):
        """
        初始化检测首页
        
        参数:
            parent: 父组件（通常是MainWindow
            detector: 检测器实例
        """
        # parent 通常MainWindow，用于读取当前登录用户和全局设置
        super().__init__(parent)
        self.parent = parent
        self.username = getattr(parent, 'username', '访客')
        # 检测器由主窗口在后台初始化后再注入，避免首页首帧被引擎构造阻塞
        self.detector = detector
        self.performance_mode = False
        self.detection_profile = 'full'
        self.single_thread = None
        self.batch_thread = None
        self._detail_lines = []
        self._detail_index = 0
        self._detail_timer = QTimer(self)
        self._detail_timer.setInterval(14)
        self._detail_timer.timeout.connect(self._reveal_next_detail_chunk)
        self._anims = []
        self.screenshot_thread = None
        self._latest_screenshot_url = ''
        self._screenshot_request_token = 0
        self._displayed_screenshot_source = ''
        self._base_preview_title = ''
        self._base_preview_subtitle = ''
        self._screenshot_diagnostics_enabled = False
        self._last_remote_screenshot_error = ''
        self._last_local_screenshot_error = ''
        self._remote_screenshot_pending = False
        self._local_screenshot_pending = False
        self._pending_local_screenshot_url = ''
        self._pending_local_screenshot_token = 0
        self._screenshot_fallback_timer = QTimer(self)
        self._screenshot_fallback_timer.setSingleShot(True)
        self._screenshot_fallback_timer.timeout.connect(self._start_local_screenshot_fallback)
        self._local_screenshot_capture = LocalScreenshotCapture(self) if LocalScreenshotCapture.is_available() else None
        if self._local_screenshot_capture is not None:
            self._local_screenshot_capture.image_ready.connect(
                lambda token, screenshot_url, pixmap: self._on_screenshot_ready(token, 'local', screenshot_url, pixmap)
            )
            self._local_screenshot_capture.failed.connect(
                lambda token, message: self._on_screenshot_failed(token, 'local', message)
            )
        self._thumb_threads = []
        self._syncing_recent = False
        self._recent_expanded = False
        self._current_preview_payload = None
        self._last_detection_result = None
        self._detection_token = 0
        self.supplement_thread = None
        self._active_worker_threads = []
        self._batch_results = {}
        self._charts_loaded_once = False
        self._initial_home_load_scheduled = False
        self._guide_check_scheduled = False
        self._pending_single_detection = False
        self._pending_batch_detection = False

        self._build_ui()
        self._apply_material_depth()
        self.hud_overlay = HudOverlay(self, accent='#35dfff')
        self.refresh_theme_styles()
        self.apply_detection_profile(self._load_detection_profile(), persist=False)
        self.reload_runtime_settings()
        self._favorites = set()
        self._guide_shown = False
        self._queue_initial_home_load(180)

    def set_detector(self, detector):
        """注入共享检测器，并接管首页已有的待执行操作"""
        self.detector = detector
        if detector is None:
            return
        self.apply_detection_profile(self.detection_profile, persist=False)
        self.apply_performance_mode(self.performance_mode, persist=False)
        self.reload_runtime_settings()
        if self._pending_single_detection:
            self._pending_single_detection = False
            QTimer.singleShot(0, self.start_detection)
        elif self._pending_batch_detection:
            self._pending_batch_detection = False
            QTimer.singleShot(0, self.start_batch_detection)

    def _queue_initial_home_load(self, delay_ms=0):
        if self._charts_loaded_once or self._initial_home_load_scheduled:
            return
        self._initial_home_load_scheduled = True

        def run():
            self._initial_home_load_scheduled = False
            if self._charts_loaded_once:
                return
            self.load_charts()
            if not self._guide_check_scheduled:
                self._guide_check_scheduled = True
                QTimer.singleShot(2200, self._run_deferred_guide_check)

        QTimer.singleShot(max(0, int(delay_ms or 0)), run)

    def _run_deferred_guide_check(self):
        self._guide_check_scheduled = False
        if self._guide_shown or not self.isVisible():
            return
        self._check_and_show_guide()

    def showEvent(self, event):
        super().showEvent(event)
        self._queue_initial_home_load(120)

    def warm_up(self):
        self._queue_initial_home_load(0)

    def _make_button(self, text, slot):
        button = HoverLiftButton(text)
        button.clicked.connect(slot)
        return button

    def _polish_combo(self, combo, min_width=150):
        tokens = theme_palette()
        accent = tokens.get('accent', '#28c9ff')
        input_bg = tokens.get('input_bg', 'rgba(9, 22, 40, 0.92)')
        panel_bg = tokens.get('panel_bg', 'rgba(7, 18, 32, 0.96)')
        text_main = tokens.get('text_main', '#eef8ff')
        combo.setMinimumWidth(min_width)
        combo.setMinimumHeight(40)
        view = combo.view()
        if view is None or not isinstance(view, QListView):
            view = QListView(combo)
            combo.setView(view)
        combo.setStyleSheet(normalize_stylesheet(
            f"QComboBox{{background-color:{input_bg};color:{text_main};border:1px solid {accent};"
            "border-radius:14px;padding:8px 14px 8px 12px;font-size:13px;font-weight:700;}"
            f"QComboBox:hover{{background-color:{panel_bg};}}"
            f"QComboBox:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
            "QComboBox::drop-down{border:none;background:transparent;width:24px;}"
        ))
        polish_combo_popup_view(
            combo,
            view,
            background=panel_bg,
            border=accent,
            text=text_main,
            hover_background=panel_bg,
            selected_background=accent,
            radius=14,
            min_width=max(min_width, combo.minimumWidth()),
        )

    def _register_worker_thread(self, attr_name, thread):
        self._active_worker_threads.append(thread)
        thread.finished.connect(thread.deleteLater)
        thread.finished.connect(lambda name=attr_name, worker=thread: self._on_worker_thread_finished(name, worker))
        setattr(self, attr_name, thread)
        return thread

    def _on_worker_thread_finished(self, attr_name, thread):
        active_threads = getattr(self, '_active_worker_threads', None)
        if active_threads is not None:
            while thread in active_threads:
                active_threads.remove(thread)
        if getattr(self, attr_name, None) is thread:
            setattr(self, attr_name, None)

    def _iter_worker_threads(self):
        seen = set()
        for attr_name in ('single_thread', 'batch_thread', 'screenshot_thread', 'supplement_thread'):
            thread = getattr(self, attr_name, None)
            if thread is None:
                continue
            thread_id = id(thread)
            if thread_id in seen:
                continue
            seen.add(thread_id)
            yield attr_name, thread
        for thread in list(getattr(self, '_active_worker_threads', [])):
            if thread is None:
                continue
            thread_id = id(thread)
            if thread_id in seen:
                continue
            seen.add(thread_id)
            yield thread.__class__.__name__, thread

    def _stop_worker_thread(self, thread, label):
        if thread is None:
            return True
        cancel = getattr(thread, 'cancel', None)
        if callable(cancel):
            try:
                cancel()
            except (OSError, IOError, PermissionError):
                pass
        if thread.isRunning():
            thread.requestInterruption()
            thread.quit()
            remaining_ms = 5500
            while thread.isRunning() and remaining_ms > 0:
                wait_ms = min(250, remaining_ms)
                thread.wait(wait_ms)
                remaining_ms -= wait_ms
            if thread.isRunning():
                print(f'[WARN] worker thread still running during cleanup: {label} ({thread.__class__.__name__})')
                return False
        return True

    def _apply_material_depth(self):
        for widget in (
            getattr(self, 'screenshot_card', None),
            getattr(self, 'recent_drawer', None),
            getattr(self, 'result_card', None),
        ):
            if widget is not None:
                apply_glass_shadow(widget, blur_radius=26, alpha=52, y_offset=6)
        for button in (
            getattr(self, 'detect_btn', None),
            getattr(self, 'clear_btn', None),
            getattr(self, 'refresh_btn', None),
            getattr(self, 'recent_toggle_btn', None),
        ):
            if button is not None:
                apply_glass_shadow(button, blur_radius=18, alpha=38, y_offset=4)

    def _build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(10)

        split = QSplitter(Qt.Horizontal)
        self.content_split = split
        split.setHandleWidth(10)
        split.setChildrenCollapsible(False)
        split.setOpaqueResize(False)
        root.addWidget(split, 1)

        left = SoftPanel(QColor(7, 22, 42, 236), QColor(4, 13, 28, 232))
        right = SoftPanel(QColor(7, 22, 42, 236), QColor(4, 13, 28, 232))
        self.left_panel = left
        self.right_panel = right
        split.addWidget(left)
        split.addWidget(right)
        split.setStretchFactor(0, 5)
        split.setStretchFactor(1, 6)
        split.setSizes([620, 760])
        left.setMinimumWidth(560)
        right.setMinimumWidth(620)

        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(12, 12, 12, 12)
        left_layout.setSpacing(8)
        self.tabs = QTabWidget()
        self.tabs.setObjectName('HomeTabs')
        self.tabs.setStyleSheet(
            'QTabWidget::pane{background-color:rgba(6, 19, 36, 235);border:1px solid rgba(63, 159, 255, 46);border-radius:18px;}'
            'QTabBar::tab{background-color:rgba(8, 28, 53, 224);color:#dff3ff;border:1px solid rgba(63, 159, 255, 36);'
            'border-top-left-radius:14px;border-top-right-radius:14px;padding:10px 18px;margin-right:6px;}'
            'QTabBar::tab:selected{background-color:rgba(12, 48, 90, 245);border:1px solid rgba(94, 228, 255, 66);color:#ffffff;font-weight:800;}'
            'QTabBar::tab:hover{background-color:rgba(10, 38, 70, 240);}'
        )
        left_layout.addWidget(self.tabs)
        self.tabs.addTab(self._build_single_tab(), '\u5355\u6761\u68c0\u6d4b')
        self.tabs.addTab(self._build_batch_tab(), '\u6279\u91cf\u68c0\u6d4b')

        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(12, 12, 12, 12)
        right_layout.setSpacing(8)
        stat_header = QHBoxLayout()
        self.stat_header_label = QLabel('\u7f51\u5740\u622a\u56fe\u9762\u677f')
        self.stat_header_label.setStyleSheet('font-size:18px;font-weight:800;color:#f0f8ff;')
        stat_header.addWidget(self.stat_header_label)

        self.time_combo = QComboBox()
        self.time_combo.addItems(['\u6700\u8fd1\u4e00\u5e74', '\u6700\u8fd1\u534a\u5e74', '\u6700\u8fd1\u4e09\u4e2a\u6708', '\u6700\u8fd130\u5929', '\u6700\u8fd17\u5929', '\u4eca\u5929', '\u81ea\u5b9a\u4e49'])
        self.time_combo.currentTextChanged.connect(self.on_time_range_changed)
        stat_header.addWidget(self.time_combo)

        self.start_date = QDateEdit()
        self.start_date.setDate(QDate.currentDate().addDays(-30))
        self.start_date.setCalendarPopup(True)
        self.start_date.setVisible(False)
        stat_header.addWidget(self.start_date)

        self.end_date = QDateEdit()
        self.end_date.setDate(QDate.currentDate())
        self.end_date.setCalendarPopup(True)
        self.end_date.setVisible(False)
        self.end_date.setVisible(False)
        stat_header.addWidget(self.end_date)

        self.refresh_btn = self._make_button('\u5237\u65b0', self.load_charts)
        stat_header.addWidget(self.refresh_btn)
        right_layout.addLayout(stat_header)

        self.risk_counts_label = QLabel('\u9ad8\u98ce\u9669 0  \u4e2d\u98ce\u9669 0  \u4f4e\u98ce\u9669 0  \u5b89\u5168 0')
        self.risk_counts_label.setStyleSheet('color:#7eb7dd;font-size:12px;font-weight:700;')
        right_layout.addWidget(self.risk_counts_label)

        hud_row = QHBoxLayout()
        hud_row.setSpacing(8)
        self.hud_tags = []
        for text in ('LIVE FEED', 'THREAT PREVIEW', 'SCREEN GRID'):
            tag = QLabel(text)
            tag.setStyleSheet('background-color:rgba(8, 35, 68, 224);border:1px solid rgba(94, 228, 255, 51);border-radius:10px;padding:4px 10px;color:#8de6ff;font-size:10px;font-weight:800;')
            hud_row.addWidget(tag)
            self.hud_tags.append(tag)
        hud_row.addStretch()
        right_layout.addLayout(hud_row)

        self.screenshot_card = GlossyHoverPanel()
        self.screenshot_card.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        screenshot_layout = QVBoxLayout(self.screenshot_card)
        screenshot_layout.setContentsMargins(14, 14, 14, 14)
        screenshot_layout.setSpacing(8)
        self.screenshot_title = QLabel('\u7b49\u5f85\u622a\u56fe')
        self.screenshot_title.setWordWrap(False)
        self.screenshot_title.setMinimumHeight(28)
        self.screenshot_title.setMaximumHeight(32)
        self.screenshot_title.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.screenshot_title.setStyleSheet('font-size:16px;font-weight:800;color:#eef8ff;')
        screenshot_layout.addWidget(self.screenshot_title)
        self.screenshot_meta = QLabel('\u68c0\u6d4b\u5b8c\u6210\u540e\u4f1a\u5728\u8fd9\u91cc\u663e\u793a\u7f51\u5740\u622a\u56fe\u3002')
        self.screenshot_meta.setWordWrap(False)
        self.screenshot_meta.setMaximumHeight(24)
        self.screenshot_meta.setStyleSheet('color:#7ca5c9;font-size:12px;')
        screenshot_layout.addWidget(self.screenshot_meta)
        self._base_preview_title = self.screenshot_title.text()
        self._base_preview_subtitle = self.screenshot_meta.text()
        self.screenshot_view = PreviewPane()
        self.screenshot_view.setMinimumHeight(400)
        self.screenshot_view.set_message('\u6682\u65e0\u53ef\u7528\u622a\u56fe')
        self.screenshot_view.zoomRequested.connect(self._open_screenshot_dialog)
        screenshot_layout.addWidget(self.screenshot_view, 1)
        right_layout.addWidget(self.screenshot_card, 1)

        toggle_row = QHBoxLayout()
        self.recent_toggle_btn = self._make_button('\u6700\u8fd1\u68c0\u6d4b\u8bb0\u5f55', self.toggle_recent_records)
        self.recent_toggle_btn.setMinimumHeight(38)
        toggle_row.addWidget(self.recent_toggle_btn)
        self.toggle_hint = QLabel('\u70b9\u51fb\u6309\u94ae\u5c55\u5f00\u6700\u8fd1\u8bb0\u5f55\uff0c\u70b9\u51fb URL \u6216\u7f29\u7565\u56fe\u53ef\u5207\u6362\u67e5\u770b\u3002')
        self.toggle_hint.setWordWrap(False)
        self.toggle_hint.setMinimumHeight(24)
        self.toggle_hint.setStyleSheet('color:#80a8cb;font-size:12px;')
        toggle_row.addWidget(self.toggle_hint, 1)
        self.recent_count_label = QLabel('0 ')
        self.recent_count_label.setStyleSheet('color:#8de6ff;font-size:12px;font-weight:700;')
        toggle_row.addWidget(self.recent_count_label)
        right_layout.addLayout(toggle_row)

        self.recent_drawer = GlossyHoverPanel()
        drawer_layout = QVBoxLayout(self.recent_drawer)
        drawer_layout.setContentsMargins(12, 12, 12, 12)
        drawer_layout.setSpacing(8)
        self.recent_drawer.setVisible(False)

        self.recent_url_list = QListWidget()
        self.recent_url_list.setMinimumHeight(240)
        self.recent_url_list.setMaximumHeight(340)
        self.recent_url_list.setUniformItemSizes(True)
        self.recent_url_list.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.recent_url_list.setSpacing(6)
        self.recent_url_list.setStyleSheet(
            'QListWidget{background-color:rgba(5, 18, 35, 115);border:1px solid rgba(63, 159, 255, 46);border-radius:14px;padding:8px;}'
            'QListWidget::item{color:#dff0ff;padding:12px 14px;border-radius:10px;border:1px solid rgba(63, 159, 255, 36);font-size:13px;font-weight:700;}'
            'QListWidget::item:selected{background-color:rgba(21, 104, 255, 71);border:1px solid rgba(100, 215, 255, 87);}'
            'QListWidget::item:hover{background-color:rgba(17, 67, 126, 76);}'
        )
        self.recent_url_list.currentRowChanged.connect(self._on_recent_url_row_changed)
        drawer_layout.addWidget(self.recent_url_list)

        self.recent_drawer.setMaximumHeight(390)
        right_layout.addWidget(self.recent_drawer)

    def _build_single_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(12)

        input_container = QFrame()
        self.input_container = input_container
        input_container.setStyleSheet(
            'QFrame{background:rgba(6,19,36,235);border:1px solid rgba(63,159,255,46);border-radius:18px;}'
            'QFrame:hover{border-color:rgba(94,228,255,66);}'
        )
        input_layout = QVBoxLayout(input_container)
        input_layout.setContentsMargins(16, 14, 16, 14)
        input_layout.setSpacing(10)

        url_row = QHBoxLayout()
        url_row.setSpacing(10)

        self.url_input = QLineEdit()
        self.url_input.setPlaceholderText('输入或粘贴待检测 URL')
        self.url_input.setMinimumHeight(56)
        self.url_input.setMinimumWidth(420)
        self.url_input.setTextMargins(12, 0, 12, 0)
        self.url_input.setStyleSheet(
            'QLineEdit{background:rgba(9,22,40,0.95);border:2px solid rgba(63,159,255,56);'
            'border-radius:14px;padding:10px 16px;color:#dff0ff;font-size:14px;'
            'font-weight:600;letter-spacing:0;}'
            'QLineEdit:hover{border-color:rgba(94,228,255,87);background:rgba(9,22,40,0.98);}'
            'QLineEdit:focus{border-color:#28c9ff;background:rgba(9,22,40,0.98);border-width:2px;}'
        )
        self.url_input.returnPressed.connect(self.start_detection)
        self.url_input.textChanged.connect(self._on_url_text_changed)

        url_row.addWidget(self.url_input, 1)

        self.char_count_label = QLabel('0')
        self.char_count_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.char_count_label.setStyleSheet(
            'color:rgba(124,165,201,180);font-size:11px;background:transparent;'
            'border:none;padding-right:4px;min-width:40px;'
        )
        self.char_count_label.setFixedWidth(45)
        url_row.addWidget(self.char_count_label)

        self.detect_btn = self._make_button('\u68c0\u6d4b', self.start_detection)
        self.detect_btn.setMinimumHeight(44)
        self.detect_btn.setMinimumWidth(80)
        self.detect_btn.setStyleSheet(
            'QPushButton{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #00d4ff,stop:1 #0066ff);'
            'color:#fff;border-radius:14px;font-size:16px;font-weight:900;'
            'padding:0 24px;border:1px solid rgba(100,200,255,50);}'
            'QPushButton:hover{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #33ddff,stop:1 #3388ff);'
            'border-color:rgba(140,220,255,80);}'
            'QPushButton:pressed{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #00b8e0,stop:1 #0055dd);}'
        )
        url_row.addWidget(self.detect_btn)


        input_layout.addLayout(url_row)

        options = QHBoxLayout()
        options.setSpacing(12)
        self.check_keyword = QCheckBox('\u5173\u952e\u5b57')
        self.check_keyword.setChecked(True)
        self.check_keyword.setStyleSheet('QCheckBox{color:#a8c8e8;font-size:12px;font-weight:700;}')
        options.addWidget(self.check_keyword)
        self.check_similarity = QCheckBox('\u76f8\u4f3c\u5ea6')
        self.check_similarity.setChecked(True)
        self.check_similarity.setStyleSheet('QCheckBox{color:#a8c8e8;font-size:12px;font-weight:700;}')
        options.addWidget(self.check_similarity)
        self.check_whitelist = QCheckBox('\u767d\u540d\u5355')
        self.check_whitelist.setChecked(True)
        self.check_whitelist.setStyleSheet('QCheckBox{color:#a8c8e8;font-size:12px;font-weight:700;}')
        options.addWidget(self.check_whitelist)
        self.profile_combo = QComboBox()
        self.profile_combo.addItem('\u5168\u91cf', 'full')
        self.profile_combo.addItem('\u5feb\u901f', 'quick')
        self.profile_combo.addItem('\u5728\u7ebf', 'online')
        self.profile_combo.addItem('\u79bb\u7ebf', 'offline')
        self._polish_combo(self.profile_combo, min_width=120)
        self.profile_combo.currentIndexChanged.connect(
            lambda *_: self.apply_detection_profile(self.profile_combo.currentData())
        )
        options.addWidget(self.profile_combo)
        options.addStretch()

        self.clear_btn = self._make_button('\u6e05\u7a7a', self.clear_input)
        self.clear_btn.setMinimumHeight(32)
        options.addWidget(self.clear_btn)
        input_layout.addLayout(options)
        layout.addWidget(input_container)

        self.result_card = GlossyHoverPanel()
        self.result_card.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.empty_state_widget = None

        result_layout = QVBoxLayout(self.result_card)
        result_layout.setContentsMargins(18, 18, 18, 18)
        result_layout.setSpacing(8)

        result_header = QHBoxLayout()
        result_header.setSpacing(16)

        self.result_icon_label = QLabel('')
        self.result_icon_label.setAlignment(Qt.AlignCenter)
        self.result_icon_label.setFixedSize(48, 48)
        self.result_icon_label.setStyleSheet('background:transparent;font-size:28px;border:none;')
        result_header.addWidget(self.result_icon_label)

        title_col = QVBoxLayout()
        title_col.setSpacing(4)
        self.result_label = QLabel('\u7b49\u5f85\u68c0\u6d4b')
        self.result_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.result_label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.result_label.setStyleSheet('font-size:26px;font-weight:900;color:#eff8ff;')
        title_col.addWidget(self.result_label)

        self.verdict_label = QLabel('')
        self.verdict_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.verdict_label.setStyleSheet('color:#9fd4ff;font-size:14px;font-weight:700;background:transparent;')
        title_col.addWidget(self.verdict_label)
        result_header.addLayout(title_col, 1)

        score_container = QVBoxLayout()
        score_container.setSpacing(2)
        self.risk_score_label = QLabel('--')
        self.risk_score_label.setAlignment(Qt.AlignCenter)
        self.risk_score_label.setMinimumWidth(72)
        self.risk_score_label.setStyleSheet('font-size:32px;font-weight:900;color:#38e9c3;background:transparent;')
        score_container.addWidget(self.risk_score_label)

        self.confidence_bar = QProgressBar()
        self.confidence_bar.setRange(0, 100)
        self.confidence_bar.setValue(0)
        self.confidence_bar.setTextVisible(False)
        self.confidence_bar.setFixedHeight(4)
        self.confidence_bar.setStyleSheet(
            'QProgressBar{background:rgba(63,159,255,20);border:none;border-radius:2px;}'
            'QProgressBar::chunk{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #38e9c3,stop:1 #4ade80);border-radius:2px;}'
        )
        score_container.addWidget(self.confidence_bar)
        result_header.addLayout(score_container)
        result_header.addWidget(self.risk_score_label)
        result_layout.addLayout(result_header)

        self.time_label = QLabel('')
        self.time_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.time_label.setFixedHeight(22)
        self.time_label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.time_label.setStyleSheet('color:#7ea7ca;font-size:12px;')
        self.verdict_label = QLabel('检测结果：待检')
        self.verdict_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.verdict_label.setFixedHeight(24)
        self.verdict_label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.verdict_label.setStyleSheet('color:#9fd4ff;font-size:13px;font-weight:800;')
        result_layout.addWidget(self.verdict_label)
        result_layout.addWidget(self.time_label)

        action_bar = QHBoxLayout()
        action_bar.setSpacing(8)
        self.copy_result_btn = HoverLiftButton('\U0001f4cb \u590d\u5236')
        self.copy_result_btn.setMinimumHeight(30)
        self.copy_result_btn.clicked.connect(self._copy_current_result)
        action_bar.addWidget(self.copy_result_btn)
        self.share_btn = HoverLiftButton('\U0001f4e4 \u5bfc\u51fa')
        self.share_btn.setMinimumHeight(30)
        self.share_btn.clicked.connect(self._share_result)
        action_bar.addWidget(self.share_btn)
        self.re_detect_btn = HoverLiftButton('\U0001f504 \u91cd\u68c0')
        self.re_detect_btn.setMinimumHeight(30)
        self.re_detect_btn.clicked.connect(lambda: self.start_detection())
        action_bar.addWidget(self.re_detect_btn)
        action_bar.addStretch()
        result_layout.addLayout(action_bar)

        self.engine_status_label = QLabel('引擎状态：等待检测结果')
        self.engine_status_label.setWordWrap(True)
        self.engine_status_label.setAlignment(Qt.AlignLeft | Qt.AlignTop)
        self.engine_status_label.setMinimumHeight(28)
        self.engine_status_label.setMaximumHeight(160)
        self.engine_status_label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.engine_status_label.setStyleSheet('color:#86b6da;font-size:11px;font-weight:700;')
        result_layout.addWidget(self.engine_status_label)
        self.reason_tags_label = QLabel('')
        self.reason_tags_label.setWordWrap(True)
        self.reason_tags_label.setTextFormat(Qt.RichText)
        self.reason_tags_label.setAlignment(Qt.AlignLeft | Qt.AlignTop)
        self.reason_tags_label.setMinimumHeight(28)
        self.reason_tags_label.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)
        self.reason_tags_label.setStyleSheet('background:transparent;border:none;')
        self.reason_tags_label.hide()
        result_layout.addWidget(self.reason_tags_label)
        result_layout.addSpacing(8)
        self.detail_text = QTextBrowser()
        self.detail_text.setOpenExternalLinks(True)
        self.detail_text.setMinimumHeight(260)
        self.detail_text.setLineWrapMode(QTextEdit.WidgetWidth)
        self.detail_text.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.detail_text.setFrameShape(QFrame.NoFrame)
        self.detail_text.setStyleSheet(
            'background-color:rgba(5, 18, 35, 173);'
            'border:1px solid rgba(63, 159, 255, 41);'
            'border-radius:16px;color:#dff0ff;padding:8px;'
            'font-family:"Microsoft YaHei UI","Microsoft YaHei","Segoe UI",sans-serif;'
            'font-size:13px;line-height:1.55;'
        )
        self.detail_text.document().setDocumentMargin(6)
        self.result_card.setMinimumHeight(360)
        result_layout.addWidget(self.detail_text, 1)
        layout.addWidget(self.result_card, 1)
        return tab

    def _build_batch_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(10)
        self.batch_text = QTextEdit()
        self.batch_text.setPlaceholderText('\u6bcf\u884c\u8f93\u5165\u4e00\u4e2a URL')
        layout.addWidget(self.batch_text)

        actions = QHBoxLayout()
        self.batch_import_btn = self._make_button('导入URL', self.import_batch_urls)
        actions.addWidget(self.batch_import_btn)
        self.batch_detect_btn = self._make_button('\u6279\u91cf\u68c0\u6d4b', self.start_batch_detection)
        actions.addWidget(self.batch_detect_btn)
        self.batch_pause_btn = self._make_button('暂停检', self.toggle_pause_batch_detection)
        self.batch_pause_btn.setEnabled(False)
        actions.addWidget(self.batch_pause_btn)
        self.batch_export_btn = self._make_button('导出结果', self.export_batch_results)
        self.batch_export_btn.setEnabled(False)
        actions.addWidget(self.batch_export_btn)
        self.batch_report_btn = self._make_button('生成报告', self.generate_batch_report)
        self.batch_report_btn.setEnabled(False)
        actions.addWidget(self.batch_report_btn)
        self.batch_cancel_btn = self._make_button('\u53d6\u6d88\u4efb\u52a1', self.cancel_batch_detection)
        self.batch_cancel_btn.setEnabled(False)
        actions.addWidget(self.batch_cancel_btn)
        self.batch_clear_btn = self._make_button('\u6e05\u7a7a', self.batch_text.clear)
        actions.addWidget(self.batch_clear_btn)
        actions.addStretch()
        layout.addLayout(actions)

        self.batch_progress = QProgressBar()
        self.batch_progress.setValue(0)
        self.batch_progress.setFormat('\u51c6\u5907\u5c31\u7eea')
        layout.addWidget(self.batch_progress)
        self.batch_status = QLabel('\u672a\u5f00\u59cb')
        self.batch_status.setStyleSheet('color:#7ea7ca;font-size:12px;')
        layout.addWidget(self.batch_status)
        self.batch_table = QTableWidget(0, 6)
        self.batch_table.setHorizontalHeaderLabels(['URL', '检测结', '\u98ce\u9669\u7b49\u7ea7', '\u5f97\u5206', '\u8017\u65f6', '\u98ce\u9669\u539f\u56e0'])
        self.batch_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.batch_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.Stretch)
        self.batch_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.batch_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.batch_table.setAlternatingRowColors(False)
        self.batch_table.setStyleSheet(
            'QTableWidget{background:rgba(9,27,48,0.96);color:#eef8ff;'
            'border:1px solid rgba(63,159,255,46);border-radius:12px;'
            'gridline-color:rgba(63,159,255,18);font-size:13px;}'
            'QTableWidget::item{padding:8px 6px;border-bottom:1px solid rgba(63,159,255,15);}'
            'QTableWidget::item:selected{background:rgba(21,104,255,71);color:#fff;}'
            'QTableWidget::item:hover{background:rgba(17,67,126,76);}'
            'QHeaderView::section{background:rgba(11,31,56,0.98);color:#00d4ff;'
            'padding:10px 8px;font-weight:800;font-size:13px;border:none;'
            'border-bottom:2px solid rgba(0,212,255,50);}'
        )
        layout.addWidget(self.batch_table, 1)
        return tab

    def set_url(self, url):
        self.url_input.setText(url)
        self.tabs.setCurrentIndex(0)
        self.url_input.setFocus()

    def _on_sample_url_clicked(self, url):
        if hasattr(self, 'url_input'):
            self.url_input.setText(url)
            self.url_input.setFocus()
            self.start_detection()

    def _copy_current_result(self):
        result = getattr(self, '_last_detection_result', None) or {}
        url = str(result.get('url') or self.url_input.text() or '').strip()
        verdict = self._normalize_detection_result(result)
        score = float(result.get('final_score', result.get('score', 0.0)) or 0.0)
        risk = self._normalize_risk(result.get('risk_level', '未知'))
        text = f'URL: {url}\n检测结果: {verdict}\n风险等级: {risk}\n综合得分: {score:.3f}'
        clipboard = QApplication.clipboard()
        if clipboard:
            clipboard.setText(text)
        if hasattr(self, 'copy_result_btn'):
            original_text = self.copy_result_btn.text()
            self.copy_result_btn.setText('已复制')
            QTimer.singleShot(1500, lambda: setattr(self.copy_result_btn, 'text', original_text) or self.copy_result_btn.setText(original_text))

    def _toggle_favorite(self):
        result = getattr(self, '_last_detection_result', None) or {}
        url = str(result.get('url') or self.url_input.text() or '').strip()
        if not url:
            return
        favorites = getattr(self, '_favorites', set())
        if url in favorites:
            favorites.discard(url)
            if hasattr(self, 'favorite_btn'):
                self.favorite_btn.setText('收藏')
                self.favorite_btn.setStyleSheet(
                    'QPushButton{background:rgba(63,159,255,25);color:#8abce6;border-radius:10px;'
                    'font-size:12px;font-weight:700;padding:4px 14px;border:1px solid rgba(63,159,255,46);}'
                    'QPushButton:hover{background:rgba(63,159,255,45);}'
                )
        else:
            favorites.add(url)
            self._favorites = favorites
            if hasattr(self, 'favorite_btn'):
                self.favorite_btn.setText('已收藏')
                self.favorite_btn.setStyleSheet(
                    'QPushButton{background:rgba(255,200,50,30);color:#ffd54f;border-radius:10px;'
                    'font-size:12px;font-weight:700;padding:4px 14px;border:1px solid rgba(255,200,50,60);}'
                    'QPushButton:hover{background:rgba(255,200,50,50);}'
                )

    def _share_result(self):
        from qt_compat import QMessageBox, QFileDialog
        result = getattr(self, '_last_detection_result', None) or {}
        url = str(result.get('url') or self.url_input.text() or '').strip()
        if not url:
            return
        verdict = str(result.get('verdict') or '未知')
        score = str(result.get('score', 'N/A'))
        risk_level = str(result.get('risk_level', '未知'))
        reason = str(result.get('reason') or '')
        verdict = self._normalize_detection_result(result)
        score = f"{float(result.get('final_score', result.get('score', 0.0)) or 0.0):.3f}"
        risk_level = self._normalize_risk(result.get('risk_level', '未知'))
        reason = self._reason_summary_text(result, fallback='-')
        detection_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

        file_path, _ = QFileDialog.getSaveFileName(
            self,
            '导出检测报',
            f'检测报告_{datetime.now().strftime("%Y%m%d_%H%M%S")}.txt',
            '文本文件 (*.txt);;所有文(*)'
        )
        if not file_path:
            return

        report_content = f'''{'='*60}
钓鱼链接检测报
{'='*60}

检测时 {detection_time}
检测URL:  {url}
检测结 {verdict}
风险等级: {risk_level}
风险评分: {score}

{'='*60}
详细信息
{'='*60}

{reason if reason else '无详细原'}

{'='*60}
报告生成: 钓鱼链接检测系
{'='*60}
'''
        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(report_content)
            msg = QMessageBox(self)
            msg.setWindowTitle('导出成功')
            msg.setIcon(QMessageBox.Information)
            msg.setText(f'检测报告已成功导出\n{file_path}')
            msg.setStandardButtons(QMessageBox.Ok)
            msg.setStyleSheet(
                'QMessageBox{background:rgba(6,19,36,245);}'
                'QMessageBox QLabel{color:#eef8ff;font-size:13px;}'
                'QPushButton{background:rgba(12,48,90,245);color:#fff;border-radius:8px;'
                'padding:6px 20px;font-weight:700;min-width:80px;}'
                'QPushButton:hover{background:rgba(18,68,125,245);}'
            )
            msg.exec()
        except Exception as exc:
            error_msg = QMessageBox(self)
            error_msg.setWindowTitle('导出失败')
            error_msg.setIcon(QMessageBox.Critical)
            error_msg.setText(f'导出报告失败: {str(exc)}')
            error_msg.setStandardButtons(QMessageBox.Ok)
            error_msg.setStyleSheet(
                'QMessageBox{background:rgba(6,19,36,245);}'
                'QMessageBox QLabel{color:#eef8ff;font-size:13px;}'
                'QPushButton{background:rgba(180,60,60,245);color:#fff;border-radius:8px;'
                'padding:6px 20px;font-weight:700;min-width:80px;}'
            )
            error_msg.exec()

    def _norm_url(self, url):
        return coerce_user_url(url, default_scheme='http')

    def _clean_reason_text(self, value, fallback):
        text = str(value or '').replace('\n', ' ').replace('\r', ' ').strip()
        if not text:
            return fallback
        replacements = {
            'WHOIS/RDAP': '域名注册信息',
            'SSL': '证书',
            'attention_weights': '权重分配',
            'modalities': '多模态特',
            'ip_reputation': 'IP 信誉',
            'google': 'Google 情报',
            'url_features': 'URL 特征',
            'context_awareness': '上下文分',
        }
        for src, dst in replacements.items():
            text = text.replace(src, dst)
        text = text.replace('?????', '').replace('????', '').replace('???', '')
        if len(text) > 48:
            text = text[:46] + '...'
        return text or fallback

    def _summarize_engine_scores(self, engines):
        parts = []
        for engine, info in list((engines or {}).items())[:3]:
            score = 0
            label = engine
            if isinstance(info, dict):
                score = info.get('score', 0)
                label = info.get('label', engine)
            try:
                score_text = f'{float(score):.2f}'
            except (ValueError, TypeError):
                score_text = str(score)
            parts.append(f'{label} {score_text}')
        return ''.join(parts)

    def _ordered_engine_statuses(self, result, include_skipped=False):
        statuses = result.get('engine_statuses') or {}
        ordered = []
        for engine in ('offline', 'online', 'ai', 'multimodal', 'behavior', 'adaptive', 'graph'):
            payload = statuses.get(engine) or {}
            state = str(payload.get('state') or 'skipped').lower()
            if not include_skipped and state == 'skipped':
                continue
            ordered.append((engine, payload))
        return ordered

    def _engine_status_summary(self, result, compact=False):
        parts = []
        degraded = False
        compact_labels = {
            'offline': '离线规则', 'online': '在线情报', 'ai': 'AI 检测',
            'multimodal': '多模态补充', 'behavior': '行为分析',
            'adaptive': '自适应分析', 'graph': '关系图谱',
        }
        _state_labels = {
            'success': '执行成功', 'completed': '已完成', 'partial': '部分完成',
            'failed': '执行失败', 'timeout': '检测超时', 'skipped': '未启用',
            'pending': '等待中', 'error': '执行错误', 'running': '运行中',
        }
        for engine, payload in self._ordered_engine_statuses(result, include_skipped=False):
            label = payload.get('label') or engine
            if compact:
                label = compact_labels.get(engine, label)
            status_text = payload.get('status_text') or ''
            elapsed = payload.get('elapsed')
            state = str(payload.get('state') or '').lower()
            state_text = _state_labels.get(state, state) if state else status_text or '已完成'
            if compact and state in ('completed', 'success') and elapsed is not None:
                parts.append(f'{label} 已完成 {float(elapsed):.2f}s')
            elif compact and state in ('completed', 'success'):
                parts.append(f'{label} 已完成')
            elif elapsed is not None:
                parts.append(f'{label}: {state_text} {float(elapsed):.2f}s')
            else:
                parts.append(f'{label}: {state_text}{(" - " + status_text) if status_text and status_text != state_text else ""}')
            if state in ('partial', 'timeout', 'failed', 'pending'):
                degraded = True
        sep = '\n' if compact else '\n'
        return (sep.join(parts) or ('等待检测结果' if compact else '等待检测结果')), degraded

    def _build_metadata_summary(self, result):
        metadata = self._extract_online_metadata(result)
        if not metadata:
            # 尝试从其他位置获取元数据
            metadata = {}
        
        parts = []
        title = metadata.get('title')
        if not title:
            # 尝试从URL或其他地方提取标
            url = result.get('url', '')
            if url:
                from urllib.parse import urlparse
                parsed = urlparse(url)
                title = parsed.netloc or url[:40]
        if title:
            short_title = self._shorten_title(title, 40)
            parts.append(f'标题: {short_title}')
            
        country = metadata.get('country')
        if country:
            parts.append(f'国家: {country}')
        ip = metadata.get('ip')
        if ip:
            parts.append(f'IP: {ip}')
        isp = metadata.get('isp')
        if isp:
            parts.append(f'运营商: {isp}')
            
        # 如果没有任何元数据，返回None使用默认的引擎状
        return ' | '.join(parts) if parts else None

    def _build_online_source_status_lines(self, online_payload):
        engines = (online_payload or {}).get('engines') or {}
        if not engines:
            return []
        lines = ['', '在线源状态：']
        for engine in ('google', 'sucuri', 'ip_reputation', 'urlscan', 'virustotal'):
            payload = engines.get(engine) or {}
            if not payload:
                continue
            label = payload.get('label') or engine
            status_text = payload.get('status_text') or '成功'
            elapsed = payload.get('elapsed')
            reason = self._clean_reason_text(payload.get('reason', ''), '')
            segment = f"- {label}：{status_text}"
            if elapsed is not None:
                segment += f" {float(elapsed):.2f}s"
            if reason and status_text != '成功':
                segment += f"，{reason}"
            lines.append(segment)
        return lines

    def _extract_online_metadata(self, result):
        online = (result.get('details') or {}).get('online') or {}
        metadata = dict(online.get('metadata') or {})
        if metadata:
            return metadata
        for engine_payload in (online.get('engines') or {}).values():
            for detail in engine_payload.get('details') or []:
                text = str(detail or '').replace('FLAG', '').replace('DESKTOP', '').replace('DOC', '').replace('LINK', '').strip()
                if ':' not in text:
                    continue
                key, value = text.split(':', 1)
                key = key.strip()
                value = value.strip()
                if not value:
                    continue
                if 'IP地址' in key or key == 'IP':
                    metadata.setdefault('ip', value)
                elif '国家' in key:
                    metadata.setdefault('country', value)
                elif '运营' in key or 'ISP' in key or '组织' in key:
                    metadata.setdefault('isp', value)
                elif '页面标题' in key or '标题' in key:
                    metadata.setdefault('title', value)
        return metadata

    def _single_options(self):
        mode, analysis_profile, _, _ = self._profile_runtime(self.detection_profile)
        return {
            'mode': mode,
            'enable_keyword': self.check_keyword.isChecked(),
            'enable_similarity': self.check_similarity.isChecked(),
            'enable_whitelist': self.check_whitelist.isChecked(),
            'analysis_profile': analysis_profile,
        }

    def _set_screenshot_placeholder(self, title, subtitle=''):
        self._set_preview_header(title, subtitle)
        self.screenshot_view.set_accent('#4ac6ff')
        self.screenshot_view.set_message('\u6682\u65e0\u53ef\u7528\u622a\u56fe')
        self._current_preview_payload = None

    def _open_screenshot_dialog(self, pixmap):
        if pixmap is None or pixmap.isNull():
            return
        existing = getattr(self, '_screenshot_dialog', None)
        if existing is not None and existing.isVisible():
            existing.raise_()
            existing.activateWindow()
            return
        title = self.screenshot_title.text().strip() or '截图预览'
        dialog = ScreenshotPreviewDialog(pixmap, title=title, parent=self)
        self._screenshot_dialog = dialog
        try:
            dialog.exec_()
        finally:
            if getattr(self, '_screenshot_dialog', None) is dialog:
                self._screenshot_dialog = None

    def _shorten_title(self, text, limit=54):
        value = str(text or '').strip()
        if len(value) <= limit:
            return value
        return value[:limit - 3] + '...'

    def _clip_status_text(self, text, limit=72):
        value = str(text or '').replace('\n', ' ').replace('\r', ' ').strip()
        if len(value) <= limit:
            return value
        return value[:limit - 3] + '...'

    def _preview_debug_text(self, multiline=False):
        if not self._screenshot_diagnostics_enabled:
            return ''
        separator = '\n' if multiline else ' | '
        segments = []
        if self._displayed_screenshot_source:
            segments.append(f'来源 {self._displayed_screenshot_source}')
        else:
            pending = []
            if self._remote_screenshot_pending:
                pending.append('remote')
            if self._local_screenshot_pending:
                pending.append('local')
            if pending:
                segments.append('等待 ' + '/'.join(pending))
        if self._last_remote_screenshot_error:
            segments.append(f'远程失败 {self._clip_status_text(self._last_remote_screenshot_error, 32)}')
        if self._last_local_screenshot_error:
            segments.append(f'本地失败 {self._clip_status_text(self._last_local_screenshot_error, 32)}')
        return separator.join(segment for segment in segments if segment)

    def _compose_preview_subtitle(self):
        base = str(self._base_preview_subtitle or '').strip()
        debug = self._preview_debug_text(multiline=False)
        if base and debug:
            return self._clip_status_text(f'{base} | {debug}', 110)
        return self._clip_status_text(base or debug, 110)

    def _apply_preview_header(self):
        title_value = self._base_preview_title or self.screenshot_title.text() or '等待截图'
        short_title = self._shorten_title(title_value, 58)
        subtitle = self._compose_preview_subtitle()
        self.screenshot_title.setText(short_title)
        self.screenshot_title.setToolTip(str(title_value or ''))
        self.screenshot_meta.setText(subtitle)
        tooltip_lines = []
        if self._base_preview_subtitle:
            tooltip_lines.append(str(self._base_preview_subtitle))
        debug_tooltip = self._preview_debug_text(multiline=True)
        if debug_tooltip:
            tooltip_lines.append(debug_tooltip)
        self.screenshot_meta.setToolTip('\n'.join(line for line in tooltip_lines if line) or subtitle)

    def _set_preview_header(self, title, subtitle=''):
        self._base_preview_title = str(title or '')
        self._base_preview_subtitle = str(subtitle or '')
        self._apply_preview_header()

    def _soft_break_html(self, text):
        safe = html.escape(str(text or ''))
        replacements = (
            ('://', '://<wbr/>'),
            ('/', '/<wbr/>'),
            ('?', '?<wbr/>'),
            ('&amp;', '&amp;<wbr/>'),
            ('=', '=<wbr/>'),
            ('_', '_<wbr/>'),
            ('-', '-<wbr/>'),
            ('.', '.<wbr/>'),
            (':', ':<wbr/>'),
        )
        for source, target in replacements:
            safe = safe.replace(source, target)
        return safe

    def _extract_reason_tags(self, result):
        details = (result or {}).get('details') or {}
        offline = details.get('offline') or {}
        tags = []
        seen = set()

        def add_tag(tag):
            value = str(tag or '').strip()
            if not value or value in seen:
                return
            seen.add(value)
            tags.append(value)

        for category in list(offline.get('keyword_categories') or []):
            add_tag(category)

        offline_text = ' '.join(str(item or '') for item in (offline.get('details') or [])).lower()
        if any(marker in offline_text for marker in (
            'visual brand impersonation',
            'brand impersonation keyword',
            'visual brand-variant similarity detected',
            'brand-like token similarity detected',
        )):
            add_tag('品牌仿冒')
        if any(marker in offline_text for marker in (
            'suspicious tld',
            'free-hosting',
            'known short-link service',
            'direct ip access',
            'punycode domain',
        )):
            add_tag('可疑域名')
        if any(marker in offline_text for marker in (
            'auth lure path markers',
            'legacy phishing delivery path',
            'brand lure tokens',
            'compromised-site style delivery path',
            'encoded or opaque query payload',
        )):
            add_tag('诱导路径')
        if any(marker in offline_text for marker in (
            'random-looking host label',
            'hash-like host label',
            'multiple opaque path segments',
            'clustered opaque path chain',
        )):
            add_tag('混淆特征')

        online = details.get('online') or {}
        if self._normalize_risk(online.get('risk_level', '正常')) in (', '):
            add_tag('在线情报')

        ai_info = details.get('ai') or {}
        if self._normalize_risk(ai_info.get('risk_level', '正常')) in (', '):
            add_tag('AI复核')

        multimodal = details.get('multimodal') or {}
        if self._normalize_risk(multimodal.get('risk_level', '正常')) in (', '):
            add_tag('多模')

        behavior = details.get('behavior') or {}
        if self._normalize_risk(behavior.get('risk_level', '正常')) in (', '):
            add_tag('敏感行为')

        graph_payload = details.get('graph') or {}
        graph = graph_payload.get('graph') or {}
        if int(graph.get('cluster_size', 0) or 0) >= 3 or len(graph.get('high_risk_neighbors', []) or []) >= 1:
            add_tag('关联图谱')

        return tags[:8]

    def _reason_tag_html(self, tag, accent, text_color):
        safe_tag = html.escape(str(tag or ''))
        lower = str(tag or '').lower()
        if '品牌' in safe_tag:
            bg = 'rgba(255, 123, 123, 0.18)'
            border = 'rgba(255, 123, 123, 0.42)'
            fg = '#ffd7d7'
        elif '金融' in safe_tag:
            bg = 'rgba(255, 185, 84, 0.18)'
            border = 'rgba(255, 185, 84, 0.42)'
            fg = '#ffe7b8'
        elif '紧' in safe_tag or '诱导' in safe_tag:
            bg = 'rgba(255, 143, 71, 0.18)'
            border = 'rgba(255, 143, 71, 0.42)'
            fg = '#ffe1c4'
        elif '行为' in safe_tag:
            bg = 'rgba(130, 99, 255, 0.18)'
            border = 'rgba(130, 99, 255, 0.40)'
            fg = '#e0d8ff'
        elif '在线' in safe_tag or 'ai' in lower or '图谱' in safe_tag or '多模' in safe_tag:
            bg = 'rgba(62, 197, 255, 0.16)'
            border = 'rgba(62, 197, 255, 0.38)'
            fg = '#d6f6ff'
        else:
            bg = 'rgba(95, 214, 255, 0.12)'
            border = accent
            fg = text_color
        return (
            f"<span style=\"display:inline-block;margin:0 6px 6px 0;padding:4px 10px;"
            f"border-radius:12px;background:{bg};border:1px solid {border};"
            f"color:{fg};font-size:12px;font-weight:700;\">{safe_tag}</span>"
        )

    def _set_reason_tags(self, result, accent='#4fc3f7', text_color='#dff0ff'):
        tags = self._extract_reason_tags(result)
        if not tags:
            self.reason_tags_label.clear()
            self.reason_tags_label.hide()
            return
        html_tags = ''.join(self._reason_tag_html(tag, accent, text_color) for tag in tags)
        self.reason_tags_label.setText(
            "<div style=\"margin:0;padding:0;\">"
            "<span style=\"color:#87aeca;font-size:11px;font-weight:700;\">风险原因/span>"
            f"{html_tags}</div>"
        )
        self.reason_tags_label.show()

    def _reason_summary_text(self, result, fallback='-'):
        tags = self._extract_reason_tags(result)
        if tags:
            return ' / '.join(tags[:4])
        engines = ', '.join(result.get('used_engines', []) or [])
        return engines or fallback

    def _normalize_detection_result(self, result):
        if isinstance(result, dict):
            raw_value = (
                result.get('result')
                or result.get('verdict')
                or result.get('detection_result')
            )
            score_value = result.get('final_score', result.get('score'))
            risk_value = result.get('risk_level')
            is_phishing = result.get('is_phishing')
        else:
            raw_value = result
            score_value = None
            risk_value = None
            is_phishing = None

        raw_text = str(raw_value or '').strip()
        mapping = {
            '钓鱼': '钓鱼',
            'phishing': '钓鱼',
            'malicious': '钓鱼',
            '恶意': '钓鱼',
            '正常': '正常',
            '安全': '正常',
            'safe': '正常',
            'normal': '正常',
            'benign': '正常',
            '可疑': '可疑',
            'suspicious': '可疑',
            'suspect': '可疑',
            '未知': '未知',
            'unknown': '未知',
        }
        if raw_text:
            normalized = mapping.get(raw_text.lower(), mapping.get(raw_text))
            if normalized:
                return normalized

        if isinstance(is_phishing, bool):
            return '钓鱼' if is_phishing else '正常'

        try:
            score = float(score_value)
        except (TypeError, ValueError):
            score = None

        if score is not None:
            if score >= 0.35:
                return '钓鱼'
            if score >= 0.22:
                return '可疑'
            return '正常'

        risk = self._normalize_risk(risk_value)
        if risk == '':
            return '钓鱼'
        if risk == '':
            return '可疑'
        if risk in ('', '正常'):
            return '正常'
        return '未知'

    def _restore_split_sizes(self):
        if not getattr(self, '_stable_split_sizes', None):
            return
        sizes = list(self._stable_split_sizes)
        if sum(sizes) <= 0:
            return
        total = max(self.content_split.width() - self.content_split.handleWidth(), 1)
        stable_total = max(sum(sizes), 1)
        left_width = max(self.left_panel.minimumWidth(), int(total * sizes[0] / stable_total))
        right_width = max(self.right_panel.minimumWidth(), total - left_width)
        locked_sizes = [left_width, right_width]
        self.content_split.setSizes(locked_sizes)
        QTimer.singleShot(80, lambda s=list(locked_sizes): self.content_split.setSizes(s))

    def _cancel_screenshot_pipeline(self):
        self._displayed_screenshot_source = ''
        self._last_remote_screenshot_error = ''
        self._last_local_screenshot_error = ''
        self._remote_screenshot_pending = False
        self._local_screenshot_pending = False
        self._pending_local_screenshot_url = ''
        self._pending_local_screenshot_token = 0
        if self._screenshot_fallback_timer.isActive():
            self._screenshot_fallback_timer.stop()
        thread = getattr(self, 'screenshot_thread', None)
        if thread is not None and thread.isRunning():
            cancel = getattr(thread, 'cancel', None)
            if callable(cancel):
                try:
                    cancel()
                except (OSError, IOError, PermissionError):
                    pass
            try:
                thread.requestInterruption()
            except (RuntimeError, AttributeError):
                pass
        if self._local_screenshot_capture is not None:
            self._local_screenshot_capture.cancel()

    def _start_local_screenshot_fallback(self):
        if self._local_screenshot_capture is None or not self._pending_local_screenshot_url:
            self._local_screenshot_pending = False
            return
        if self._pending_local_screenshot_token != self._screenshot_request_token or self._displayed_screenshot_source:
            self._local_screenshot_pending = False
            return
        self._apply_preview_header()
        self._local_screenshot_capture.capture(self._pending_local_screenshot_token, self._pending_local_screenshot_url)

    def _load_screenshot(self, screenshot_url, title, subtitle):
        self._cancel_screenshot_pipeline()
        self._screenshot_request_token += 1
        request_token = self._screenshot_request_token
        self._latest_screenshot_url = screenshot_url or ''
        self._last_remote_screenshot_error = ''
        self._last_local_screenshot_error = ''
        self._set_preview_header(title, subtitle)
        self._current_preview_payload = {'screenshot_url': screenshot_url or '', 'title': title, 'subtitle': subtitle}
        self._stable_split_sizes = self.content_split.sizes() if hasattr(self, 'content_split') else None
        page_url = title if str(title).startswith(('http://', 'https://')) else ''
        if not screenshot_url and not page_url:
            self.screenshot_view.set_message('\u5f53\u524d\u8bb0\u5f55\u6ca1\u6709\u622a\u56fe')
            return
        self.screenshot_view.set_message('\u6b63\u5728\u52a0\u8f7d\u7f51\u7ad9\u622a\u56fe...')
        self._remote_screenshot_pending = bool(screenshot_url or page_url)
        self._local_screenshot_pending = bool(page_url and self._local_screenshot_capture is not None)
        self._apply_preview_header()
        if self._remote_screenshot_pending:
            self._register_worker_thread('screenshot_thread', ScreenshotLoaderThread(screenshot_url, page_url=page_url, parent=self))
            self.screenshot_thread.image_ready.connect(
                lambda screenshot_url, pixmap, token=request_token: self._on_screenshot_ready(token, 'remote', screenshot_url, pixmap)
            )
            self.screenshot_thread.failed.connect(
                lambda message, token=request_token: self._on_screenshot_failed(token, 'remote', message)
            )
            self.screenshot_thread.start()
        if self._local_screenshot_pending:
            self._pending_local_screenshot_token = request_token
            self._pending_local_screenshot_url = page_url
            self._screenshot_fallback_timer.start(1200 if screenshot_url else 180)

    def _on_screenshot_ready(self, token, source, screenshot_url, pixmap):
        if token != self._screenshot_request_token:
            return
        if self._displayed_screenshot_source:
            return
        self._displayed_screenshot_source = source
        self._remote_screenshot_pending = False
        self._local_screenshot_pending = False
        self._pending_local_screenshot_token = 0
        self._pending_local_screenshot_url = ''
        if self._screenshot_fallback_timer.isActive():
            self._screenshot_fallback_timer.stop()
        if source == 'remote' and self._local_screenshot_capture is not None:
            self._local_screenshot_capture.cancel()
        elif source == 'local':
            thread = getattr(self, 'screenshot_thread', None)
            if thread is not None and thread.isRunning():
                cancel = getattr(thread, 'cancel', None)
                if callable(cancel):
                    try:
                        cancel()
                    except (OSError, IOError, PermissionError):
                        pass
                try:
                    thread.requestInterruption()
                except (RuntimeError, AttributeError):
                    pass
        if source == 'remote':
            self._last_remote_screenshot_error = ''
        elif source == 'local':
            self._last_local_screenshot_error = ''
        self.screenshot_view.set_pixmap(pixmap)
        self._apply_preview_header()
        self._restore_split_sizes()

    def _on_screenshot_failed(self, token, source, message):
        if token != self._screenshot_request_token:
            return
        if self._displayed_screenshot_source:
            return
        clean_message = self._clip_status_text(message, 80)
        if source == 'remote':
            self._last_remote_screenshot_error = clean_message
        elif source == 'local':
            self._last_local_screenshot_error = clean_message
        if source == 'remote':
            self._remote_screenshot_pending = False
            self._apply_preview_header()
            if self._local_screenshot_pending and self._screenshot_fallback_timer.isActive():
                self._screenshot_fallback_timer.stop()
                self._start_local_screenshot_fallback()
                return
        elif source == 'local':
            self._local_screenshot_pending = False
        if self._remote_screenshot_pending or self._local_screenshot_pending:
            return
        if self._latest_screenshot_url:
            self.screenshot_view.set_message('截图加载失败')
            self._set_preview_header(
                self._base_preview_title or '等待截图',
                f'截图地址可用，但当前无法加载：{clean_message}',
            )
            self._restore_split_sizes()
            return
        self.screenshot_view.set_message('当前无法获取网站截图')
        self._set_preview_header(
            self._base_preview_title or '等待截图',
            f'已尝试备用截图通道，但本次未成功获取预览：{clean_message}',
        )
        self._restore_split_sizes()
        return
        if self._latest_screenshot_url:
            self.screenshot_view.set_message('\u622a\u56fe\u52a0\u8f7d\u5931\u8d25')
            self.screenshot_meta.setText(f'\u622a\u56fe\u5730\u5740\u53ef\u7528\uff0c\u4f46\u5f53\u524d\u65e0\u6cd5\u52a0\u8f7d\uff1a{message[:80]}')
        else:
            self.screenshot_view.set_message('当前无法获取网站截图')
            self.screenshot_meta.setText(f'已尝试备用截图通道，但本次未成功获取预览：{message[:80]}')
        self._restore_split_sizes()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.screenshot_view.update()
        if hasattr(self, 'hud_overlay'):
            self.hud_overlay.raise_()


    def refresh_theme_styles(self):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        accent = tokens.get('accent', '#28c9ff')
        accent_soft = tokens.get('accent_soft', 'rgba(40, 201, 255, 184)')
        panel_bg = tokens.get('panel_bg', 'rgba(8, 20, 38, 199)')
        text_main = tokens.get('text_main', '#eaf4ff')
        text_muted = tokens.get('text_muted', '#88a5c7')
        secondary_text = '#48627b' if mode == 'light' else '#c0dced'
        input_bg = tokens.get('input_bg', 'rgba(9, 22, 40, 235)')
        window_bg = tokens.get('window_bg', '#f3f7fb')
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setStyleSheet(f'background:{window_bg};')
        self.tabs.setStyleSheet(
            f'QTabWidget::pane{{background-color:{panel_bg};border:none;border-radius:18px;}}'
            f'QTabBar::tab{{background-color:{input_bg};color:{text_main};border:none;'
            'border-top-left-radius:14px;border-top-right-radius:14px;padding:10px 18px;margin-right:6px;}'
            f'QTabBar::tab:selected{{background-color:{accent_soft};border:none;color:#ffffff;font-weight:800;}}'
            f'QTabBar::tab:hover{{background-color:{panel_bg};}}'
        )
        if hasattr(self, 'input_container'):
            self.input_container.setStyleSheet(
                f'QFrame{{background:{panel_bg};border:1px solid {accent_soft};border-radius:18px;}}'
            )
        if hasattr(self, 'url_input'):
            self.url_input.setStyleSheet(
                f'QLineEdit{{background:{input_bg};border:1px solid {accent_soft};'
                f'border-radius:14px;padding:8px 16px;color:{text_main};font-size:14px;font-weight:600;}}'
                f'QLineEdit:hover{{border-color:{accent};}}'
                f'QLineEdit:focus{{border-color:{accent};background:{panel_bg};}}'
            )
        for checkbox in (
            getattr(self, 'check_keyword', None),
            getattr(self, 'check_similarity', None),
            getattr(self, 'check_whitelist', None),
        ):
            if checkbox is not None:
                checkbox.setStyleSheet(f'QCheckBox{{color:{text_main};font-size:12px;font-weight:700;}}')
        for combo in self.findChildren(QComboBox):
            self._polish_combo(combo, min_width=max(combo.minimumWidth(), 150))
        self.risk_counts_label.setStyleSheet(f'color:{secondary_text};font-size:12px;font-weight:700;')
        self.screenshot_meta.setStyleSheet(f'color:{secondary_text};font-size:12px;font-weight:700;')
        self.recent_url_list.setStyleSheet(
            f'QListWidget{{background-color:{input_bg};border:none;border-radius:14px;padding:8px;}}'
            f'QListWidget::item{{color:{text_main};padding:12px 14px;border-radius:10px;border:none;font-size:13px;font-weight:700;}}'
            f'QListWidget::item:selected{{background-color:{accent_soft};border:none;color:#ffffff;}}'
            f'QListWidget::item:hover{{background-color:{panel_bg};}}'
        )
        self.detail_text.setStyleSheet(
            f'background-color:{input_bg};border:1px solid {accent_soft};border-radius:16px;color:{text_main if mode == "light" else "#eef8ff"};padding:8px;'
            'font-family:"Microsoft YaHei UI","Microsoft YaHei","Segoe UI",sans-serif;font-size:13px;line-height:1.55;'
        )
        if hasattr(self, 'batch_text'):
            self.batch_text.setStyleSheet(
                f'background-color:{input_bg};border:1px solid {accent_soft};border-radius:16px;'
                f'color:{text_main};padding:10px;font-size:13px;'
            )
        if hasattr(self, 'result_label'):
            current_style = self.result_label.styleSheet()
            if '风险等级' not in self.result_label.text():
                self.result_label.setStyleSheet(f'font-size:22px;font-weight:800;color:{text_main};')
        if hasattr(self, 'time_label'):
            current_text = self.time_label.text()
            if not current_text or '得分' not in current_text:
                self.time_label.setStyleSheet(f'color:{secondary_text};font-size:12px;font-weight:700;')
        if hasattr(self, 'screenshot_title'):
            if '风险等级' not in self.screenshot_title.text():
                self.screenshot_title.setStyleSheet(f'font-size:16px;font-weight:800;color:{text_main};')
        if hasattr(self, 'toggle_hint'):
            self.toggle_hint.setStyleSheet(f'color:{secondary_text};font-size:12px;font-weight:700;')
        if hasattr(self, 'recent_count_label'):
            self.recent_count_label.setStyleSheet(f'color:{accent};font-size:12px;font-weight:700;')
        if hasattr(self, 'batch_status'):
            self.batch_status.setStyleSheet(f'color:{secondary_text};font-size:12px;font-weight:700;')
        if hasattr(self, 'engine_status_label'):
            self.engine_status_label.setStyleSheet(f'color:{secondary_text if mode == "light" else text_main};font-size:11px;font-weight:700;')
        if hasattr(self, 'hud_tags'):
            for tag in self.hud_tags:
                tag.setStyleSheet(f'background-color:{input_bg};border:1px solid {accent};border-radius:10px;padding:4px 10px;color:{accent};font-size:10px;font-weight:800;')
        if hasattr(self, 'stat_header_label'):
            self.stat_header_label.setStyleSheet(f'font-size:18px;font-weight:800;color:{text_main};')
        if hasattr(self, 'profile_badge'):
            self.profile_badge.setStyleSheet(
                f'background-color:{input_bg};color:{text_main};border:1px solid transparent;'
                'border-radius:14px;padding:8px 14px;font-size:13px;font-weight:800;'
            )
        self.screenshot_view.set_accent(accent)
        self.screenshot_view.set_text_color(secondary_text)
        for panel in self.findChildren(SoftPanel):
            panel.update()
        for button in self.findChildren(HoverLiftButton):
            button.update()
        for panel in self.findChildren(GlossyHoverPanel):
            panel.update()
        if hasattr(self, 'hud_overlay'):
            self.hud_overlay.update()

    def refresh_language(self):
        """刷新界面语言"""
        from i18n import tr, translate_widget_tree
        self.tabs.setTabText(0, tr('tab.single', '单条检测'))
        self.tabs.setTabText(1, tr('tab.batch', '批量检测'))
        
        if hasattr(self, 'detect_btn'):
            self.detect_btn.setText(tr('button.detect', '检测'))
        if hasattr(self, 'clear_btn'):
            self.clear_btn.setText(tr('button.clear', '清空'))
        if hasattr(self, 'refresh_btn'):
            self.refresh_btn.setText(tr('button.refresh', '刷新'))
        
        if hasattr(self, 'url_input'):
            self.url_input.setPlaceholderText(tr('placeholder.url', '输入或粘贴待检测 URL'))
        
        if hasattr(self, 'batch_input'):
            self.batch_input.setPlaceholderText(tr('placeholder.batch_urls', '每行一个URL'))
        
        if hasattr(self, 'recent_toggle_btn'):
            self.recent_toggle_btn.setText(tr('history.title', '最近检测记'))
        
        if hasattr(self, 'stat_header_label'):
            self.stat_header_label.setText(tr('stats.title', '检测统'))
        if hasattr(self, 'batch_progress') and self.batch_progress.value() <= 0:
            self.batch_progress.setFormat(tr('status.ready', '准备就绪'))
        translate_widget_tree(self)
        QTimer.singleShot(0, lambda: translate_widget_tree(self))

    def _check_and_show_guide(self):
        pass

    def _show_beginner_guide(self):
        self._guide_shown = True
        steps = [
            {
                'title': '\u6b22\u8fce\u4f7f\u7528\u9493\u9c7c\u94fe\u63a5\u68c0\u6d7b\u7cfb\u7edf',
                'content': '\u5728\u8fd9\u91cc\u53ef\u4ee5\u5feb\u901f\u68c0\u6d4b\u4efb\u610f URL \u662f\u5426\u4e3a\u9493\u9c7c\u7f51\u5740\uff0c\u652f\u6301\u5355\u4e2a\u548c\u6279\u91cf\u68c0\u6d4b\u3002',
                'target': None,
            },
            {
                'title': '\u8f93\u5165\u7f51\u5740',
                'content': '\u5728\u8f93\u5165\u6846\u4e2d\u8f93\u5165\u8981\u68c0\u6d4b\u7684 URL\uff0c\u70b9\u51fb\u68c0\u6d4b\u6309\u94ae\u6216\u6309 Enter \u952e\u5f00\u59cb\u68c0\u6d4b\u3002',
                'target': getattr(self, 'url_input', None),
            },
            {
                'title': '\u67e5\u770b\u7ed3\u679c',
                'content': '\u68c0\u6d4b\u5b8c\u6215\u4f1a\u663e\u793a\u98ce\u9669\u7b49\u7ea7\u3001\u5f97\u5206\u3001\u8017\u65f6\u7b49\u4fe1\u606f\uff0c\u5e76\u63d0\u4f9b\u8be6\u7ec6\u7684\u5206\u6790\u62a5\u544a\u3002',
                'target': getattr(self, 'result_card', None),
            },
            {
                'title': '\u5feb\u6377\u64cd\u4f5c',
                'content': '\u53ef\u4ee5\u4f7f\u7528\u590d\u5236\u3001\u6536\u85cf\u3001\u5206\u4eab\u7b49\u5feb\u6377\u64cd\u4f5c\uff0c\u63d0\u9ad8\u5de5\u4f5c\u6548\u7387\u3002',
                'target': None,
            },
            {
                'title': '\u51c6\u5907\u5c31\u7eea',
                'content': '\u73b0\u5728\u60a8\u53ef\u4ee5\u5f00\u59cb\u4f7f\u7528\u4e86\uff01\u5982\u679c\u6709\u4efb\u4f55\u95ee\u9898\uff0c\u8bf7\u67e5\u770b\u5e2e\u52a9\u6587\u6863\u3002',
                'target': None,
            },
        ]
        self._current_guide_step = 0
        self._guide_steps = steps
        self._show_guide_step(0)

    def _show_guide_step(self, step_index):
        if step_index < 0 or step_index >= len(self._guide_steps):
            self._finish_guide()
            return
        step = self._guide_steps[step_index]
        from qt_compat import QDialog, QVBoxLayout, QHBoxLayout, QLabel, QPushButton
        dialog = QDialog(self)
        dialog.setWindowTitle('\u65b0\u624b\u5f15\u5bfc')
        dialog.setFixedSize(420, 260)
        dialog.setStyleSheet(
            'QDialog{background:rgba(6,19,36,248);border:1px solid rgba(40,201,255,87);'
            'border-radius:20px;}'
            'QLabel{color:#eef8ff;font-size:14px;}'
            'QPushButton{background:rgba(12,48,90,245);color:#fff;border-radius:10px;'
            'padding:8px 24px;font-weight:700;font-size:13px;border:none;}'
            'QPushButton:hover{background:rgba(18,68,125,245);}'
            'QPushButton:disabled{background:rgba(40,60,90,145);color:#6a8aaa;}'
        )
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(24, 20, 24, 16)
        layout.setSpacing(12)

        title_label = QLabel(step['title'])
        title_label.setStyleSheet('font-size:18px;font-weight:800;color:#35dfff;')
        layout.addWidget(title_label)

        content_label = QLabel(step['content'])
        content_label.setWordWrap(True)
        content_label.setStyleSheet('font-size:13px;color:#b8d4ed;line-height:1.6;')
        layout.addWidget(content_label)

        progress_label = QLabel(f'\u6b65\u9aa4 {step_index + 1} / {len(self._guide_steps)}')
        progress_label.setAlignment(Qt.AlignCenter)
        progress_label.setStyleSheet('font-size:11px;color:#6a9cc8;')
        layout.addWidget(progress_label)

        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        if step_index > 0:
            prev_btn = QPushButton('\u4e0a\u4e00\u6b65')
            prev_btn.clicked.connect(dialog.reject)
            btn_layout.addWidget(prev_btn)
        next_btn = QPushButton('\u4e0b\u4e00\u6b65' if step_index < len(self._guide_steps) - 1 else '\u5b8c\u6210')
        next_btn.clicked.connect(dialog.accept)
        btn_layout.addWidget(next_btn)
        skip_btn = QPushButton('\u8df3\u8fc7')
        skip_btn.setStyleSheet(
            'QPushButton{background:transparent;color:#6a9cc8;border:1px solid rgba(106,156,200,46);'
            'border-radius:10px;padding:8px 24px;font-weight:600;font-size:13px;}'
            'QPushButton:hover{background:rgba(106,156,200,15);}'
        )
        skip_btn.clicked.connect(dialog.reject)
        btn_layout.addWidget(skip_btn)
        layout.addLayout(btn_layout)

        result = dialog.exec()
        if result == QDialog.Accepted:
            self._show_guide_step(step_index + 1)
        elif step_index > 0:
            self._show_guide_step(step_index - 1)
        else:
            self._finish_guide()

    def _finish_guide(self):
        config_file = os.path.join(os.path.dirname(__file__), 'config.ini')
        try:
            config = configparser.ConfigParser()
            config.read(config_file, encoding='utf-8')
            if 'Guide' not in config:
                config['Guide'] = {}
            config['Guide']['shown'] = 'true'
            with open(config_file, 'w', encoding='utf-8') as f:
                config.write(f)
        except Exception:
            pass

    def toggle_recent_records(self):
        self._recent_expanded = not self._recent_expanded
        self.recent_drawer.setVisible(self._recent_expanded)
        self.recent_toggle_btn.setText('\u6536\u8d77\u6700\u8fd1\u8bb0\u5f55' if self._recent_expanded else '\u6700\u8fd1\u68c0\u6d4b\u8bb0\u5f55')
        if self._recent_expanded:
            self.recent_drawer.trigger_sheen()

    def _on_recent_url_row_changed(self, row):
        if row < 0 or self._syncing_recent:
            return
        self._select_recent_row(row)
    def _select_recent_row(self, row):
        if row < 0 or row >= self.recent_url_list.count():
            return
        self._syncing_recent = True
        self.recent_url_list.setCurrentRow(row)
        self._syncing_recent = False
        item = self.recent_url_list.item(row)
        if item is None:
            return
        screenshot_url = item.data(Qt.UserRole)
        url = item.data(Qt.UserRole + 1)
        risk = item.data(Qt.UserRole + 2)
        time_text = item.data(Qt.UserRole + 3)
        self._load_screenshot(screenshot_url, url, f'\u98ce\u9669\u7b49\u7ea7\uff1a{risk}  |  \u68c0\u6d4b\u65f6\u95f4\uff1a{time_text}')


    def _show_toast(self, message, toast_type='info'):
        """显示Toast通知（替代MessageBox"""
        if not hasattr(self, '_toast'):
            self._toast = ToastNotification(self)
        self._toast.show_toast(message, toast_type)

    def _on_url_text_changed(self, text):
        """URL文本变化时更新字符计"""
        count = len(text)
        if hasattr(self, 'char_count_label'):
            if count > 2048:
                color = 'rgba(255,107,91,200)'
            elif count > 1024:
                color = 'rgba(255,190,86,200)'
            else:
                color = 'rgba(124,165,201,180)'
            self.char_count_label.setText(str(count))
            self.char_count_label.setStyleSheet(
                f'color:{color};font-size:11px;background:transparent;'
                'border:none;padding-right:4px;min-width:40px;'
            )


    def _on_tab_changed(self, index):
        """Tab切换时触发淡入动"""
        current_widget = self.tabs.widget(index)
        if current_widget:
            try:
                TransitionManager.fade_in(current_widget, 200)
            except Exception:
                pass

    def start_detection(self):
        url = self._norm_url(self.url_input.text())
        if not url:
            QMessageBox.warning(self, '\u8f93\u5165\u9519\u8bef', '\u8bf7\u5148\u8f93\u5165\u9700\u8981\u68c0\u6d4b\u7684 URL\u3002')
            return
        if not self.detector:
            self._pending_single_detection = True
            self.result_label.setText('引擎启动')
            self.time_label.setText('检测请求已排队，检测器准备完成后会自动开始')
            self.engine_status_label.setText('引擎状态：正在初始化核心检测器，请稍候')
            self.detail_text.setPlainText('系统正在预热检测引擎。你已经可以继续输入和操作，当前检测会在引擎就绪后自动执行')
            return

        self._stop_detail_reveal()
        self._detection_token += 1
        detection_token = self._detection_token
        self.url_input.setText(url)
        self.detect_btn.setEnabled(False)
        self.detect_btn.setText('\u68c0\u6d4b\u4e2d...')
        self.result_label.setText('\u6b63\u5728\u626b\u63cf\u4e2d')
        self.time_label.setText('\u6b63\u5728\u6267\u884c\u6df7\u5408\u68c0\u6d4b\u5206\u6790...')
        self.engine_status_label.setText('引擎状态：核心结果准备中，在线情报与扩展分析将分阶段返回')
        self.reason_tags_label.clear()
        self.reason_tags_label.hide()
        self.detail_text.setPlainText('\u8bf7\u7a0d\u5019\uff0c\u6b63\u5728\u7b49\u5f85\u5404\u68c0\u6d4b\u5f15\u64ce\u8fd4\u56de\u7ed3\u679c\u3002')
        self.screenshot_meta.setText('\u6b63\u5728\u51c6\u5907\u6700\u65b0\u622a\u56fe\uff0c\u68c0\u6d4b\u5b8c\u6210\u540e\u4f1a\u81ea\u52a8\u66f4\u65b0\u3002')
        self._syncing_recent = True
        self.recent_url_list.blockSignals(True)
        self.recent_url_list.clearSelection()
        self.recent_url_list.setCurrentRow(-1)
        self.recent_url_list.blockSignals(False)
        self._syncing_recent = False

        options = self._single_options()
        mode = options.get('mode', 'auto')
        _, _, profile_label, profile_summary = self._profile_runtime(self.detection_profile)
        self.time_label.setText(f'当前模式：{profile_label}，正在准备检..')
        if mode == 'offline':
            self.engine_status_label.setText('引擎状态：正在执行本地规则、关键词、相似度和白名单检测')
        elif mode == 'online':
            self.engine_status_label.setText('引擎状态：正在查询在线情报源，核验网站标题、IP 和信誉信息')
        else:
            self.engine_status_label.setText('引擎状态：核心结果准备中；离线、在线和扩展分析会按当前模式依次返回')
        self.detail_text.setPlainText(f'请稍候，当前使用 {profile_summary}')
        if options.get('analysis_profile') == 'full' and mode == 'auto':
            options['defer_extensions'] = True

        self._register_worker_thread('single_thread', SingleDetectionThread(self.detector, url, self.username, options))
        self.single_thread.result_ready.connect(lambda result, token=detection_token: self.on_detection_finished(token, result))
        self.single_thread.failed.connect(lambda message, token=detection_token: self.on_detection_failed(token, message))
        self.single_thread.start()

    def on_detection_failed(self, token, message):
        if token != self._detection_token:
            return
        self._stop_detail_reveal()
        self.detect_btn.setEnabled(True)
        self.detect_btn.setText('\u5f00\u59cb\u68c0\u6d4b')
        if hasattr(self, 'verdict_label'):
            self.verdict_label.setText('检测结果：检测失败')
            self.verdict_label.setStyleSheet('color:#ff9b8f;font-size:13px;font-weight:800;')
        self.engine_status_label.setText('引擎状态：检测失败')
        self.reason_tags_label.clear()
        self.reason_tags_label.hide()
        self._set_screenshot_placeholder('\u622a\u56fe\u672a\u751f\u6210', '\u68c0\u6d4b\u5931\u8d25\uff0c\u56e0\u6b64\u6ca1\u6709\u53ef\u663e\u793a\u7684\u7f51\u7ad9\u622a\u56fe\u3002')
        QMessageBox.critical(self, '\u68c0\u6d4b\u5931\u8d25', message)

    def _build_result_lines(self, result):
        verdict = self._normalize_detection_result(result)
        risk = self._normalize_risk(result.get('risk_level', '未知'))
        score = float(result.get('final_score', 0.0))
        elapsed = float(result.get('elapsed', 0) or 0)
        details = result.get('details', {}) or {}
        metadata = self._extract_online_metadata(result)
        engines_text = '、'.join(result.get('used_engines', [])) or '未记录'
        status_summary, _ = self._engine_status_summary(result)
        profile_key = result.get('mode', 'auto')
        if profile_key == 'auto':
            profile_key = 'full' if result.get('analysis_profile') == 'full' else 'quick'
        profile_label, profile_summary = self._detection_profile_copy(profile_key)

        lines = [
            f"检测结果：{verdict}",
            f"检测网址：{self._shorten_title(result.get('url', ''), 84)}",
            f"综合风险：{risk}    综合得分：{score:.3f}    检测耗时：{elapsed:.3f}s",
            f"检测模式：{profile_label}    说明：{profile_summary}",
            f"结果状态：{result.get('status_text', '已完成')}",
            f"使用引擎：{engines_text}",
            f"引擎状态：{status_summary}",
        ]
        for warning in list(result.get('warnings') or []):
            if warning:
                lines.append(f"提示：{warning}")

        metadata_lines = []
        if metadata.get('title'):
            metadata_lines.append(f"网站标题：{self._shorten_title(metadata.get('title'), 52)}")
        if metadata.get('country'):
            metadata_lines.append(f"国家/地区：{metadata.get('country')}")
        if metadata.get('ip'):
            metadata_lines.append(f"IP 地址：{metadata.get('ip')}")
        if metadata.get('isp'):
            metadata_lines.append(f"运营商：{metadata.get('isp')}")
        if metadata_lines:
            lines.append('')
            lines.extend(metadata_lines)

        lines.append('')
        lines.append('检测摘要：')

        offline = details.get('offline') or {}
        if offline:
            reasons = [self._clean_reason_text(item, '') for item in (offline.get('details') or [])[:2]]
            reasons = [item for item in reasons if item]
            summary = '；'.join(reasons) if reasons else '未命中明显离线风险规则'
            lines.append(f"- 离线规则：{summary}")

        online = details.get('online') or {}
        if online:
            engine_scores = self._summarize_engine_scores(online.get('engines') or {})
            lines.append(f"- 在线情报：{engine_scores or '未发现明确威胁情报'}")
            lines.extend(self._build_online_source_status_lines(online))

        ai_info = details.get('ai') or {}
        if ai_info:
            ai_risk = self._normalize_risk(ai_info.get('risk_level', '正常'))
            ai_reason = self._clean_reason_text((ai_info.get('reasons') or [''])[0], '未发现明显语义风险')
            lines.append(f"- AI 检测：{ai_risk}，置信度 {float(ai_info.get('confidence', 0) or 0):.1%}，{ai_reason}")

        multimodal = details.get('multimodal') or {}
        if multimodal:
            mm_risk = self._normalize_risk(multimodal.get('risk_level', '正常'))
            mm_reason = self._clean_reason_text((multimodal.get('reasons') or [''])[0], '多模态未发现明显异常')
            lines.append(f"- 多模态：{mm_risk}，置信度 {float(multimodal.get('confidence', 0) or 0):.1%}，{mm_reason}")

        behavior = details.get('behavior') or {}
        if behavior:
            behavior_risk = self._normalize_risk(behavior.get('risk_level', '正常'))
            behavior_reason = self._clean_reason_text((behavior.get('rule_hits') or [''])[0], '未命中高风险行为规则')
            lines.append(f"- 行为分析：{behavior_risk}，{behavior_reason}")

        adaptive = details.get('adaptive') or {}
        if adaptive:
            lines.append(
                f"- 自适应分析：{self._normalize_risk(adaptive.get('risk_level', '正常'))}，评{float(adaptive.get('score', 0) or 0):.3f}"
            )

        graph_payload = details.get('graph') or {}
        if graph_payload:
            graph = graph_payload.get('graph', {}) or {}
            cluster_size = int(graph.get('cluster_size', 0) or 0)
            high_neighbors = len(graph.get('high_risk_neighbors', []) or [])
            lines.append(f"- 关系图谱：关联团 {cluster_size} 个，高风险邻居 {high_neighbors} 个")
            external_gnn = graph.get('external_gnn', {}) or {}
            if external_gnn:
                lines.extend([
                    '',
                    '外部 GNN 结果',
                    f"- 来源：{graph.get('gnn_source', 'XD-ANG/Phishing_Detection_GNN')}",
                    f"- 构图方式：{external_gnn.get('method', '-')}",
                    f"- 风险等级：{self._normalize_risk(external_gnn.get('risk_level', '正常'))}",
                    f"- 评分：{float(external_gnn.get('score', 0) or 0):.3f}",
                    f"- 置信度：{float(external_gnn.get('confidence', 0) or 0):.1%}",
                ])

        if result.get('is_partial'):
            lines.extend([
                '',
                '扩展结果',
                '- AI、多模态、行为分析、自适应和图谱结果仍在后台补充中',
            ])
        return lines

    def _apply_detection_result(self, result, reload_screenshot=True, refresh_history=True, animate=True):
        if hasattr(self, 'content_split'):
            self._stable_split_sizes = self.content_split.sizes()
        self._clear_result_header_effects()
        self.detect_btn.setEnabled(True)
        self.detect_btn.setText('\u5f00\u59cb\u68c0\u6d4b')
        self._last_detection_result = dict(result or {})
        verdict = self._normalize_detection_result(result)
        risk = self._normalize_risk(result.get('risk_level', '\u672a\u77e5'))
        score = float(result.get('final_score', 0.0))
        elapsed = result.get('elapsed', 0)
        # 🎨 用户友好的结果展
        is_phishing = (verdict in ['钓鱼', '可疑']) or (score >= 0.72) or (risk in [', '])
        confidence = int(score * 100) if score <= 1.0 else min(int(score * 50), 99)

        if is_phishing:
            danger_level = '🔴 极度危险' if confidence >= 85 else '🟠 高度可疑' if confidence >= 60 else '🟡 存在风险'
            main_title = f'⚠️ {danger_level}'
            conclusion = '此链接疑似钓鱼诈骗网站！'
            suggestion = '建议立即关闭，不要输入任何个人信'
            main_color = '#ff6b5b'
            icon_emoji = '🚨'
        else:
            safety_level = '完全安全' if confidence <= 20 else '基本安全' if confidence <= 40 else '💚 相对安全'
            main_title = f'{safety_level}'
            conclusion = '此网站看起来是安全的'
            suggestion = '可以正常访问和使'
            main_color = '#4caf50'
            icon_emoji = '🛡'

        self.result_label.setText(main_title)
        if hasattr(self, 'verdict_label'):
            self.verdict_label.setText(f'{icon_emoji} {conclusion}')
            self.verdict_label.setStyleSheet(f'color:{main_color};font-size:15px;font-weight:800;')
        self.time_label.setText(f'可信 {confidence}% | 检测耗时: {elapsed:.1f}s')
        if hasattr(self, 'risk_score_label'):
            score_color = '#ff6b5b' if score >= 70 else '#f5a623' if score >= 40 else '#4caf50'
            self.risk_score_label.setText(f'{confidence}%')
            self.risk_score_label.setStyleSheet(
                f'font-size:32px;font-weight:900;color:{main_color};background:transparent;'
            )
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        text_main = tokens.get('text_main', '#eaf4ff')
        text_muted = tokens.get('text_muted', '#88a5c7')
        risk_palette = {
            '\u9ad8': ('#ff6b5b', '#ff9b8f'),
            '\u4e2d': ('#f5a623', '#ffc966'),
            '\u4f4e': ('#4fc3f7', '#81d4fa'),
            '\u6b63\u5e38': ('#4caf50', '#81c784'),
            '\u672a\u77e5': (text_muted, text_main),
        }
        primary, secondary = risk_palette.get(risk, risk_palette['\u672a\u77e5'])
        verdict_palette = {
            '钓鱼': ('#ff6b5b', '#ffb0a6'),
            '可疑': ('#f5a623', '#ffd08a'),
            '正常': ('#4caf50', '#9be59d'),
            '未知': (text_muted, text_main),
        }
        verdict_primary, _ = verdict_palette.get(verdict, verdict_palette['未知'])
        self.result_label.setStyleSheet(f'font-size:26px;font-weight:900;color:{primary};')
        if hasattr(self, 'verdict_label'):
            self.verdict_label.setStyleSheet(f'color:{verdict_primary};font-size:13px;font-weight:800;')
        self.time_label.setStyleSheet(f'color:{secondary};font-size:12px;font-weight:700;')
        self.screenshot_title.setStyleSheet(f'font-size:16px;font-weight:800;color:{primary};')
        self.screenshot_view.set_accent(secondary)
        engine_status_text, degraded = self._engine_status_summary(result)
        compact_engine_status_text, _ = self._engine_status_summary(result, compact=True)
        
        # 生成元数据摘要（网站标题、国家、IP、运营商
        metadata_summary = self._build_metadata_summary(result)

        # 组合显示：引擎状+ 用户建议
        user_guidance = f'\n💡 {suggestion}' if is_phishing else f'\n{suggestion}'

        if metadata_summary:
            full_status = f'{metadata_summary}{user_guidance}'
        else:
            full_status = f'{compact_engine_status_text}{user_guidance}'

        self.engine_status_label.setText(full_status)
        self.engine_status_label.setToolTip(engine_status_text)
            
        engine_color = primary if degraded else (secondary if mode == 'light' else text_main)
        self.engine_status_label.setStyleSheet(f'color:{engine_color};font-size:11px;font-weight:700;')
        self._set_reason_tags(result, accent=secondary, text_color=text_main)
        self._stop_detail_reveal()
        self._set_detail_with_animation(self._build_result_lines(result))
        if animate:
            self._animate_result()
        details = result.get('details', {})
        screenshot_url = result.get('screenshot') or details.get('online', {}).get('screenshot')
        if reload_screenshot:
            self._load_screenshot(
                screenshot_url,
                result.get('url', '\u5f53\u524d\u68c0\u6d4b\u7ed3\u679c'),
                f'检测结果：{verdict}  |  风险等级：{risk}  |  得分：{score:.3f}  |  耗时：{elapsed}s',
            )
        if self._recent_expanded:
            self.recent_drawer.setVisible(True)
            self.recent_toggle_btn.setText('\u6536\u8d77\u6700\u8fd1\u8bb0\u5f55')
        if refresh_history:
            self.load_charts(preferred_screenshot=screenshot_url, auto_select=False)
        self._restore_split_sizes()

    def _start_supplement_detection(self, token, result):
        if token != self._detection_token or not self.detector:
            return
        self._register_worker_thread('supplement_thread', DetectionSupplementThread(
            self.detector,
            result.get('url', ''),
            self.username,
            result,
            timeout_seconds=5.0,
        ))
        self.supplement_thread.result_ready.connect(lambda merged, current=token: self._on_supplement_finished(current, merged))
        self.supplement_thread.failed.connect(lambda message, current=token: self._on_supplement_failed(current, message))
        self.supplement_thread.start()

    def on_detection_finished(self, token, result):
        if token != self._detection_token:
            return
        self._apply_detection_result(result, reload_screenshot=True, refresh_history=True, animate=True)
        if result.get('is_partial') and result.get('analysis_profile') == 'full':
            self._start_supplement_detection(token, result)

    def _on_supplement_finished(self, token, result):
        if token != self._detection_token:
            return
        self._apply_detection_result(result, reload_screenshot=False, refresh_history=False, animate=False)

    def _on_supplement_failed(self, token, message):
        if token != self._detection_token:
            return
        current_text = self.detail_text.toPlainText().rstrip()
        suffix = f'\n\n扩展分析补充失败：{message[:96]}'
        if suffix.strip() not in current_text:
            self.detail_text.setPlainText(current_text + suffix)

    def _parse_batch_urls(self, text):
        urls = []
        for line in str(text or '').splitlines():
            normalized = self._norm_url(line)
            if normalized:
                urls.append(normalized)
        return urls

    def import_batch_urls(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            '导入 URL 列表',
            os.path.expanduser('~'),
            '文本文件 (*.txt *.csv);;所有文(*.*)',
        )
        if not path:
            return
        try:
            with open(path, 'r', encoding='utf-8') as handle:
                content = handle.read()
        except UnicodeDecodeError:
            with open(path, 'r', encoding='utf-8-sig') as handle:
                content = handle.read()
        except OSError as exc:
            QMessageBox.warning(self, '导入失败', str(exc))
            return

        if path.lower().endswith('.csv'):
            lines = []
            for raw_line in content.splitlines():
                for cell in raw_line.split(','):
                    cell = cell.strip()
                    if cell:
                        lines.append(cell)
            content = '\n'.join(lines)
        urls = self._parse_batch_urls(content)
        if not urls:
            QMessageBox.information(self, '未导入数据', '文件里没有可识别的 URL')
            return
        self.batch_text.setPlainText('\n'.join(urls))
        self.batch_status.setText(f'已导入 {len(urls)} 个 URL')

    def export_batch_results(self):
        if not self._batch_results:
            QMessageBox.information(self, '暂无结果', '请先执行批量检测，再导出结果')
            return
        default_name = f"批量检测结{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            '导出批量检测结',
            os.path.join(os.path.expanduser('~'), f'{default_name}.csv'),
            'CSV文件 (*.csv);;JSON文件 (*.json);;文本文件 (*.txt)',
        )
        if not path:
            return
        export_type = 'csv'
        suffix = os.path.splitext(path)[1].lower()
        if suffix in ('.csv', '.json', '.txt'):
            export_type = suffix.lstrip('.')
        else:
            label = str(selected_filter or '').lower()
            if 'json' in label:
                export_type = 'json'
            elif '文本' in label or 'txt' in label:
                export_type = 'txt'
            path = path + f'.{export_type}'
        rows = [self._batch_results[index] for index in sorted(self._batch_results)]
        try:
            if export_type == 'json':
                with open(path, 'w', encoding='utf-8') as handle:
                    json.dump(
                        {
                            'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            'count': len(rows),
                            'items': rows,
                        },
                        handle,
                        ensure_ascii=False,
                        indent=2,
                    )
            elif export_type == 'txt':
                with open(path, 'w', encoding='utf-8') as handle:
                    handle.write('批量检测结果\n\n')
                    for index, item in enumerate(rows, 1):
                        handle.write(
                            f'[{index}] {item["url"]}\n'
                            f'风险：{item["risk_level"]} | 得分：{item["final_score"]:.3f} | 耗时：{item["elapsed"]}\n'
                            f'风险原因：{item.get("reason_summary", "-")}\n'
                            f'引擎：{", ".join(item["used_engines"]) or "-"}\n\n'
                        )
            else:
                with open(path, 'w', newline='', encoding='utf-8-sig') as handle:
                    writer = csv.writer(handle)
                    writer.writerow(['URL', '风险等级', '最终得', '耗时', '风险原因', '使用引擎'])
                    for item in rows:
                        writer.writerow([
                            item['url'],
                            item['risk_level'],
                            f'{item["final_score"]:.3f}',
                            item['elapsed'],
                            item.get('reason_summary', '-'),
                            ', '.join(item['used_engines']),
                        ])
            QMessageBox.information(self, '导出完成', f'批量检测结果已导出到：\n{path}')
        except OSError as exc:
            QMessageBox.warning(self, '导出失败', str(exc))

    def generate_batch_report(self):
        if not self._batch_results:
            QMessageBox.information(self, '暂无结果', '请先执行批量检测，再生成报告')
            return
        from report_generator import generate_html_report, save_report_to_file

        results = []
        for index in sorted(self._batch_results):
            item = self._batch_results[index]
            results.append({
                'url': item.get('url', ''),
                'result': item.get('result', '未知'),
                'risk_level': item.get('risk_level', '未知'),
                'final_score': item.get('final_score', 0.0),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'details': {**(item.get('detail', {}) or {}), 'reason_tags': item.get('reason_tags', [])},
                'used_engines': item.get('used_engines', []),
                'summary': item.get('reason_summary', ''),
            })

        default_name = f"检测报{datetime.now().strftime('%Y%m%d-%H%M%S')}.html"
        path, _ = QFileDialog.getSaveFileName(
            self,
            '生成检测报',
            os.path.join(os.path.expanduser('~'), default_name),
            'HTML文件 (*.html)',
        )
        if not path:
            return

        theme = 'dark' if hasattr(self, '_current_theme') and self._current_theme == 'dark' else 'light'
        html_content = generate_html_report(results, title='钓鱼网站检测报', include_charts=True, theme=theme)

        if save_report_to_file(html_content, path):
            QMessageBox.information(self, '报告已生成', f'检测报告已保存到：\n{path}\n\n可以用浏览器打开查看或打印为PDF')
        else:
            QMessageBox.warning(self, '生成失败', '无法保存报告文件')

    def start_batch_detection(self):
        text = self.batch_text.toPlainText().strip()
        if not text:
            QMessageBox.warning(self, '\u8f93\u5165\u9519\u8bef', '\u8bf7\u81f3\u5c11\u8f93\u5165\u4e00\u4e2a URL\u3002')
            return
        if not self.detector:
            self._pending_batch_detection = True
            self.batch_status.setText('引擎启动中，批量任务已排队，准备完成后会自动开始')
            return
        urls = self._parse_batch_urls(text)
        if not urls:
            QMessageBox.warning(self, '\u8f93\u5165\u9519\u8bef', '\u8bf7\u81f3\u5c11\u8f93\u5165\u4e00\u4e2a URL\u3002')
            return

        self._batch_results = {}
        self.batch_table.setRowCount(len(urls))
        for row, url in enumerate(urls):
            self.batch_table.setItem(row, 0, QTableWidgetItem(url))
            self.batch_table.setItem(row, 1, QTableWidgetItem('\u6392\u961f\u4e2d'))
            self.batch_table.setItem(row, 2, QTableWidgetItem('-'))
            self.batch_table.setItem(row, 3, QTableWidgetItem('-'))
            self.batch_table.setItem(row, 4, QTableWidgetItem('-'))
            self.batch_table.setItem(row, 5, QTableWidgetItem('\u7b49\u5f85\u5206\u6790'))

        self.batch_detect_btn.setEnabled(False)
        self.batch_pause_btn.setEnabled(True)
        self.batch_pause_btn.setText('暂停检')
        self.batch_export_btn.setEnabled(False)
        self.batch_report_btn.setEnabled(False)
        self.batch_cancel_btn.setEnabled(True)
        self.batch_detect_btn.setText('\u8fd0\u884c\u4e2d...')
        self.batch_progress.setValue(0)
        self.batch_progress.setFormat(f'0/{len(urls)}')
        self.batch_status.setText(f'\u6b63\u5728\u5904\u7406 {len(urls)} \u6761 URL')

        workers = 6
        self._register_worker_thread('batch_thread', BatchDetectionThread(self.detector, urls, self.username, self._single_options(), workers))
        self.batch_thread.row_ready.connect(self._update_batch_row)
        self.batch_thread.progress.connect(self._on_batch_progress)
        self.batch_thread.done.connect(self._on_batch_done)
        self.batch_thread.failed.connect(self._on_batch_failed)
        self.batch_thread.start()

    def toggle_pause_batch_detection(self):
        if self.batch_thread and self.batch_thread.isRunning():
            if getattr(self.batch_thread, '_paused', False):
                self.batch_thread.resume()
                self.batch_pause_btn.setText('暂停检')
                self.batch_status.setText('检测已恢复')
            else:
                self.batch_thread.pause()
                self.batch_pause_btn.setText('继续检')
                self.batch_status.setText('检测已暂停')

    def cancel_batch_detection(self):
        if self.batch_thread and self.batch_thread.isRunning():
            self.batch_thread.cancel()
            self.batch_cancel_btn.setEnabled(False)
            self.batch_pause_btn.setEnabled(False)
            self.batch_status.setText('\u6b63\u5728\u53d6\u6d88\u5f53\u524d\u6279\u91cf\u4efb\u52a1...')

    def _update_batch_row(self, row, result):
        detection_result = self._normalize_detection_result(result)
        risk = self._normalize_risk(result.get('risk_level', '\u672a\u77e5'))
        score = float(result.get('final_score', 0.0))
        elapsed = result.get('elapsed', 0)
        reason_tags = self._extract_reason_tags(result)
        summary = self._reason_summary_text(result)
        self._batch_results[row] = {
            'url': self.batch_table.item(row, 0).text() if self.batch_table.item(row, 0) else '',
            'result': detection_result,
            'risk_level': str(risk),
            'final_score': score,
            'elapsed': elapsed,
            'used_engines': list(result.get('used_engines', []) or []),
            'detail': result.get('details', {}),
            'reason_tags': reason_tags,
            'reason_summary': summary,
        }
        self.batch_table.setItem(row, 1, QTableWidgetItem(detection_result))
        self.batch_table.setItem(row, 2, QTableWidgetItem(str(risk)))
        self.batch_table.setItem(row, 3, QTableWidgetItem(f'{score:.3f}'))
        self.batch_table.setItem(row, 4, QTableWidgetItem(str(elapsed)))
        summary_item = QTableWidgetItem(summary)
        summary_item.setToolTip(' / '.join(reason_tags) if reason_tags else summary)
        self.batch_table.setItem(row, 5, summary_item)

    def _on_batch_progress(self, done, total):
        self.batch_progress.setValue(int((done / max(total, 1)) * 100))
        self.batch_progress.setFormat(f'{done}/{total}')
        self.batch_status.setText(f'\u8fdb\u884c\u4e2d {done}/{total}')

    def _on_batch_failed(self, message):
        self.batch_detect_btn.setEnabled(True)
        self.batch_pause_btn.setEnabled(False)
        self.batch_export_btn.setEnabled(bool(self._batch_results))
        self.batch_report_btn.setEnabled(bool(self._batch_results))
        self.batch_cancel_btn.setEnabled(False)
        self.batch_detect_btn.setText('\u6279\u91cf\u68c0\u6d4b')
        self.batch_status.setText('\u6279\u91cf\u4efb\u52a1\u5931\u8d25')
        QMessageBox.critical(self, '\u6279\u91cf\u68c0\u6d4b\u5931\u8d25', message)

    def _on_batch_done(self, count, cancelled):
        self.batch_detect_btn.setEnabled(True)
        self.batch_pause_btn.setEnabled(False)
        self.batch_export_btn.setEnabled(bool(self._batch_results))
        self.batch_report_btn.setEnabled(bool(self._batch_results))
        self.batch_cancel_btn.setEnabled(False)
        self.batch_detect_btn.setText('\u6279\u91cf\u68c0\u6d4b')
        total = self.batch_table.rowCount()
        self.batch_progress.setValue(int((count / max(total, 1)) * 100))
        self.batch_progress.setFormat(f'{count}/{total}')
        status_text = '\u5df2\u53d6\u6d88' if cancelled else '\u5df2\u5b8c\u6210'
        message_text = '\u4efb\u52a1\u5df2\u53d6\u6d88' if cancelled else '\u4efb\u52a1\u5df2\u5b8c\u6210'
        self.batch_status.setText(f"{status_text}\uff1a{count}/{total}")
        QMessageBox.information(self, '\u6279\u91cf\u4efb\u52a1\u5b8c\u6210', f"{message_text}\uff1a{count}/{total}")
        self.load_charts()

    def _animate_widget(self, widget, delay=0, duration=160, start=0.72):
        effect = widget.graphicsEffect()
        if not isinstance(effect, QGraphicsOpacityEffect):
            effect = QGraphicsOpacityEffect(widget)
            widget.setGraphicsEffect(effect)

        def run_animation():
            from qt_compat import QEasingCurve, QPropertyAnimation
            effect.setOpacity(start)
            qanim = QPropertyAnimation(effect, b'opacity', self)
            qanim.setDuration(duration)
            qanim.setStartValue(start)
            qanim.setEndValue(1.0)
            qanim.setEasingCurve(QEasingCurve.OutCubic)
            qanim.start()
            self._anims.append(qanim)
            def finish_animation(current=qanim, current_widget=widget, current_effect=effect):
                if current in self._anims:
                    self._anims.remove(current)
                try:
                    current_widget.setGraphicsEffect(None)
                except (RuntimeError, AttributeError):
                    return
                try:
                    current_effect.deleteLater()
                except (RuntimeError, AttributeError):
                    pass
            qanim.finished.connect(finish_animation)

        if delay > 0:
            QTimer.singleShot(delay, run_animation)
        else:
            run_animation()

    def _clear_result_header_effects(self):
        for widget in (
            getattr(self, 'result_label', None),
            getattr(self, 'verdict_label', None),
            getattr(self, 'time_label', None),
            getattr(self, 'engine_status_label', None),
        ):
            if widget is None:
                continue
            effect = widget.graphicsEffect()
            if isinstance(effect, QGraphicsOpacityEffect):
                try:
                    widget.setGraphicsEffect(None)
                except (RuntimeError, AttributeError):
                    continue
                try:
                    effect.deleteLater()
                except (RuntimeError, AttributeError):
                    pass

    def _animate_result(self):
        self._clear_result_header_effects()
        self.result_label.update()
        self.time_label.update()
        self.engine_status_label.update()

    def _set_detail_with_animation(self, lines):
        self._stop_detail_reveal()
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        text_main = '#eef8ff' if mode == 'dark' else tokens.get('text_main', '#17314d')
        safe_lines = []
        for line in list(lines or []):
            if line:
                safe_lines.append(self._soft_break_html(line))
            else:
                safe_lines.append('&nbsp;')
        self.detail_text.setHtml(
            "<html><body style=\"background:transparent;margin:0;padding:0;\">"
            "<div style=\"white-space:pre-wrap;word-wrap:break-word;background:transparent;"
            "font-family:'Microsoft YaHei UI','Microsoft YaHei','Segoe UI',sans-serif;"
            f"font-size:13px;line-height:1.58;color:{text_main};\">"
            + '<br>'.join(safe_lines)
            + "</div></body></html>"
        )
        self.detail_text.verticalScrollBar().setValue(0)

    def _reveal_next_detail_chunk(self):
        if self._detail_index >= len(self._detail_lines):
            self._detail_timer.stop()
            return
        chunk_size = 2 if len(self._detail_lines) <= 20 else 3
        chunk = self._detail_lines[self._detail_index:self._detail_index + chunk_size]
        cursor = self.detail_text.textCursor()
        cursor.movePosition(QTextCursor.End)
        has_content = bool(self.detail_text.toPlainText())
        for line in chunk:
            if has_content:
                cursor.insertBlock()
            cursor.insertText(line)
            has_content = True
        self.detail_text.setTextCursor(cursor)
        self.detail_text.ensureCursorVisible()
        self._detail_index += chunk_size
        if self._detail_index >= len(self._detail_lines):
            self._detail_timer.stop()

    def _stop_detail_reveal(self):
        if self._detail_timer.isActive():
            self._detail_timer.stop()
        self._detail_lines = []
        self._detail_index = 0

    def clear_input(self):
        self._stop_detail_reveal()
        self._clear_result_header_effects()
        self._cancel_screenshot_pipeline()
        self.url_input.clear()
        tokens = theme_palette()
        text_main = tokens.get('text_main', '#eaf4ff')
        text_muted = tokens.get('text_muted', '#88a5c7')
        self.result_label.setText('\u7b49\u5f85\u68c0\u6d4b')
        self.result_label.setStyleSheet(f'font-size:22px;font-weight:800;color:{text_main};')
        self.time_label.clear()
        self.time_label.setStyleSheet(f'color:{text_muted};font-size:12px;')
        self.engine_status_label.setText('引擎状态：等待结果')
        self.engine_status_label.setStyleSheet(f'color:{text_muted};font-size:11px;font-weight:700;')
        self.reason_tags_label.clear()
        self.reason_tags_label.hide()
        self.detail_text.clear()
        self._set_screenshot_placeholder('\u7b49\u5f85\u622a\u56fe', '\u68c0\u6d4b\u5b8c\u6210\u540e\u4f1a\u5728\u8fd9\u91cc\u663e\u793a\u7f51\u5740\u622a\u56fe\u3002')

    def _read_cfg(self):
        config = configparser.ConfigParser()
        if os.path.exists(CONFIG_FILE):
            try:
                config.read(CONFIG_FILE, encoding='utf-8')
            except UnicodeDecodeError:
                config.read(CONFIG_FILE, encoding='gbk')
        return config

    def _load_perf_mode(self):
        config = self._read_cfg()
        return config.getboolean('Settings', 'performance_mode', fallback=False)

    def _load_screenshot_diagnostics_enabled(self):
        config = self._read_cfg()
        return config.getboolean('Settings', 'show_screenshot_diagnostics', fallback=False)

    def reload_runtime_settings(self):
        self._screenshot_diagnostics_enabled = self._load_screenshot_diagnostics_enabled()
        self._apply_preview_header()

    def _normalize_detection_profile(self, profile):
        profile_value = str(profile or self.detection_profile or 'full').strip().lower()
        if profile_value not in {'quick', 'full', 'online', 'offline'}:
            profile_value = 'full'
        return profile_value

    def _profile_runtime(self, profile=None):
        profile_value = self._normalize_detection_profile(profile)
        profile_map = {
            'full': (
                'auto',
                'full',
                '全量模式',
                '全量模式（核心结果先返回，扩展结果后台补充）',
            ),
            'quick': (
                'auto',
                'quick',
                '快速模',
                '快速模式（只返回核心离线/在线结果，不等待扩展分析）',
            ),
            'online': (
                'online',
                'quick',
                '在线模式',
                '在线模式（只调用在线情报源，适合快速核验网站标题、IP 与外部信誉）',
            ),
            'offline': (
                'offline',
                'quick',
                '离线模式',
                '离线模式（只使用本地规则、关键词、相似度和白名单，速度最快且不依赖联网）',
            ),
        }
        return profile_map.get(profile_value, profile_map['full'])

    def _detection_profile_copy(self, profile=None):
        _, _, profile_label, profile_summary = self._profile_runtime(profile)
        return profile_label, profile_summary

    def _load_detection_profile(self):
        config = self._read_cfg()
        return self._normalize_detection_profile(
            config.get('Settings', 'detection_profile', fallback=self.detection_profile)
        )

    def _save_perf_mode(self, enabled):
        config = self._read_cfg()
        if 'Settings' not in config:
            config['Settings'] = {}
        config['Settings']['performance_mode'] = str(bool(enabled))
        with open(CONFIG_FILE, 'w', encoding='utf-8') as handle:
            config.write(handle)

    def _save_detection_profile(self, profile):
        config = self._read_cfg()
        if 'Settings' not in config:
            config['Settings'] = {}
        config['Settings']['detection_profile'] = self._normalize_detection_profile(profile)
        with open(CONFIG_FILE, 'w', encoding='utf-8') as handle:
            config.write(handle)

    def apply_detection_profile(self, profile, persist=True):
        profile = self._normalize_detection_profile(profile)
        self.detection_profile = profile
        _, analysis_profile, profile_label, profile_summary = self._profile_runtime(profile)
        if hasattr(self, 'profile_combo'):
            index = self.profile_combo.findData(profile)
            if index >= 0 and self.profile_combo.currentIndex() != index:
                self.profile_combo.blockSignals(True)
                self.profile_combo.setCurrentIndex(index)
                self.profile_combo.blockSignals(False)
        if hasattr(self, 'profile_badge'):
            self.profile_badge.setText(profile_label)
            self.profile_badge.setToolTip(profile_summary)
        if self.detector and hasattr(self.detector, 'set_detection_profile'):
            try:
                self.detector.set_detection_profile(analysis_profile)
            except Exception as exc:
                print(f'[WARN] set detection profile failed: {exc}')
        if persist:
            self._save_detection_profile(profile)
        if hasattr(self, 'batch_status'):
            self.batch_status.setText(f'检测模式：{profile_label}')

    def apply_performance_mode(self, enabled, persist=True):
        enabled = bool(enabled)
        self.performance_mode = enabled
        if self.detector and hasattr(self.detector, 'set_performance_mode'):
            try:
                self.detector.set_performance_mode(enabled)
            except Exception as exc:
                print(f'[WARN] set performance mode failed: {exc}')
        if persist:
            self._save_perf_mode(enabled)
        if hasattr(self, 'batch_status'):
            profile_label, _ = self._detection_profile_copy(self.detection_profile)
            suffix = '\uff08\u6027\u80fd\u4f18\u5148\uff09' if enabled else ''
            self.batch_status.setText(f'检测模式：{profile_label}{suffix}')

    def on_time_range_changed(self):
        custom = self.time_combo.currentText() == '\u81ea\u5b9a\u4e49'
        self.start_date.setVisible(custom)
        self.end_date.setVisible(custom)
        self.load_charts()

    def get_date_filter_condition(self):
        today = datetime.now().date()
        if self.time_combo.currentText() == '\u81ea\u5b9a\u4e49':
            start_date = self.start_date.date().toPyDate()
            end_date = self.end_date.date().toPyDate()
            return (end_date, start_date) if start_date > end_date else (start_date, end_date)
        mapping = {'\u6700\u8fd1\u4e00\u5e74': 365, '\u6700\u8fd1\u534a\u5e74': 180, '\u6700\u8fd1\u4e09\u4e2a\u6708': 90, '\u6700\u8fd130\u5929': 30, '\u6700\u8fd17\u5929': 7, '\u4eca\u5929': 0}
        days = mapping.get(self.time_combo.currentText(), 365)
        return today - timedelta(days=days), today

    def load_charts(self, preferred_screenshot=None, auto_select=True):
        self._charts_loaded_once = True
        start, end = self.get_date_filter_condition()
        start_dt = datetime.combine(start, datetime.min.time()).strftime('%Y-%m-%d %H:%M:%S')
        end_dt = datetime.combine(end + timedelta(days=1), datetime.min.time()).strftime('%Y-%m-%d %H:%M:%S')
        counts = {'高': 0, '中': 0, '低': 0, '正常': 0, '未知': 0}
        recent = []
        try:
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    'SELECT risk_level, COUNT(*) FROM detection_history WHERE username=? AND detection_time>=? AND detection_time<? GROUP BY risk_level',
                    (self.username, start_dt, end_dt),
                )
                for level, count in cursor.fetchall():
                    normalized = self._normalize_risk(level)
                    counts[normalized] = counts.get(normalized, 0) + int(count)
                cursor.execute(
                    'SELECT detection_time, url, risk_level, detail FROM detection_history '
                    'WHERE username=? AND detection_time>=? AND detection_time<? ORDER BY id DESC LIMIT 80',
                    (self.username, start_dt, end_dt),
                )
                recent = cursor.fetchall()
        except (sqlite3.Error, OSError) as exc:
            print(f'[WARN] stats load failed: {exc}')

        self.risk_counts_label.setText(
            f'高风险 {counts["高"]}  中风险 {counts["中"]}  低风险 {counts["低"]}  正常 {counts["正常"]}'
        )

        rows = []
        for detection_time, url, risk_level, detail in recent:
            screenshot_url = None
            try:
                detail_obj = json.loads(detail or '{}')
                screenshot_url = (
                    detail_obj.get('online', {}).get('screenshot')
                    or detail_obj.get('screenshot')
                )
            except (json.JSONDecodeError, ValueError):
                screenshot_url = None
            rows.append((str(detection_time), str(url), self._normalize_risk(risk_level), screenshot_url))

        self._syncing_recent = True
        self.recent_url_list.blockSignals(True)
        self.recent_url_list.clear()
        self.recent_url_list.clearSelection()
        self.recent_url_list.setCurrentRow(-1)

        preferred_row = None
        first_with_shot = None
        current_screenshot = preferred_screenshot or self._latest_screenshot_url
        for row, (detection_time, url, risk_level, screenshot_url) in enumerate(rows):
            list_item = QListWidgetItem(url)
            list_item.setToolTip(f'风险等级：{risk_level}\n检测时间：{detection_time}')
            list_item.setData(Qt.UserRole, screenshot_url)
            list_item.setData(Qt.UserRole + 1, url)
            list_item.setData(Qt.UserRole + 2, risk_level)
            list_item.setData(Qt.UserRole + 3, detection_time)
            self.recent_url_list.addItem(list_item)
            if screenshot_url and first_with_shot is None:
                first_with_shot = row
            if current_screenshot and screenshot_url == current_screenshot and preferred_row is None:
                preferred_row = row
        self._syncing_recent = False
        self.recent_url_list.blockSignals(False)
        if hasattr(self, 'recent_count_label'):
            self.recent_count_label.setText(f'{len(rows)} ')

        target_row = None
        if auto_select:
            target_row = preferred_row if preferred_row is not None else first_with_shot
        if target_row is not None and self.recent_url_list.count() > target_row:
            self._select_recent_row(target_row)
        elif not rows and not self._current_preview_payload:
            self._set_screenshot_placeholder('等待截图', '检测完成后会在这里显示网址截图')
        elif self._current_preview_payload and not auto_select:
            self._set_preview_header(
                self._current_preview_payload.get('title', '等待截图'),
                self._current_preview_payload.get('subtitle', ''),
            )

    def _normalize_risk(self, risk):
        text = str(risk or '').strip()
        key = text.lower()
        aliases = {
            '高': '高',
            '高风': '高',
            '高风险': '高',
            '高危': '高',
            'high': '高',
            '中': '中',
            '中风': '中',
            '中风险': '中',
            '中危': '中',
            'medium': '中',
            '低': '低',
            '低风': '低',
            '低风险': '低',
            'low': '低',
            '正常': '正常',
            '安全': '正常',
            'safe': '正常',
            'normal': '正常',
            '未知': '未知',
            '未识别': '未知',
            '?': '未知',
            '??': '未知',
            '未知': '正常',
        }
        if key in aliases:
            return aliases[key]
        if text in aliases:
            return aliases[text]
        return ''

    def cleanup(self):
        if hasattr(self, 'screenshot_view'):
            self.screenshot_view.cleanup()
        self._cancel_screenshot_pipeline()
        if self._local_screenshot_capture is not None:
            self._local_screenshot_capture.cleanup()
        if hasattr(self, '_detail_timer') and self._detail_timer.isActive():
            self._detail_timer.stop()
        self._stop_detail_reveal()
        for thread_name, thread in list(self._iter_worker_threads()):
            self._stop_worker_thread(thread, thread_name)
        self.single_thread = None
        self.batch_thread = None
        self.screenshot_thread = None
        self.supplement_thread = None
        self._active_worker_threads = []



# ============================================================
# 并行批量检测辅助函数（新增
# ============================================================

def parallel_batch_detect(urls, detector, max_workers=8):
    """
    并行批量检测URL列表
    使用线程池实现多任务并行处理
    
    参数:
        urls: URL列表
        detector: OfflineDetector实例
        max_workers: 最大并发线程数(默认8)
    
    返回:
        results: [(url, result), ...] 按原始顺序排
    """
    def detect_single(url):
        try:
            result = detector.detect(url)
            return (url, result, None)
        except Exception as e:
            return (url, None, str(e))
    
    results_map = {}
    completed_count = 0
    total = len(urls)
    
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_url = {executor.submit(detect_single, url): url for url in urls}
        
        for future in as_completed(future_to_url):
            url, result, error = future.result()
            results_map[url] = (result, error)
            completed_count += 1
            
            # 可以在这里更新进度条
            progress_pct = (completed_count / total) * 100
            if completed_count % 10 == 0 or completed_count == total:
                print(f'\r   进度: {completed_count}/{total} ({progress_pct:.1f}%)', end='', flush=True)
    
    print()  # 换行
    
    # 按原始顺序返回结
    ordered_results = []
    for url in urls:
        if url in results_map:
            result, error = results_map[url]
            ordered_results.append((url, result, error))
        else:
            ordered_results.append((url, None, '未检'))
    
    return ordered_results


def estimate_batch_time(url_count, avg_time_ms=90, workers=8):
    """
    估算批量检测耗时
    
    参数:
        url_count: URL数量
        avg_time_ms: 单个URL平均耗时(ms)
        workers: 并发线程
    
    返回:
        estimated_seconds: 预估总耗时(
    """
    serial_time = url_count * avg_time_ms / 1000
    parallel_time = serial_time / min(workers, url_count)
    return parallel_time

