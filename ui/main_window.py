"""主窗口与导航容器。

可以把这个文件理解成“应用骨架”：
- 左侧是导航栏和用户信息
- 右侧是标题区和页面切换区
- 后台线程负责先把检测器初始化好，再按需加载各个页面
"""

import sqlite3
import configparser
import os
import threading
import time

from qt_compat import QAbstractAnimation, QEvent, QEasingCurve, QParallelAnimationGroup, QPoint, QPropertyAnimation, QRect, QThread, QTimer, Qt, pyqtSignal, qInstallMessageHandler
from qt_compat import QPalette
from qt_compat import (
    QApplication,
    QDialog,
    QFrame,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QSizePolicy,
    QStackedWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from theme import _color_from_token, apply_glass_shadow, apply_theme, normalize_stylesheet, theme_palette, set_theme_state
from brand_sync_service import BrandSyncService
from performance_monitor import record_metric
from visual_effects import HoverLiftButton, VispyAmbientBackground
from i18n import register_locale_change_callback, tr, translate_widget_tree, unregister_locale_change_callback


class InitWorker(QThread):
    """后台初始化线程。

    主窗口创建时不直接同步加载 `HybridDetector`，而是放到线程里做。
    这样用户打开程序时不会因为模型/数据库初始化而把窗口卡死。
    """
    finished = pyqtSignal(object)
    error = pyqtSignal(str)

    def run(self):
        try:
            from hybrid_detector import HybridDetector
            self.finished.emit(HybridDetector(mode='auto'))
        except ImportError as exc:
            import traceback
            self.error.emit(f'初始化失败：{exc}\n{traceback.format_exc()}')


_QT_MESSAGE_FILTER_INSTALLED = False


def _install_qt_runtime_message_filter():
    global _QT_MESSAGE_FILTER_INSTALLED
    if _QT_MESSAGE_FILTER_INSTALLED:
        return
    silent_keywords = {
        'qtwebengine', 'chromium', 'disk_cache', 'shader_disk_cache', 'service_worker', 'indexed_db',
        'cache_storage', 'cookie', 'samesite', 'cross-site', 'quota', 'storage', 'database', 'cache',
        'temporary file', 'wm_activateapp', 'qwindowscontext::windowsproc',
        'release of profile requested but webenginepage still not deleted',
    }

    def message_handler(msg_type, context, message):
        lowered = (message or '').lower()
        if any(keyword in lowered for keyword in silent_keywords):
            return
        print(message)

    qInstallMessageHandler(message_handler)
    _QT_MESSAGE_FILTER_INSTALLED = True


class MainWindow(QMainWindow):
    """程序主工作区。

    这个类不直接负责“检测逻辑”本身，它更像是一个总控台：
    - 管理导航
    - 延迟创建各个页面
    - 在页面之间传递一些共享对象，比如检测器
    """
    def __init__(self, username, role, parent=None):
        super().__init__(parent)
        _install_qt_runtime_message_filter()
        self.username = username
        self.role = role
        self.detector = None
        self.home_page = None
        self.history_page = None
        self.config_page = None
        self.stats_page = None
        self.sandbox_page = None
        self.intelligence_page = None
        self.admin_page = None
        self.brand_sync_service = None
        self._brand_sync_status_text = '模板缓存尚未同步'
        self._brand_sync_time_text = '暂无'
        self._brand_sync_report_path = None
        self._brand_sync_report_count = 0
        self._anims = []
        self._page_instances = {}
        self._current_index = 0
        self._last_navigation_at = time.perf_counter()
        self._nav_indicator_group = None
        self._scheduled_timers = set()
        self._is_closing = False
        self._cleanup_done = False
        self._drag_pos = None
        self._drag_ratio_x = 0.5
        self._title_drag_active = False
        self._resize_margin = 10
        self._resize_edges = None
        self._resize_start_pos = None
        self._resize_start_geometry = None
        self._maximize_pending = os.environ.get('QT_QPA_PLATFORM', '').lower() not in {'offscreen', 'minimal'}
        self._pending_theme_commit = None
        self._last_applied_theme = None
        self._settings_menu = None
        self._shell_initialized = False
        self._detector_ready = False
        self._theme_refresh_generation = 0
        self.setWindowTitle('钓鱼链接检测系统')
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.Window)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setGeometry(100, 100, 1450, 900)
        self.setMinimumSize(1024, 720)
        self._build_ui()
        register_locale_change_callback(self._handle_locale_change)
        self.refresh_language()
        self._initialize_shell_pages()
        self._theme_commit_timer = QTimer(self)
        self._theme_commit_timer.setSingleShot(True)
        self._theme_commit_timer.timeout.connect(self._commit_queued_theme)
        app = QApplication.instance()
        if app is not None:
            try:
                app.aboutToQuit.connect(self.cleanup)
            except Exception:
                pass
        self.start_async_init()

    def _build_ui(self):
        """搭建主窗口静态结构。

        注意这里先只创建“框架”，不立即把所有页面都实例化。
        真正的页面对象会在 `_ensure_page_loaded()` 中按需创建，
        这样启动速度会更快，也能减少首次打开时的内存压力。
        """
        app = QApplication.instance()
        if app:
            apply_theme(app)

        central = QWidget(self)
        central.setMouseTracking(True)
        self.setCentralWidget(central)
        # Use the lightweight particle fallback in the main shell. It keeps the
        # animated background, but avoids WebEngine/OpenGL composition conflicts
        # that can make the sandbox browser render as a black surface.
        self.bg = VispyAmbientBackground(central, density=3, prefer_fallback=True)
        self.bg.setMouseTracking(True)
        self.bg.lower()

        root = QHBoxLayout(central)
        root.setContentsMargins(12, 12, 12, 12)
        root.setSpacing(0)

        self.sidebar = QFrame()
        self.sidebar.setObjectName('Sidebar')
        self.sidebar.setFixedWidth(270)
        self.sidebar.setStyleSheet('QFrame#Sidebar{background:rgba(4,15,30,209);border:none;border-top-left-radius:26px;border-bottom-left-radius:26px;}')
        apply_glass_shadow(self.sidebar, blur_radius=28, alpha=48, y_offset=8)
        side_layout = QVBoxLayout(self.sidebar)
        side_layout.setContentsMargins(18, 18, 18, 16)
        side_layout.setSpacing(12)

        traffic = QHBoxLayout()
        
        self.close_btn = HoverLiftButton('')
        self.close_btn.setFixedSize(14, 14)
        self.close_btn.setStyleSheet('background:#ff5f57;border-radius:7px;border:none;')
        self.close_btn.setToolTip('关闭')
        self.close_btn.clicked.connect(self.close)
        
        self.min_btn = HoverLiftButton('')
        self.min_btn.setFixedSize(14, 14)
        self.min_btn.setStyleSheet('background:#ffbd2f;border-radius:7px;border:none;')
        self.min_btn.setToolTip('最小化')
        self.min_btn.clicked.connect(self.showMinimized)
        
        self.max_btn = HoverLiftButton('')
        self.max_btn.setFixedSize(14, 14)
        self.max_btn.setStyleSheet('background:#28c840;border-radius:7px;border:none;')
        self.max_btn.setToolTip('最大化/还原')
        self.max_btn.clicked.connect(self._toggle_maximize)

        traffic.addWidget(self.close_btn)
        traffic.addWidget(self.min_btn)
        traffic.addWidget(self.max_btn)
        traffic.addStretch()
        side_layout.addLayout(traffic)

        self.logo_label = QLabel('钓鱼链接\n检测系统')
        self.logo_label.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.logo_label.setStyleSheet('color:#ecf8ff;font-size:22px;font-weight:800;')
        side_layout.addWidget(self.logo_label)
        self.pitch_label = QLabel('')
        self.pitch_label.setWordWrap(True)
        self.pitch_label.setStyleSheet('color:#7ea7c9;font-size:12px;')
        self.pitch_label.hide()
        side_layout.addWidget(self.pitch_label)

        self.nav_list = QListWidget()
        self.nav_list.setObjectName('NavList')
        self.nav_list.setStyleSheet('QListWidget#NavList{background:transparent;border:none;color:#8aa9cb;outline:none;}QListWidget#NavList::item{height:50px;margin:3px 6px;border-radius:14px;padding-left:16px;}QListWidget#NavList::item:selected{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 rgba(12,47,93,240),stop:1 rgba(12,47,93,180));border-left:4px solid #28c9ff;color:#f0f8ff;font-weight:800;}QListWidget#NavList::item:hover:!selected{background:rgba(10,35,67,158);border-left:3px solid rgba(40,201,255,80);}')
        self.nav_list.currentRowChanged.connect(self.switch_page)
        side_layout.addWidget(self.nav_list, 1)

        self.nav_indicator = QFrame(self.nav_list.viewport())
        self.nav_indicator.setStyleSheet('background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #1de1ff,stop:1 #2f7dff);border-radius:3px;')
        self.nav_indicator.setFixedWidth(6)
        self.nav_indicator.hide()
        self.nav_glow = QFrame(self.nav_list.viewport())
        self.nav_glow.setStyleSheet('background:rgba(38,181,255,56);border-radius:7px;')
        self.nav_glow.setFixedWidth(14)
        self.nav_glow_opacity = QGraphicsOpacityEffect(self.nav_glow)
        self.nav_glow.setGraphicsEffect(self.nav_glow_opacity)
        self.nav_glow.hide(); self.nav_glow.lower(); self.nav_indicator.raise_()
        self.nav_list.installEventFilter(self)
        self.nav_list.viewport().installEventFilter(self)
        self.nav_list.verticalScrollBar().valueChanged.connect(self._sync_nav_indicator)

        self.user_card = QFrame()
        self.user_card.setStyleSheet('QFrame{border:none;border-radius:18px;background:rgba(6,22,42,168);}')
        user_layout = QVBoxLayout(self.user_card)
        user_layout.setContentsMargins(12, 12, 12, 12)
        role_map = {'admin': '管理员', 'super_admin': '超级管理员', 'user': '普通用户'}
        self.user_name_label = QLabel(f'用户：{self.username}')
        self.user_role_label = QLabel(f'角色：{role_map.get(self.role, self.role)}')
        user_layout.addWidget(self.user_name_label)
        user_layout.addWidget(self.user_role_label)
        
        btn_layout = QHBoxLayout()
        self.settings_btn = HoverLiftButton('设置')
        self.settings_btn.setMinimumHeight(34)
        self.settings_btn.setToolTip('打开基础设置与系统菜单')
        self.settings_btn.clicked.connect(self.show_basic_settings)
        self.settings_btn.setContextMenuPolicy(Qt.CustomContextMenu)
        self.settings_btn.customContextMenuRequested.connect(lambda *_: self.show_settings_menu())
        
        self.theme_toggle_btn = HoverLiftButton('夜')
        self.theme_toggle_btn.setFixedSize(34, 34)
        self.theme_toggle_btn.setToolTip('切换日/夜风格')
        self.theme_toggle_btn.clicked.connect(self._toggle_day_night)
        self.theme_toggle_btn.hide()
        
        btn_layout.addWidget(self.settings_btn)
        btn_layout.addWidget(self.theme_toggle_btn)
        user_layout.addLayout(btn_layout)
        side_layout.addWidget(self.user_card)
        root.addWidget(self.sidebar)

        self.right_container = QFrame()
        self.right_container.setStyleSheet('QFrame{background:rgba(4,12,24,138);border-top-right-radius:26px;border-bottom-right-radius:26px;}')
        apply_glass_shadow(self.right_container, blur_radius=22, alpha=42, y_offset=8)
        right_layout = QVBoxLayout(self.right_container)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(0)

        self.header_frame = QFrame()
        self.header_frame.setMinimumHeight(68)
        self.header_frame.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Minimum)
        self.header_frame.setStyleSheet('QFrame{background:rgba(6,19,36,128);border:none;border-top-right-radius:26px;}')
        header_layout = QVBoxLayout(self.header_frame)
        header_layout.setContentsMargins(16, 10, 16, 8)
        header_layout.setSpacing(6)

        header_top = QHBoxLayout()
        header_top.setSpacing(12)

        title_layout = QVBoxLayout()
        title_layout.setSpacing(2)
        self.page_title = QLabel('正在加载...')
        self.page_title.setWordWrap(True)
        self.page_title.setStyleSheet('color:#ebf7ff;font-size:22px;font-weight:800;')
        title_layout.addWidget(self.page_title)

        self.breadcrumb_label = QLabel('')
        self.breadcrumb_label.setWordWrap(False)
        self.breadcrumb_label.setStyleSheet('color:#6a9cc8;font-size:12px;font-weight:600;')
        title_layout.addWidget(self.breadcrumb_label)
        header_top.addLayout(title_layout, 1)

        header_tools = QHBoxLayout()
        header_tools.setSpacing(8)

        self.feedback_btn = HoverLiftButton('💬')
        self.feedback_btn.setFixedSize(34, 32)
        self.feedback_btn.setToolTip('提交反馈 - 帮助我们改进系统')
        self.feedback_btn.clicked.connect(self._show_feedback_dialog)
        
        # 只有普通用户能看到反馈按钮，管理员和超级管理员不需要反馈功能
        if self.role != 'user':
            self.feedback_btn.hide()
        
        header_tools.addWidget(self.feedback_btn)

        self.notification_btn = HoverLiftButton('🔔')
        self.notification_btn.setFixedSize(34, 32)
        self.notification_btn.setToolTip('通知中心')
        self.notification_btn.clicked.connect(self._show_notifications)
        header_tools.addWidget(self.notification_btn)

        header_top.addLayout(header_tools)

        self.header_controls = QFrame()
        self.header_controls.setObjectName('HeaderControls')
        controls_layout = QHBoxLayout(self.header_controls)
        controls_layout.setContentsMargins(0, 0, 0, 0)
        controls_layout.setSpacing(8)

        self.header_min_btn = HoverLiftButton('—')
        self.header_min_btn.setFixedSize(40, 30)
        self.header_min_btn.setToolTip('最小化')
        self.header_min_btn.clicked.connect(self.showMinimized)
        controls_layout.addWidget(self.header_min_btn)

        self.header_max_btn = HoverLiftButton('□')
        self.header_max_btn.setFixedSize(40, 30)
        self.header_max_btn.setToolTip('最大化/还原')
        self.header_max_btn.clicked.connect(self._toggle_maximize)
        controls_layout.addWidget(self.header_max_btn)

        self.header_close_btn = HoverLiftButton('×')
        self.header_close_btn.setFixedSize(40, 30)
        self.header_close_btn.setToolTip('关闭')
        self.header_close_btn.clicked.connect(self.close)
        controls_layout.addWidget(self.header_close_btn)

        header_top.addWidget(self.header_controls, 0, Qt.AlignRight | Qt.AlignTop)
        header_layout.addLayout(header_top)
        right_layout.addWidget(self.header_frame)

        self.stack = QStackedWidget()
        self.stack.setStyleSheet('background: transparent;')
        right_layout.addWidget(self.stack, 1)
        root.addWidget(self.right_container, 1)
        self._window_event_targets = [central, self.bg, self.header_frame, self.page_title, self.breadcrumb_label, self.right_container]
        for widget in self._window_event_targets:
            try:
                widget.setMouseTracking(True)
                widget.installEventFilter(self)
            except Exception:
                continue
        self._sync_window_controls()
        self.refresh_theme_preview()

    def _toggle_day_night(self):
        from theme import current_theme_state
        current = current_theme_state()
        new_mode = 'light' if current.get('mode', 'dark') == 'dark' else 'dark'
        
        # 立即应用主题预览（快速响应 <50ms）
        self.preview_runtime_theme(new_mode, current.get('accent', 'cyan'))
        
        # 延迟合并应用完整主题，避免重复整页重绘
        self._pending_theme_commit = (new_mode, current.get('accent', 'cyan'))
        if hasattr(self, '_theme_commit_timer'):
            self._theme_commit_timer.start(1)
        
        # Save to config
        config = configparser.ConfigParser()
        config_file = os.path.join(os.path.dirname(__file__), 'config.ini')
        if os.path.exists(config_file):
            config.read(config_file)
        if 'Settings' not in config:
            config['Settings'] = {}
        config['Settings']['theme'] = new_mode
        config['Settings']['theme_mode'] = new_mode
        with open(config_file, 'w', encoding='utf-8') as f:
            config.write(f)

    def _commit_queued_theme(self):
        request = getattr(self, '_pending_theme_commit', None)
        if not request:
            return
        self._pending_theme_commit = None
        mode, accent = request
        if self._last_applied_theme == (mode, accent):
            return
        self._apply_theme_async(mode, accent)

    def _apply_theme_async(self, mode, accent):
        try:
            self.apply_runtime_theme(mode, accent)
            self._last_applied_theme = (mode, accent)
            self.update()
            print(f'[INFO] 主题已切换到: {mode}')
        except Exception as exc:
            print(f'[ERROR] 应用主题失败: {exc}')

    def _toggle_maximize(self):
        if self.isMaximized():
            self.showNormal()
        else:
            self.showMaximized()
        self._sync_window_controls()

    def _sync_window_controls(self):
        if hasattr(self, 'header_max_btn'):
            self.header_max_btn.setText('❐' if self.isMaximized() else '□')

    def resizeEvent(self, event):
        if hasattr(self, 'bg'):
            self.bg.setGeometry(self.centralWidget().rect())
        self._sync_window_controls()
        super().resizeEvent(event)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.WindowStateChange:
            self._sync_window_controls()

    def _is_in_resize_zone(self, global_pos):
        if self.isMaximized() or self.isFullScreen():
            return None
        pos = self.mapFromGlobal(global_pos)
        rect = self.rect()
        margin = max(6, int(self._resize_margin or 10))
        left = pos.x() <= margin
        right = pos.x() >= rect.width() - margin
        top = pos.y() <= margin
        bottom = pos.y() >= rect.height() - margin
        if top and left:
            return 'top_left'
        if top and right:
            return 'top_right'
        if bottom and left:
            return 'bottom_left'
        if bottom and right:
            return 'bottom_right'
        if left:
            return 'left'
        if right:
            return 'right'
        if top:
            return 'top'
        if bottom:
            return 'bottom'
        return None

    def _update_resize_cursor(self, global_pos):
        edge = self._is_in_resize_zone(global_pos)
        cursor_map = {
            'left': Qt.SizeHorCursor,
            'right': Qt.SizeHorCursor,
            'top': Qt.SizeVerCursor,
            'bottom': Qt.SizeVerCursor,
            'top_left': Qt.SizeFDiagCursor,
            'bottom_right': Qt.SizeFDiagCursor,
            'top_right': Qt.SizeBDiagCursor,
            'bottom_left': Qt.SizeBDiagCursor,
        }
        if edge:
            self.setCursor(cursor_map.get(edge, Qt.ArrowCursor))
        elif not self._title_drag_active and self._resize_edges is None:
            self.unsetCursor()
        return edge

    def _begin_resize(self, global_pos):
        edge = self._is_in_resize_zone(global_pos)
        if not edge:
            return False
        self._resize_edges = edge
        self._resize_start_pos = QPoint(global_pos)
        self._resize_start_geometry = QRect(self.geometry())
        self._title_drag_active = False
        return True

    def _perform_resize(self, global_pos):
        if not self._resize_edges or self._resize_start_geometry is None or self._resize_start_pos is None:
            return
        delta = global_pos - self._resize_start_pos
        rect = QRect(self._resize_start_geometry)
        min_width = max(640, self.minimumWidth())
        min_height = max(480, self.minimumHeight())

        if 'left' in self._resize_edges:
            new_left = min(rect.right() - min_width + 1, rect.left() + delta.x())
            rect.setLeft(new_left)
        if 'right' in self._resize_edges:
            rect.setRight(max(rect.left() + min_width - 1, rect.right() + delta.x()))
        if 'top' in self._resize_edges:
            new_top = min(rect.bottom() - min_height + 1, rect.top() + delta.y())
            rect.setTop(new_top)
        if 'bottom' in self._resize_edges:
            rect.setBottom(max(rect.top() + min_height - 1, rect.bottom() + delta.y()))
        self.setGeometry(rect)

    def _start_window_drag(self, global_pos, local_pos=None):
        self._title_drag_active = True
        self._resize_edges = None
        local_point = local_pos if isinstance(local_pos, QPoint) else self.mapFromGlobal(global_pos)
        self._drag_ratio_x = min(max(local_point.x() / max(1, self.width()), 0.15), 0.85)
        self._drag_pos = global_pos - self.frameGeometry().topLeft()

    def _perform_window_drag(self, global_pos):
        if not self._title_drag_active:
            return
        if self.isMaximized():
            ratio = min(max(float(getattr(self, '_drag_ratio_x', 0.5)), 0.15), 0.85)
            self.showNormal()
            self._sync_window_controls()
            new_x = int(global_pos.x() - self.width() * ratio)
            new_y = max(0, int(global_pos.y() - 18))
            self.move(new_x, new_y)
            self._drag_pos = global_pos - self.frameGeometry().topLeft()
        elif self._drag_pos is not None:
            self.move(global_pos - self._drag_pos)

    def _end_window_interaction(self):
        self._drag_pos = None
        self._title_drag_active = False
        self._resize_edges = None
        self._resize_start_pos = None
        self._resize_start_geometry = None
        self.unsetCursor()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            global_pos = event.globalPos()
            if self._begin_resize(global_pos):
                event.accept()
                return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        global_pos = event.globalPos()
        if self._resize_edges and event.buttons() & Qt.LeftButton:
            self._perform_resize(global_pos)
            event.accept()
            return
        self._update_resize_cursor(global_pos)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton and (self._resize_edges or self._title_drag_active):
            self._end_window_interaction()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def showEvent(self, event):
        super().showEvent(event)
        if getattr(self, '_maximize_pending', False):
            self._maximize_pending = False
            if not self.isMaximized():
                QTimer.singleShot(0, self.showMaximized)

    def preview_runtime_theme(self, mode=None, accent=None):
        set_theme_state(mode, accent)
        self.refresh_theme_preview(preview_only=True)

    def apply_runtime_theme(self, mode=None, accent=None):
        app = QApplication.instance()
        state = set_theme_state(mode, accent)
        if app is not None:
            tokens = theme_palette(state.get('mode'), state.get('accent'))
            palette = app.palette()
            palette.setColor(QPalette.Window, _color_from_token(tokens.get('window_bg'), '#07111f'))
            palette.setColor(QPalette.WindowText, _color_from_token(tokens.get('text_main'), '#eef8ff'))
            palette.setColor(QPalette.Base, _color_from_token(tokens.get('input_bg'), '#0a1626'))
            palette.setColor(QPalette.AlternateBase, _color_from_token(tokens.get('surface'), '#10263f'))
            palette.setColor(QPalette.Text, _color_from_token(tokens.get('text_main'), '#eef8ff'))
            palette.setColor(QPalette.Button, _color_from_token(tokens.get('panel_bg'), '#0b1d31'))
            palette.setColor(QPalette.ButtonText, _color_from_token(tokens.get('text_main'), '#eef8ff'))
            palette.setColor(QPalette.Highlight, _color_from_token(tokens.get('accent'), '#20d6b5'))
            palette.setColor(QPalette.HighlightedText, _color_from_token('#ffffff', '#ffffff'))
            app.setPalette(palette)
        self._last_applied_theme = (
            str(mode or state.get('mode', '')).lower(),
            str(accent or state.get('accent', '')).lower(),
        )
        self.refresh_theme_preview(preview_only=False)

    def refresh_theme_preview(self, preview_only=False):
        tokens = theme_palette()
        accent = tokens.get('accent', '#28c9ff')
        accent_soft = tokens.get('accent_soft', 'rgba(40, 201, 255, 0.72)')
        window_bg = tokens.get('window_bg', '#07111f')
        panel_bg = tokens.get('panel', 'rgba(5, 18, 35, 0.88)')
        surface = tokens.get('surface', 'rgba(9, 27, 48, 0.96)')
        text_main = tokens.get('text', '#eef8ff')
        text_dim = tokens.get('text_dim', '#9dbddd')
        nav_selected_bg = accent_soft
        nav_hover_bg = surface
        self.sidebar.setStyleSheet(
            f'background-color:{panel_bg};border:none;'
            'border-top-left-radius:26px;border-bottom-left-radius:26px;'
        )
        self.nav_list.setStyleSheet(
            f'QListWidget#NavList{{background:transparent;border:none;color:{text_dim};outline:none;}}'
            'QListWidget#NavList::item{height:50px;margin:3px 6px;border-radius:14px;padding-left:16px;}'
            f'QListWidget#NavList::item:selected{{background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {nav_selected_bg},stop:1 {nav_selected_bg});border-left:4px solid {accent};color:#ffffff;font-weight:800;}}'
            f'QListWidget#NavList::item:hover:!selected{{background:{nav_hover_bg};border-left:3px solid rgba(40,201,255,80);color:{text_main};}}'
        )
        self.nav_indicator.setStyleSheet(
            f'background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 {accent},stop:1 {accent_soft});border-radius:3px;'
        )
        glow_rgba = accent_soft if accent_soft.startswith('rgba') else 'rgba(38,181,255,56)'
        self.nav_glow.setStyleSheet(f'background:{glow_rgba};border-radius:7px;')
        self.user_card.setStyleSheet(
            f'border:none;border-radius:18px;background-color:{surface};'
        )
        self.right_container.setStyleSheet(
            f'background:{window_bg};border-top-right-radius:26px;border-bottom-right-radius:26px;'
        )
        self.header_frame.setStyleSheet(
            f'background-color:{panel_bg};border:none;border-top-right-radius:26px;'
        )
        self.logo_label.setStyleSheet(f'color:{text_main};font-size:22px;font-weight:800;')
        self.pitch_label.setStyleSheet(f'color:{text_dim};font-size:12px;')
        self.user_name_label.setStyleSheet(f'color:{text_main};font-size:13px;')
        self.user_role_label.setStyleSheet(f'color:{text_dim};font-size:12px;')
        self.page_title.setStyleSheet(f'color:{text_main};font-size:22px;font-weight:800;')
        if hasattr(self, 'breadcrumb_label'):
            self.breadcrumb_label.setStyleSheet(f'color:{text_dim};font-size:12px;font-weight:600;')
        if hasattr(self, 'global_search_input'):
            input_bg = tokens.get('input_bg', 'rgba(9, 22, 40, 0.92)')
            self.global_search_input.setStyleSheet(
                f'QLineEdit{{background:{input_bg};border:1px solid rgba(63,159,255,46);'
                f'border-radius:14px;padding:4px 12px;color:{text_main};font-size:12px;'
                'font-weight:600;}'
                f'QLineEdit:hover{{border-color:rgba(94,228,255,87);}}'
                f'QLineEdit:focus{{border-color:{accent};background:{input_bg};}}'
            )
        if hasattr(self, 'header_controls'):
            self.header_controls.setStyleSheet('background:transparent;border:none;')
            base_btn_style = 'background: transparent; border: none; color: transparent;'
            self.header_min_btn.setStyleSheet(base_btn_style)
            self.header_max_btn.setStyleSheet(base_btn_style)
            self.header_close_btn.setStyleSheet(base_btn_style)
            self.header_min_btn.update()
            self.header_max_btn.update()
            self.header_close_btn.update()
        self.settings_btn.update()
        if hasattr(self, 'theme_toggle_btn'):
            from theme import current_theme_state
            current_mode = current_theme_state().get('mode', 'dark')
            self.theme_toggle_btn.setText('日' if current_mode == 'dark' else '夜')
            self.theme_toggle_btn.setToolTip('切换日/夜风格')
            self.theme_toggle_btn.update()
        if preview_only:
            return
        visible_page = self._page_instances.get(self._current_index)
        if visible_page is not None:
            self._refresh_page_theme_safe(visible_page)
        top_level_targets = []
        app = QApplication.instance()
        if app is not None:
            for widget in app.topLevelWidgets():
                if widget is self or not widget.isVisible():
                    continue
                refresh = getattr(widget, 'refresh_theme_styles', None)
                if callable(refresh):
                    top_level_targets.append(widget)
        if top_level_targets:
            self._theme_refresh_generation += 1
            generation = self._theme_refresh_generation
            self._schedule_task(
                20,
                lambda widgets=tuple(top_level_targets), current=generation:
                    self._refresh_deferred_theme_targets((), widgets, current),
            )

    def _refresh_page_theme_safe(self, page):
        refresh = getattr(page, 'refresh_theme_styles', None)
        if callable(refresh):
            try:
                refresh()
            except Exception as exc:
                print(f'[WARN] refresh theme styles failed: {exc}')

    def _refresh_widget_theme_safe(self, widget):
        refresh = getattr(widget, 'refresh_theme_styles', None)
        if callable(refresh):
            try:
                refresh()
            except Exception as exc:
                print(f'[WARN] deferred theme refresh failed: {exc}')

    def _refresh_deferred_theme_targets(self, pages, widgets, generation=None):
        if generation is not None and generation != self._theme_refresh_generation:
            return
        if self._is_closing or self._cleanup_done:
            return
        targets = []
        targets.extend(('page', page) for page in pages if page is not None)
        targets.extend(('widget', widget) for widget in widgets if widget is not None)
        if not targets:
            return
        kind, target = targets[0]
        if kind == 'page':
            self._refresh_page_theme_safe(target)
        else:
            self._refresh_widget_theme_safe(target)
        remaining_pages = tuple(item for item_kind, item in targets[1:] if item_kind == 'page')
        remaining_widgets = tuple(item for item_kind, item in targets[1:] if item_kind == 'widget')
        if remaining_pages or remaining_widgets:
            self._schedule_task(
                55,
                lambda p=remaining_pages, w=remaining_widgets, current=generation:
                    self._refresh_deferred_theme_targets(p, w, current),
            )

    def _schedule_task(self, delay_ms, callback):
        timer = QTimer(self)
        timer.setSingleShot(True)
        self._scheduled_timers.add(timer)

        def _run():
            self._scheduled_timers.discard(timer)
            try:
                if self._is_closing or self._cleanup_done:
                    return
                callback()
            except Exception as exc:
                print(f'[WARN] scheduled task failed: {exc}')
            finally:
                try:
                    timer.deleteLater()
                except (RuntimeError, AttributeError):
                    pass

        timer.timeout.connect(_run)
        timer.start(max(0, int(delay_ms)))
        return timer

    def _cancel_scheduled_tasks(self):
        for timer in list(self._scheduled_timers):
            try:
                timer.stop()
                timer.deleteLater()
            except (RuntimeError, AttributeError):
                pass
        self._scheduled_timers.clear()

    def start_async_init(self):
        """启动后台初始化线程，避免主界面首帧卡顿。"""
        self.init_thread = InitWorker()
        self.init_thread.finished.connect(self.on_init_finished)
        self.init_thread.error.connect(self.on_init_error)
        self.init_thread.start()

    def _wait_for_thread_shutdown(self, thread, label):
        if thread is None:
            return True
        if thread.isRunning():
            thread.requestInterruption()
            thread.quit()
            remaining_ms = 6000
            while thread.isRunning() and remaining_ms > 0:
                wait_ms = min(250, remaining_ms)
                thread.wait(wait_ms)
                remaining_ms -= wait_ms
            if thread.isRunning():
                print(f'[WARN] thread still running during cleanup: {label} ({thread.__class__.__name__})')
                return False
        return True

    def _release_init_thread_later(self, thread, attempts=20):
        if thread is None:
            return
        if thread.isRunning():
            if attempts > 0:
                self._schedule_task(75, lambda current=thread, remaining=attempts - 1: self._release_init_thread_later(current, remaining))
                return
            print('[WARN] init thread still running after initialization callback')
            return
        if getattr(self, 'init_thread', None) is thread:
            self.init_thread = None
        try:
            thread.deleteLater()
        except (RuntimeError, AttributeError):
            pass

    def on_init_error(self, error_message):
        self._release_init_thread_later(self.init_thread)
        QMessageBox.critical(self, '初始化失败', error_message)
        self.close()

    def on_init_finished(self, detector):
        self._release_init_thread_later(self.init_thread)
        """后台初始化完成后，把检测器交给主窗口并继续补全页面。"""
        self.detector = detector
        try:
            self.complete_initialization()
            self._schedule_task(2500, self.init_system_tray)
        except Exception as exc:
            import traceback
            QMessageBox.critical(self, '界面创建失败', f'{exc}\n{traceback.format_exc()}')
            self.close()

    def _initialize_shell_pages(self):
        if self._shell_initialized:
            return
        self.nav_pages = self._build_nav_pages()
        self.nav_list.clear()
        for name, _, _ in self.nav_pages:
            self.nav_list.addItem(QListWidgetItem(name))
        self._page_instances = {index: None for _, index, _ in self.nav_pages}
        while self.stack.count():
            widget = self.stack.widget(0)
            self.stack.removeWidget(widget)
            try:
                widget.deleteLater()
            except Exception:
                pass
        for _ in self.nav_pages:
            placeholder = QWidget()
            placeholder.setStyleSheet('background: transparent;')
            self.stack.addWidget(placeholder)
        self._ensure_page_loaded(0)
        self.nav_list.setCurrentRow(0)
        self.stack.setCurrentIndex(0)
        self.page_title.setText(self.nav_pages[0][0])
        self._update_breadcrumb(0)
        self._animate_nav_indicator(0, immediate=True)
        self._current_index = 0
        self._register_shortcuts()
        self._shell_initialized = True

    def _attach_detector_to_pages(self):
        if self.home_page is not None:
            attach = getattr(self.home_page, 'set_detector', None)
            if callable(attach):
                attach(self.detector)
            else:
                self.home_page.detector = self.detector
        if self.sandbox_page is not None and hasattr(self.sandbox_page, 'set_detector'):
            self.sandbox_page.set_detector(self.detector)
        if getattr(self, 'quick_detect_window', None) is not None:
            try:
                self.quick_detect_window.set_detector(self.detector)
            except Exception as exc:
                print(f'[WARN] quick detect detector sync failed: {exc}')

    def _can_access_admin_console(self):
        return self.role in ('admin', 'super_admin')

    def _can_access_stats(self):
        return self.role in ('admin', 'super_admin')

    def _build_nav_pages(self, tr=None):
        if tr is None:
            pages = [
                ('检测首页', 0, '混合检测总览与快速操作'),
                ('历史记录', 1, '查看历史检测结果'),
                ('检测设置', 2, '调整检测引擎与运行参数'),
                ('安全沙箱', 4, '隔离浏览与安全访问'),
                ('关系图谱', 5, '查看关系图谱与风险关联'),
            ]
            if self._can_access_stats():
                pages.insert(3, ('数据统计', 3, '趋势分析与分数分布'))
        else:
            pages = [
                (tr('menu.home', '检测首页'), 0, tr('menu.home_desc', '混合检测总览与快速操作')),
                (tr('menu.history', '历史记录'), 1, tr('menu.history_desc', '查看历史检测结果')),
                (tr('menu.config', '检测设置'), 2, tr('menu.config_desc', '调整检测引擎与运行参数')),
                (tr('menu.sandbox', '安全沙箱'), 4, tr('menu.sandbox_desc', '隔离浏览与安全访问')),
                (tr('menu.intelligence', '关系图谱'), 5, tr('menu.intelligence_desc', '查看关系图谱与风险关联')),
            ]
            if self._can_access_stats():
                pages.insert(3, (tr('menu.stats', '数据统计'), 3, tr('menu.stats_desc', '趋势分析与分数分布')))
        if self._can_access_admin_console():
            pages.append(
                (
                    tr('menu.admin', '后台管理') if tr else '后台管理',
                    6,
                    tr('menu.admin_desc', '训练工作台、主动学习队列、用户管理与API密钥') if tr else '训练工作台、主动学习队列、用户管理与API密钥',
                )
            )
        return pages

    def _configure_config_page_visibility(self, page, user_only=False):
        if page is None or not hasattr(page, 'tab_widget'):
            return
        tab_bar = page.tab_widget.tabBar()
        if tab_bar is None or not hasattr(tab_bar, 'setTabVisible'):
            return
        user_index = next(
            (
                index
                for index in range(page.tab_widget.count())
                if page.tab_widget.tabText(index) == '用户管理'
            ),
            -1,
        )
        if user_index < 0:
            return
        if user_only:
            for index in range(page.tab_widget.count()):
                tab_bar.setTabVisible(index, index == user_index)
            page.tab_widget.setCurrentIndex(user_index)
            if hasattr(page, 'reset_default_btn'):
                page.reset_default_btn.hide()
        else:
            tab_bar.setTabVisible(user_index, False)
            if page.tab_widget.currentIndex() == user_index:
                page.tab_widget.setCurrentIndex(1 if page.tab_widget.count() > 1 else 0)

    def complete_initialization(self):
        """检测器准备好之后，补齐共享引擎并安排低优先级预热任务。"""
        self._initialize_shell_pages()
        self._detector_ready = True
        self._attach_detector_to_pages()
        self._sync_auxiliary_tools_from_config()
        self._schedule_task(6000, self._preload_dialog_modules)
        self._schedule_task(9000, self._prewarm_secondary_pages)
        self._schedule_task(22000, self._prewarm_offline_detector)
        self._schedule_task(9000, self._warm_basic_settings_dialog_if_idle)
        self._schedule_task(60000, self._start_brand_sync_service)

    def _preload_dialog_modules(self):
        if self._is_closing or self._cleanup_done:
            return
        for module_name in ('system_settings', 'change_password'):
            try:
                __import__(module_name)
            except Exception as exc:
                print(f'[WARN] preload dialog module {module_name} failed: {exc}')
        self._prepare_settings_menu()

    def _warm_basic_settings_dialog_if_idle(self):
        if self._is_closing or self._cleanup_done:
            return
        idle_for = time.perf_counter() - getattr(self, '_last_navigation_at', 0.0)
        if self._current_index != 0 or idle_for < 6.0:
            self._schedule_task(2600, self._warm_basic_settings_dialog_if_idle)
            return
        dialog = self._prepare_basic_settings_dialog(reload_settings=False, defer_load=True, immediate_prepare=False)
        if dialog is not None:
            self._schedule_task(0, lambda current=dialog: self._finalize_basic_settings_dialog(current, reload_settings=False))

    def _clear_basic_settings_dialog(self, *_):
        self._basic_settings_dialog = None

    def _on_basic_settings_finished(self, result):
        if result == QDialog.Accepted:
            self._sync_settings_from_config()

    def _finalize_basic_settings_dialog(self, dialog, reload_settings=False):
        if dialog is None:
            return
        try:
            dialog.parent()
        except RuntimeError:
            return
        prepare = getattr(dialog, 'prepare_for_show', None)
        if callable(prepare):
            prepare(force_reload=reload_settings)
        else:
            reload_fn = getattr(dialog, '_load_settings', None)
            if callable(reload_fn):
                reload_fn()
            apply_styles = getattr(dialog, '_apply_styles', None)
            if callable(apply_styles):
                apply_styles()

    def _prepare_basic_settings_dialog(self, reload_settings=False, defer_load=False, immediate_prepare=True):
        if self._is_closing or self._cleanup_done:
            return None
        from system_settings import BasicSettingsDialog
        dialog = getattr(self, '_basic_settings_dialog', None)
        try:
            if dialog is not None:
                dialog.parent()
        except RuntimeError:
            dialog = None
        if dialog is None:
            dialog = BasicSettingsDialog(self, defer_load=defer_load)
            dialog.setModal(True)
            dialog.finished.connect(self._on_basic_settings_finished)
            dialog.destroyed.connect(self._clear_basic_settings_dialog)
            self._basic_settings_dialog = dialog
        if immediate_prepare:
            self._finalize_basic_settings_dialog(dialog, reload_settings=reload_settings)
        return dialog

    def _prepare_settings_menu(self):
        menu = getattr(self, '_settings_menu', None)
        try:
            if menu is not None:
                menu.parent()
        except RuntimeError:
            menu = None
        if menu is not None:
            return menu
        menu = QMenu(self)
        basic_settings_action = menu.addAction('基础设置')
        basic_settings_action.triggered.connect(self.show_basic_settings)
        menu.addSeparator()
        about_action = menu.addAction('关于系统')
        about_action.triggered.connect(self.show_about)
        menu.addSeparator()
        change_password_action = menu.addAction('修改密码')
        change_password_action.triggered.connect(self.change_password)
        switch_account_action = menu.addAction('切换账号')
        switch_account_action.triggered.connect(self.switch_account)
        menu.addSeparator()
        exit_action = menu.addAction('退出系统')
        exit_action.triggered.connect(QApplication.instance().quit)
        self._settings_menu = menu
        return menu

    def _register_shortcuts(self):
        """注册全局快捷键。"""
        from shortcut_manager import get_shortcut_manager
        manager = get_shortcut_manager()
        manager.set_parent_widget(self)

        manager.register_callback('detect', self._shortcut_detect)
        manager.register_callback('clear', self._shortcut_clear)
        manager.register_callback('paste', self._shortcut_paste)
        manager.register_callback('copy_result', self._shortcut_copy_result)
        manager.register_callback('export', self._shortcut_export)
        manager.register_callback('report', self._shortcut_report)
        manager.register_callback('settings', lambda: self._shortcut_open_page(2))
        manager.register_callback('history', lambda: self._shortcut_open_page(1))
        manager.register_callback('stats', lambda: self._shortcut_open_page(3))
        manager.register_callback('batch_detect', self._shortcut_batch_detect)
        manager.register_callback('quick_detect', self._shortcut_quick_detect)
        manager.register_callback('toggle_monitor', self._shortcut_toggle_monitor)
        manager.register_callback('fullscreen', self._shortcut_fullscreen)
        manager.register_callback('global_search', self._shortcut_global_search)

        manager.register_all_qt_shortcuts()

    def _shortcut_open_page(self, index):
        if hasattr(self, 'nav_list') and self.nav_list.currentRow() != index:
            self.nav_list.setCurrentRow(index)
        else:
            self.switch_page(index)

    def _shortcut_home_page(self, tab_index=None):
        self._shortcut_open_page(0)
        page = getattr(self, 'home_page', None)
        if page is not None and tab_index is not None and hasattr(page, 'tabs'):
            page.tabs.setCurrentIndex(int(tab_index))
        return page

    @staticmethod
    def _clipboard_instance():
        app = QApplication.instance()
        return app.clipboard() if app is not None else None

    def _shortcut_detect(self):
        """快捷键：开始检测。"""
        home_page = self._shortcut_home_page(tab_index=0)
        if home_page and hasattr(home_page, 'start_detection'):
            home_page.start_detection()

    def _shortcut_clear(self):
        """快捷键：清空输入。"""
        home_page = self._shortcut_home_page()
        if home_page is None:
            return
        if hasattr(home_page, 'tabs') and home_page.tabs.currentIndex() == 1 and hasattr(home_page, 'batch_text'):
            home_page.batch_text.clear()
            if hasattr(home_page, 'batch_status'):
                home_page.batch_status.setText('未开始')
            if hasattr(home_page, 'batch_progress'):
                home_page.batch_progress.setValue(0)
                home_page.batch_progress.setFormat('准备就绪')
            return
        if hasattr(home_page, 'clear_input'):
            home_page.clear_input()

    def _shortcut_paste(self):
        clipboard = self._clipboard_instance()
        if clipboard is None:
            return
        text = str(clipboard.text() or '').strip()
        if not text:
            return
        home_page = self._shortcut_home_page()
        if home_page is None:
            return
        if hasattr(home_page, 'tabs') and home_page.tabs.currentIndex() == 1 and hasattr(home_page, 'batch_text'):
            current_text = str(home_page.batch_text.toPlainText() or '').strip()
            merged = '\n'.join(part for part in (current_text, text) if part)
            home_page.batch_text.setPlainText(merged)
            home_page.batch_text.setFocus()
            return
        if hasattr(home_page, 'tabs'):
            home_page.tabs.setCurrentIndex(0)
        if hasattr(home_page, 'url_input'):
            home_page.url_input.setText(text)
            home_page.url_input.setFocus()
            home_page.url_input.selectAll()

    def _shortcut_copy_result(self):
        home_page = self._shortcut_home_page(tab_index=0)
        if home_page is None:
            return
        clipboard = self._clipboard_instance()
        if clipboard is None:
            return
        result = getattr(home_page, '_last_detection_result', None) or {}
        parts = []
        url_text = str(result.get('url') or getattr(getattr(home_page, 'url_input', None), 'text', lambda: '')() or '').strip()
        if url_text:
            parts.append(f'URL: {url_text}')
        if result:
            parts.append(f'风险等级: {result.get("risk_level", "未知")}')
            parts.append(f'综合得分: {float(result.get("final_score", 0.0) or 0.0):.3f}')
            parts.append(f'检测耗时: {result.get("elapsed", 0)}s')
        detail_widget = getattr(home_page, 'detail_text', None)
        detail_text = detail_widget.toPlainText().strip() if detail_widget is not None else ''
        if detail_text:
            parts.append(detail_text)
        summary = '\n'.join(part for part in parts if part).strip()
        if summary:
            clipboard.setText(summary)

    def _shortcut_export(self):
        current_index = getattr(self, '_current_index', 0)
        if current_index == 1 and self.history_page and hasattr(self.history_page, 'export_all'):
            self.history_page.export_all()
            return
        if current_index == 3 and self.stats_page and hasattr(self.stats_page, 'export_filtered_details'):
            self.stats_page.export_filtered_details()
            return
        home_page = self._shortcut_home_page(tab_index=1)
        if home_page and hasattr(home_page, 'export_batch_results'):
            home_page.export_batch_results()

    def _shortcut_report(self):
        home_page = self._shortcut_home_page(tab_index=1)
        if home_page and hasattr(home_page, 'generate_batch_report'):
            home_page.generate_batch_report()

    def _shortcut_batch_detect(self):
        home_page = self._shortcut_home_page(tab_index=1)
        if home_page and hasattr(home_page, 'start_batch_detection'):
            home_page.start_batch_detection()

    def _shortcut_quick_detect(self):
        self.show_quick_detect_window(activate=True)

    def _shortcut_toggle_monitor(self):
        enabled = getattr(self, 'clipboard_monitor', None) is not None
        if enabled:
            self.disable_clipboard_monitor()
        else:
            self.init_clipboard_monitor()
        config_page = getattr(self, 'config_page', None)
        checkbox = getattr(config_page, 'clipboard_monitor_check', None)
        if checkbox is not None:
            checkbox.blockSignals(True)
            checkbox.setChecked(not enabled)
            checkbox.blockSignals(False)
            feedback = getattr(config_page, 'save_feedback_label', None)
            if feedback is not None:
                feedback.setText("已立即生效。点击“保存设置”后，下次启动也会保持当前状态。")

    def _shortcut_fullscreen(self):
        """快捷键：全屏模式。"""
        if self.isFullScreen():
            self.showNormal()
        else:
            self.showFullScreen()

    def _shortcut_global_search(self):
        """快捷键：全局搜索 (Ctrl+K)。"""
        if hasattr(self, 'global_search_input'):
            self._toggle_global_search()

    def refresh_language(self):
        """Refresh UI language."""
        app_title = tr('app.title', '钓鱼链接检测系统')
        self.setWindowTitle(app_title)
        if hasattr(self, 'logo_label'):
            self.logo_label.setText(app_title.replace('系统', '\n系统'))
        role_map = {
            'admin': tr('role.admin', '管理员'),
            'super_admin': tr('role.super_admin', '超级管理员'),
            'user': tr('role.user', '普通用户'),
        }
        if hasattr(self, 'user_name_label'):
            self.user_name_label.setText(f"{tr('label.user_label', '用户：')}{self.username}")
        if hasattr(self, 'user_role_label'):
            self.user_role_label.setText(f"{tr('label.role_label', '角色：')}{role_map.get(self.role, self.role)}")
        if hasattr(self, 'settings_btn'):
            self.settings_btn.setText(tr('button.settings', '设置'))
        if hasattr(self, 'theme_toggle_btn'):
            self.theme_toggle_btn.setToolTip(tr('settings.theme_toggle', '切换日/夜风格'))
        if hasattr(self, 'close_btn'):
            self.close_btn.setToolTip(tr('window.close', '关闭'))
        if hasattr(self, 'min_btn'):
            self.min_btn.setToolTip(tr('window.minimize', '最小化'))
        if hasattr(self, 'max_btn'):
            self.max_btn.setToolTip(tr('window.maximize_restore', '最大化/还原'))

        self.nav_pages = self._build_nav_pages(tr)
        current_row = self.nav_list.currentRow()
        self.nav_list.clear()
        for name, _, _ in self.nav_pages:
            self.nav_list.addItem(QListWidgetItem(name))
        if current_row < 0 and self.nav_pages:
            current_row = 0
        if 0 <= current_row < len(self.nav_pages):
            self.nav_list.setCurrentRow(current_row)
            self.page_title.setText(self.nav_pages[current_row][0])
            self._update_breadcrumb(current_row)

        if self.home_page and hasattr(self.home_page, 'refresh_language'):
            self.home_page.refresh_language()
        if self.history_page and hasattr(self.history_page, 'refresh_language'):
            self.history_page.refresh_language()
        if self.config_page and hasattr(self.config_page, 'refresh_language'):
            self.config_page.refresh_language()
        if self.stats_page and hasattr(self.stats_page, 'refresh_language'):
            self.stats_page.refresh_language()
        if self.sandbox_page and hasattr(self.sandbox_page, 'refresh_language'):
            self.sandbox_page.refresh_language()
        if self.intelligence_page and hasattr(self.intelligence_page, 'refresh_language'):
            self.intelligence_page.refresh_language()
        if self.admin_page and hasattr(self.admin_page, 'refresh_language'):
            self.admin_page.refresh_language()
        dialog = getattr(self, '_basic_settings_dialog', None)
        if dialog is not None:
            refresh = getattr(dialog, 'refresh_language', None)
            if callable(refresh):
                refresh()
        translate_widget_tree(self)

    def _handle_locale_change(self, _locale):
        self.refresh_language()

    def _start_brand_sync_service(self):
        if self._is_closing or self._cleanup_done:
            return
        if self.brand_sync_service is not None:
            return
        interval_seconds = 86400
        self.brand_sync_service = BrandSyncService(self, interval_seconds=interval_seconds)
        self.brand_sync_service.syncStarted.connect(self._on_brand_sync_started)
        self.brand_sync_service.syncFinished.connect(self._on_brand_sync_finished)
        self.brand_sync_service.syncFailed.connect(self._on_brand_sync_failed)
        self.brand_sync_service.start(run_immediately=False)

    def _on_brand_sync_started(self):
        self._brand_sync_status_text = '正在同步品牌模板，请稍候'
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_status'):
            self.intelligence_page.set_template_sync_status(self._brand_sync_status_text)
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_busy'):
            self.intelligence_page.set_template_sync_busy(True)

    def _on_brand_sync_finished(self, report_path, count):
        print(f'[INFO] brand sync finished: {count} brands -> {report_path}')
        self._brand_sync_status_text = f'已同步 {count} 个品牌模板，报告：{report_path}'
        self._brand_sync_time_text = time.strftime('%Y-%m-%d %H:%M:%S')
        self._brand_sync_report_path = report_path
        self._brand_sync_report_count = count
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_status'):
            self.intelligence_page.set_template_sync_status(self._brand_sync_status_text)
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_time'):
            self.intelligence_page.set_template_sync_time(self._brand_sync_time_text)
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_report'):
            self.intelligence_page.set_template_sync_report(report_path, count)
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_busy'):
            self.intelligence_page.set_template_sync_busy(False)
        if self.intelligence_page and hasattr(self.intelligence_page, 'load_template_table'):
            try:
                self.intelligence_page.load_template_table()
            except Exception as exc:
                print(f'[WARN] refresh intelligence templates failed: {exc}')

    def _on_brand_sync_failed(self, message):
        print(f'[WARN] brand sync failed: {message}')
        self._brand_sync_status_text = f'同步失败：{message}'
        self._brand_sync_report_path = None
        self._brand_sync_report_count = 0
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_status'):
            self.intelligence_page.set_template_sync_status(self._brand_sync_status_text)
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_time'):
            self.intelligence_page.set_template_sync_time(self._brand_sync_time_text)
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_report'):
            self.intelligence_page.set_template_sync_report(None, 0)
        if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_busy'):
            self.intelligence_page.set_template_sync_busy(False)

    def trigger_brand_sync(self, manual=False):
        if self._is_closing or self._cleanup_done:
            return
        if self.brand_sync_service is None:
            self._start_brand_sync_service()
        if self.brand_sync_service is None:
            return
        if hasattr(self.brand_sync_service, 'is_running') and self.brand_sync_service.is_running():
            return
        if manual:
            self._brand_sync_status_text = '正在执行手动同步'
            if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_status'):
                self.intelligence_page.set_template_sync_status(self._brand_sync_status_text)
            if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_time'):
                self.intelligence_page.set_template_sync_time(self._brand_sync_time_text)
            if self.intelligence_page and hasattr(self.intelligence_page, 'set_template_sync_busy'):
                self.intelligence_page.set_template_sync_busy(True)
        self.brand_sync_service.trigger_sync()

    def _prewarm_secondary_pages(self):
        """在首屏稳定显示后，后台顺序预热其他页面，减少第一次点击时的卡顿。"""
        if self._is_closing or self._cleanup_done:
            return
            
        self._prewarm_queue = [2, 1, 3, 5, 4]
        if self._can_access_admin_console():
            self._prewarm_queue.append(6)
            
        self._process_next_prewarm()

    def _process_next_prewarm(self):
        if getattr(self, '_is_closing', False) or not hasattr(self, '_prewarm_queue'):
            return
        if not self._prewarm_queue:
            return
            
        idle_for = time.perf_counter() - getattr(self, '_last_navigation_at', 0.0)
        if (
            self._current_index != 0
            or self.stack.currentIndex() != 0
            or idle_for < 6.0
            or self._pending_theme_commit is not None
        ):
            self._schedule_task(2600, self._process_next_prewarm)
            return
            
        index = self._prewarm_queue.pop(0)
        self._warm_page(index)
        
        # 安排下一个预热
        if self._prewarm_queue:
            self._schedule_task(1800, self._process_next_prewarm)

    def _prewarm_offline_detector(self):
        if self._is_closing or self._cleanup_done:
            return
        if not self.detector:
            return
        threading.Thread(target=self._warm_offline_detector, daemon=True).start()

    def _warm_offline_detector(self):
        try:
            offline = getattr(self.detector, 'offline', None)
            preload = getattr(offline, 'preload_features', None)
            if callable(preload):
                preload()
        except Exception as exc:
            print(f'[WARN] warm offline detector failed: {exc}')

    def _warm_page(self, index):
        if getattr(self, '_is_closing', False):
            return
        if self._current_index != 0 or self.stack.currentIndex() != 0:
            return
        page = self._ensure_page_loaded(index)
        if page is None:
            return
        warm_up = getattr(page, 'warm_up', None)
        if callable(warm_up):
            try:
                warm_up()
            except Exception as exc:
                print(f'[WARN] warm page {index} failed: {exc}')
        try:
            page.resize(self.stack.size())
            if page.layout() is not None:
                page.layout().activate()
            page.updateGeometry()
            page.update()
        except Exception as exc:
            print(f'[WARN] prime page surface {index} failed: {exc}')

    def _prewarm_extended_detectors(self):
        return

    def _warm_detector_modules(self):
        warm_targets = ('online', 'ai', 'multimodal', 'behavior', 'adaptive', 'graph')
        for engine_name in warm_targets:
            try:
                ensure = getattr(type(self.detector), '_ensure_extended_engine', None)
                if callable(ensure):
                    ensure(engine_name)
            except Exception as exc:
                print(f'[WARN] warm detector engine {engine_name} failed: {exc}')

    def _ensure_page_loaded(self, index):
        """按需创建页面实例。

        这是主窗口里很关键的一层"懒加载"：
        - 第一次切到某页时才创建该页
        - 后续再次切换时直接复用，不重复初始化
        """
        if index < 0 or index >= len(self.nav_pages):
            return None
        
        actual_page_id = self.nav_pages[index][1]
        
        page = self._page_instances.get(index)
        if page is not None:
            return page
        if actual_page_id == 0:
            from home_page import HomePage

            page = HomePage(self, detector=self.detector if self._detector_ready else None); self.home_page = page
        elif actual_page_id == 1:
            from history_page import HistoryPage
            page = HistoryPage(self.username, self.role, self); page.detection_requested.connect(self.on_detection_requested); self.history_page = page
        elif actual_page_id == 2:
            from config_page import ConfigPage
            page = ConfigPage(self.role, self); page.config_changed.connect(self.on_config_changed); self.config_page = page
            if self._can_access_admin_console():
                self._configure_config_page_visibility(page, user_only=False)
        elif actual_page_id == 3:
            from stats_page import StatsPage
            page = StatsPage(self.username, self.role, self); self.stats_page = page
        elif actual_page_id == 4:
            from sandbox_page import SandboxPage
            page = SandboxPage(self, detector=self.detector if self._detector_ready else None); self.sandbox_page = page
        elif actual_page_id == 5:
            from intelligence_page import IntelligencePage
            page = IntelligencePage(self.username, self.role, self, visible_sections=('graph',), default_section='graph'); self.intelligence_page = page
            if hasattr(page, 'set_template_sync_status'):
                page.set_template_sync_status(self._brand_sync_status_text)
            if hasattr(page, 'set_template_sync_time'):
                page.set_template_sync_time(self._brand_sync_time_text)
            if hasattr(page, 'set_template_sync_report'):
                page.set_template_sync_report(self._brand_sync_report_path, self._brand_sync_report_count)
            if hasattr(page, 'set_template_sync_busy') and self.brand_sync_service is not None:
                page.set_template_sync_busy(self.brand_sync_service.is_running())
        elif actual_page_id == 6 and self._can_access_admin_console():
            from admin_page import AdminPage
            page = AdminPage(self.username, self.role, self); self.admin_page = page
        else:
            return None
        old_widget = self.stack.widget(index)
        if old_widget is not None:
            self.stack.removeWidget(old_widget); old_widget.deleteLater()
        self.stack.insertWidget(index, page)
        self._page_instances[index] = page
        return page

    def switch_page(self, index):
        if not hasattr(self, 'nav_pages') or index < 0 or index >= len(self.nav_pages):
            return
        if index == self._current_index and self._page_instances.get(index) is not None and self.stack.currentIndex() == index:
            return
        started_at = time.perf_counter()
        self._last_navigation_at = started_at
        current_page = self._ensure_page_loaded(index)
        if current_page is not None:
            self._refresh_page_theme_safe(current_page)
        self.stack.setCurrentIndex(index)
        self.page_title.setText(self.nav_pages[index][0])
        self._update_breadcrumb(index)
        self._animate_nav_indicator(index)
        self._current_index = index
        record_metric('page_switch', self.nav_pages[index][0], time.perf_counter() - started_at)

    def _update_breadcrumb(self, index):
        if not hasattr(self, 'breadcrumb_label') or not hasattr(self, 'nav_pages'):
            return
        if index < 0 or index >= len(self.nav_pages):
            self.breadcrumb_label.setText('')
            return
        crumbs = ['首页']
        if index > 0:
            crumbs.append(self.nav_pages[index][0])
        breadcrumb_text = '  ›  '.join(crumbs)
        self.breadcrumb_label.setText(breadcrumb_text)

    def _toggle_global_search(self):
        if self.global_search_input.isVisible():
            self.global_search_input.hide()
            self.search_toggle_btn.setStyleSheet('')
        else:
            self.global_search_input.show()
            self.global_search_input.setFocus()
            self.global_search_input.selectAll()

    def _on_global_search(self):
        query = self.global_search_input.text().strip()
        if not query:
            return
        self._perform_global_search(query)
        self.global_search_input.clear()
        self.global_search_input.hide()

    def _perform_global_search(self, query):
        query_lower = query.lower()
        for idx, (name, _, desc) in enumerate(self.nav_pages):
            if query_lower in name.lower() or query_lower in desc.lower():
                self.nav_list.setCurrentRow(idx)
                return
        if hasattr(self, 'home_page') and self.home_page is not None:
            self.nav_list.setCurrentRow(0)
            if hasattr(self.home_page, 'url_input'):
                self.home_page.url_input.setText(query)
                self.home_page.url_input.setFocus()

    def _show_feedback_dialog(self):
        from feedback_system import open_feedback_dialog
        open_feedback_dialog(parent=self, username=self.username)

    def _show_notifications(self):
        from qt_compat import QMessageBox
        from notification_manager import get_notification_manager

        details = []

        sync_status = str(getattr(self, '_brand_sync_status_text', '') or '').strip()
        sync_time = str(getattr(self, '_brand_sync_time_text', '') or '').strip()
        if sync_status:
            details.append(f'模板缓存：{sync_status}')
        if sync_time:
            details.append(f'最近模板同步：{sync_time}')

        training_page = None
        if getattr(self, 'admin_page', None) is not None:
            training_page = getattr(self.admin_page, 'training_console', None)
        if training_page is None:
            training_page = getattr(self, 'intelligence_page', None)
        if training_page is not None:
            training_status = getattr(training_page, 'training_status_label', None)
            training_progress = getattr(training_page, 'training_progress', None)
            dataset_status = getattr(training_page, 'dataset_status_label', None)
            dataset_progress = getattr(training_page, 'dataset_progress', None)
            if training_status is not None:
                progress_text = training_progress.format() if training_progress is not None else '等待开始'
                details.append(f'训练工作台：{training_status.text()} | 进度 {progress_text}')
            if dataset_status is not None:
                progress_text = dataset_progress.format() if dataset_progress is not None else '等待开始'
                details.append(f'数据准备：{dataset_status.text()} | 进度 {progress_text}')

        if getattr(self, 'home_page', None) is not None:
            batch_status = getattr(self.home_page, 'batch_status', None)
            batch_progress = getattr(self.home_page, 'batch_progress', None)
            if batch_status is not None:
                progress_text = batch_progress.format() if batch_progress is not None else '未开始'
                details.append(f'批量检测：{batch_status.text()} | 进度 {progress_text}')

        recent_notifications = get_notification_manager().get_recent_notifications(limit=6)
        if recent_notifications:
            details.append('最近通知：')
            for item in reversed(recent_notifications):
                details.append(
                    f"[{item.get('timestamp', '--:--:--')}] {item.get('title', '通知')} - {item.get('message', '')}"
                )

        msg = QMessageBox(self)
        msg.setWindowTitle('通知中心')
        msg.setIcon(QMessageBox.Information)
        msg.setText('当前通知与运行进度')
        msg.setInformativeText('\n'.join(details) if details else '系统运行正常，当前没有新的任务提醒。')
        msg.setStandardButtons(QMessageBox.Ok)
        msg.setStyleSheet(
            'QMessageBox{background:rgba(6,19,36,245);}'
            'QMessageBox QLabel{color:#eef8ff;font-size:13px;}'
            'QPushButton{background:rgba(12,48,90,245);color:#fff;border-radius:8px;'
            'padding:6px 20px;font-weight:700;min-width:80px;}'
            'QPushButton:hover{background:rgba(18,68,125,245);}'
        )
        msg.exec()

    def _remember_anim(self, anim):
        if anim is None: return
        self._anims.append(anim)
        anim.finished.connect(lambda: self._anims.remove(anim) if anim in self._anims else None)

    def _animate_nav_indicator(self, index, immediate=False):
        if index < 0 or index >= self.nav_list.count(): return
        item = self.nav_list.item(index)
        rect = self.nav_list.visualItemRect(item)
        if (not rect.isValid()) or rect.height() <= 0:
            QTimer.singleShot(0, lambda idx=index, imm=immediate: self._animate_nav_indicator(idx, immediate=imm)); return
        target = QRect(4, rect.top() + 10, 6, max(24, rect.height() - 20))
        glow_target = QRect(1, rect.top() + 8, 14, max(28, rect.height() - 16))
        if immediate or not self.nav_indicator.isVisible():
            self.nav_indicator.setGeometry(target); self.nav_indicator.show(); self.nav_glow.setGeometry(glow_target); self.nav_glow.show(); self.nav_glow.lower(); self.nav_indicator.raise_(); return
        if self._nav_indicator_group and self._nav_indicator_group.state() == QAbstractAnimation.Running:
            self._nav_indicator_group.stop()
        indicator_anim = QPropertyAnimation(self.nav_indicator, b'geometry', self)
        indicator_anim.setDuration(180); indicator_anim.setStartValue(self.nav_indicator.geometry()); indicator_anim.setEndValue(target); indicator_anim.setEasingCurve(QEasingCurve.OutCubic)
        glow_anim = QPropertyAnimation(self.nav_glow, b'geometry', self)
        glow_anim.setDuration(180); glow_anim.setStartValue(self.nav_glow.geometry()); glow_anim.setEndValue(glow_target); glow_anim.setEasingCurve(QEasingCurve.OutCubic)
        alpha_anim = QPropertyAnimation(self.nav_glow_opacity, b'opacity', self)
        alpha_anim.setDuration(180); alpha_anim.setStartValue(0.35); alpha_anim.setKeyValueAt(0.4, 0.88); alpha_anim.setEndValue(0.50); alpha_anim.setEasingCurve(QEasingCurve.OutCubic)
        self._nav_indicator_group = QParallelAnimationGroup(self)
        self._nav_indicator_group.addAnimation(indicator_anim); self._nav_indicator_group.addAnimation(glow_anim); self._nav_indicator_group.addAnimation(alpha_anim)
        self._nav_indicator_group.start(); self._remember_anim(self._nav_indicator_group)

    def _sync_nav_indicator(self, *_):
        idx = self.nav_list.currentRow()
        if idx >= 0: self._animate_nav_indicator(idx, immediate=True)

    def eventFilter(self, watched, event):
        if watched in getattr(self, '_window_event_targets', []):
            if event.type() == QEvent.MouseButtonDblClick and watched in {self.header_frame, self.page_title, self.breadcrumb_label}:
                if event.button() == Qt.LeftButton:
                    self._toggle_maximize()
                    return True
            if event.type() == QEvent.MouseButtonPress and event.button() == Qt.LeftButton:
                if self._begin_resize(event.globalPos()):
                    return True
                if watched in {self.header_frame, self.page_title, self.breadcrumb_label}:
                    local_pos = watched.mapTo(self, event.pos())
                    self._start_window_drag(event.globalPos(), local_pos)
                    return True
            if event.type() == QEvent.MouseMove:
                if self._resize_edges and event.buttons() & Qt.LeftButton:
                    self._perform_resize(event.globalPos())
                    return True
                if self._title_drag_active and event.buttons() & Qt.LeftButton:
                    self._perform_window_drag(event.globalPos())
                    return True
                self._update_resize_cursor(event.globalPos())
            if event.type() == QEvent.MouseButtonRelease and event.button() == Qt.LeftButton:
                if self._resize_edges or self._title_drag_active:
                    self._end_window_interaction()
                    return True
            if event.type() == QEvent.Leave and not self._resize_edges and not self._title_drag_active:
                self.unsetCursor()
        nav = getattr(self, 'nav_list', None)
        if nav is not None:
            viewport = nav.viewport()
            if (watched is nav or watched is viewport) and event.type() in (QEvent.Resize, QEvent.Paint, QEvent.Wheel):
                QTimer.singleShot(0, self._sync_nav_indicator)
        return super().eventFilter(watched, event)

    def init_system_tray(self):
        if self._is_closing or self._cleanup_done:
            return
        if os.environ.get('QT_QPA_PLATFORM', '').lower() in {'offscreen', 'minimal'}:
            return
        try:
            from clipboard_monitor import SystemTrayIcon
        except ImportError:
            return
        if not hasattr(self, 'tray_icon') or self.tray_icon is None:
            self.tray_icon = SystemTrayIcon(self)
        self.tray_icon.show()
        self._sync_auxiliary_tools_from_config()

    def _read_runtime_settings(self):
        config = configparser.ConfigParser()
        config_file = os.path.join(os.path.dirname(__file__), 'config.ini')
        settings = {
            'clipboard_monitor': False,
            'floating_icon': False,
        }
        if not os.path.exists(config_file):
            return settings
        try:
            config.read(config_file, encoding='utf-8')
        except UnicodeDecodeError:
            config.read(config_file, encoding='gbk')
        settings['clipboard_monitor'] = config.getboolean('Settings', 'clipboard_monitor', fallback=False)
        settings['floating_icon'] = config.getboolean('Settings', 'floating_icon', fallback=False)
        return settings

    def _sync_auxiliary_tools_from_config(self):
        settings = self._read_runtime_settings()
        if settings.get('clipboard_monitor'):
            self.init_clipboard_monitor()
        else:
            self.disable_clipboard_monitor()
        if settings.get('floating_icon'):
            self.init_floating_icon()
        else:
            self.disable_floating_icon()

    def init_clipboard_monitor(self):
        if not hasattr(self, 'clipboard_monitor') or self.clipboard_monitor is None:
            from clipboard_monitor import ClipboardMonitor
            self.clipboard_monitor = ClipboardMonitor(self)
            self.clipboard_monitor.url_checked.connect(self.on_clipboard_url_checked)
            self.clipboard_monitor.suspicious_url_detected.connect(self.on_suspicious_url_detected)
            self.clipboard_monitor.check_failed.connect(self.on_clipboard_check_failed)
        self.clipboard_monitor.set_detector(self.detector)
        self.clipboard_monitor.set_enabled(True)

    def disable_clipboard_monitor(self):
        clipboard_monitor = getattr(self, 'clipboard_monitor', None)
        if clipboard_monitor is None:
            return
        cleanup = getattr(clipboard_monitor, 'cleanup', None)
        if callable(cleanup):
            try:
                cleanup()
            except Exception as exc:
                print(f'[WARN] cleanup clipboard monitor failed: {exc}')
        try:
            clipboard_monitor.deleteLater()
        except (RuntimeError, AttributeError):
            pass
        self.clipboard_monitor = None

    def _available_geometry(self):
        app = QApplication.instance()
        if app is not None:
            screen = app.primaryScreen()
            if screen is not None:
                geometry = screen.availableGeometry()
                if geometry.isValid():
                    return geometry
        desktop = QApplication.desktop()
        if desktop is not None:
            return desktop.screenGeometry()
        return QRect(0, 0, 1450, 900)

    def init_floating_icon(self):
        if not hasattr(self, 'floating_icon') or self.floating_icon is None:
            from clipboard_monitor import FloatingIcon
            self.floating_icon = FloatingIcon(self)
            self.floating_icon.clicked.connect(self.show_quick_detect_window)
        screen = self._available_geometry()
        self.floating_icon.move(
            screen.right() - self.floating_icon.width() - 18,
            screen.bottom() - self.floating_icon.height() - 78,
        )
        self.floating_icon.show()
        self.floating_icon.raise_()

    def disable_floating_icon(self):
        floating_icon = getattr(self, 'floating_icon', None)
        if floating_icon is None:
            return
        try:
            floating_icon.hide()
            floating_icon.deleteLater()
        except (RuntimeError, AttributeError):
            pass
        self.floating_icon = None

    def show_quick_detect_window(self, activate=True):
        from clipboard_monitor import QuickDetectWindow
        if not hasattr(self, 'quick_detect_window') or self.quick_detect_window is None:
            self.quick_detect_window = QuickDetectWindow(self.detector, self)
        else:
            self.quick_detect_window.set_detector(self.detector)
        self.quick_detect_window.prefill_from_clipboard()
        screen = self._available_geometry()
        self.quick_detect_window.move(
            screen.left() + (screen.width() - self.quick_detect_window.width()) // 2,
            screen.top() + (screen.height() - self.quick_detect_window.height()) // 2,
        )
        self.quick_detect_window.show()
        self.quick_detect_window.raise_()
        if activate:
            self.quick_detect_window.activateWindow()

    def on_suspicious_url_detected(self, url, result):
        risk_level = result.get('risk_level', '未知')
        confidence = float(result.get('confidence', 0) or 0)
        if hasattr(self, 'tray_icon') and self.tray_icon:
            self.tray_icon.show_alert('检测到可疑链接', f'网址：{url[:50]}...\n风险等级：{risk_level}\n置信度：{confidence:.1%}', level='warning')
        message = QMessageBox(self)
        message.setWindowTitle('安全警告')
        message.setText(f'检测到可疑链接\n\nURL: {url}\n\n风险等级：{risk_level}\n置信度：{confidence:.1%}')
        message.setIcon(QMessageBox.Warning)
        message.exec_()

    def on_clipboard_url_checked(self, url, result):
        tray_icon = getattr(self, 'tray_icon', None)
        if tray_icon is None:
            return
        details = result.get('details', {}) or {}
        online = details.get('online', {}) or {}
        metadata = online.get('metadata', {}) or {}
        page_title = metadata.get('title') or online.get('title') or url or '未获取到标题'
        ip_value = metadata.get('ip') or online.get('ip') or '未获取到 IP'
        risk_level = result.get('risk_level', '未知')
        tray_icon.show_alert(
            '剪贴板网址检测完成',
            f'标题：{str(page_title)[:26]}\nIP：{ip_value}\n风险等级：{risk_level}',
            level='info' if risk_level in ('正常', '低') else 'warning',
        )

    def on_clipboard_check_failed(self, url, message):
        tray_icon = getattr(self, 'tray_icon', None)
        if tray_icon is None:
            return
        tray_icon.show_alert(
            '剪贴板网址检测失败',
            f'网址：{url[:40]}...\n原因：{str(message)[:60]}',
            level='error',
        )

    def on_config_changed(self):
        try:
            self.refresh_theme_preview()
            if self.detector and hasattr(self.detector, 'reload_config'):
                threading.Thread(target=self._reload_detector_config_async, daemon=True).start()
            if self.sandbox_page:
                self.sandbox_page.set_detector(self.detector)
            if self.home_page:
                attach = getattr(self.home_page, 'set_detector', None)
                if callable(attach):
                    attach(self.detector)
                else:
                    self.home_page.detector = self.detector
            self._sync_auxiliary_tools_from_config()
        except Exception as exc:
            QMessageBox.warning(self, '刷新失败', f'配置已保存，但检测器刷新失败：{exc}')

    def _reload_detector_config_async(self):
        try:
            self.detector.reload_config()
            if self.home_page and hasattr(self.home_page, 'apply_detection_profile'):
                profile = (
                    self.home_page._load_detection_profile()
                    if hasattr(self.home_page, '_load_detection_profile')
                    else getattr(self.detector, 'detection_profile', 'quick')
                )
                QTimer.singleShot(0, lambda p=profile: self.home_page.apply_detection_profile(p, persist=False))
        except Exception as exc:
            print(f'[WARN] reload detector config failed: {exc}')

    def on_detection_requested(self, url):
        self.nav_list.setCurrentRow(0)
        self._ensure_page_loaded(0)
        if self.home_page: self.home_page.set_url(url)

    def show_settings_menu(self):
        menu = self._prepare_settings_menu()
        menu.popup(self.settings_btn.mapToGlobal(self.settings_btn.rect().bottomLeft()))

    def show_basic_settings(self):
        dialog = getattr(self, '_basic_settings_dialog', None)
        if dialog is None:
            dialog = self._prepare_basic_settings_dialog(reload_settings=False, defer_load=True, immediate_prepare=False)
        else:
            dialog = self._prepare_basic_settings_dialog(reload_settings=False, defer_load=False, immediate_prepare=False)
        if dialog is None:
            return
        if dialog.isVisible():
            self._schedule_task(0, lambda current=dialog: self._finalize_basic_settings_dialog(current, reload_settings=True))
            dialog.raise_()
            dialog.activateWindow()
            return
        if hasattr(dialog, 'open'):
            dialog.open()
        else:
            dialog.show()
        dialog.raise_()
        dialog.activateWindow()
        self._schedule_task(0, lambda current=dialog: self._finalize_basic_settings_dialog(current, reload_settings=True))

    def switch_account(self):
        self.hide()
        from login import LoginDialog
        login = LoginDialog()
        result = login.exec() if hasattr(login, 'exec') else login.exec_()
        if result == QDialog.Accepted:
            new_main = MainWindow(login.username_edit.text(), login.role)
            new_main.show(); self.close()
        else:
            self.show(); self.raise_(); self.activateWindow()

    def change_password(self):
        from change_password import ChangePasswordDialog
        dialog = ChangePasswordDialog(self.username, self)
        if hasattr(dialog, 'exec'):
            dialog.exec()
        else:
            dialog.exec_()

    def show_about(self):
        QMessageBox.about(
            self,
            '关于',
            '<h2>钓鱼链接检测系统</h2><p>版本 3.1</p><p>用于钓鱼链接识别、检测记录管理与安全分析。</p>',
        )

    def closeEvent(self, event):
        if self._is_closing:
            event.accept()
            return
        self._is_closing = True
        self.cleanup()
        event.accept()
        super().closeEvent(event)

    def cleanup(self):
        if self._cleanup_done:
            return
        self._cleanup_done = True
        unregister_locale_change_callback(self._handle_locale_change)
        self._cancel_scheduled_tasks()
        bg = getattr(self, 'bg', None)
        if bg is not None:
            cleanup = getattr(bg, 'cleanup', None)
            if callable(cleanup):
                try:
                    cleanup()
                except (RuntimeError, AttributeError):
                    pass

        if self.brand_sync_service is not None:
            try:
                self.brand_sync_service.stop()
            except Exception as exc:
                print(f'[WARN] stop brand sync service failed: {exc}')
            try:
                self.brand_sync_service.deleteLater()
            except (RuntimeError, AttributeError):
                pass
            self.brand_sync_service = None

        init_thread = getattr(self, 'init_thread', None)
        if init_thread is not None:
            self._wait_for_thread_shutdown(init_thread, 'init_thread')
            if not init_thread.isRunning():
                self.init_thread = None

        for page in list(getattr(self, '_page_instances', {}).values()):
            cleanup = getattr(page, 'cleanup', None)
            if callable(cleanup):
                try:
                    cleanup()
                except Exception as exc:
                    print(f'[WARN] cleanup page failed: {exc}')

        tray_icon = getattr(self, 'tray_icon', None)
        if tray_icon is not None:
            try:
                tray_icon.hide()
                tray_icon.deleteLater()
            except (sqlite3.Error, OSError, RuntimeError, AttributeError):
                pass
            self.tray_icon = None
        floating_icon = getattr(self, 'floating_icon', None)
        if floating_icon is not None:
            try:
                floating_icon.hide()
                floating_icon.deleteLater()
            except (sqlite3.Error, OSError, RuntimeError, AttributeError):
                pass
            self.floating_icon = None
        settings_menu = getattr(self, '_settings_menu', None)
        if settings_menu is not None:
            try:
                settings_menu.hide()
                settings_menu.deleteLater()
            except (RuntimeError, AttributeError):
                pass
            self._settings_menu = None
        quick_detect_window = getattr(self, 'quick_detect_window', None)
        if quick_detect_window is not None:
            try:
                cleanup = getattr(quick_detect_window, 'cleanup', None)
                if callable(cleanup):
                    cleanup()
                quick_detect_window.close()
                quick_detect_window.deleteLater()
            except (sqlite3.Error, OSError, RuntimeError, AttributeError):
                pass
            self.quick_detect_window = None
        clipboard_monitor = getattr(self, 'clipboard_monitor', None)
        if clipboard_monitor is not None:
            cleanup = getattr(clipboard_monitor, 'cleanup', None)
            if callable(cleanup):
                try:
                    cleanup()
                except (RuntimeError, AttributeError):
                    pass
            self.clipboard_monitor = None

        for _ in range(3):
            QApplication.processEvents()
            time.sleep(0.02)
