"""
================================================================================
  检测设置页(ConfigPage) 系统配置与参数管理中
================================================================================

【文件作用
这是系统"控制面板"——用户在这里配置所有检测相关的参数
类似于手"设置"应用，集中管理所有可配置选项

【主要功能区域
  ┌──────────────────────────────────────────────────────────────
  区域1: 检测引擎开                                        
    启用/禁用各种在线检测API（VirusTotal/GoogleSafe等）       
  ├──────────────────────────────────────────────────────────────
  区域2: 特征库管                                          
    关键词黑名单、正则规则、域名白名单的增删改              
  ├──────────────────────────────────────────────────────────────
  区域3: API密钥管理                                          
    配置各在线服务的API Key（用于调用在线检测接口）             
  ├──────────────────────────────────────────────────────────────
  区域4: 检测参数调                                        
    阈值调整、超时设置、并发数、置信度等高级参               
  ├──────────────────────────────────────────────────────────────
  区域5: 浏览器扩展管                                      
    管理浏览器插件的API Key发放和有效期                       
  └──────────────────────────────────────────────────────────────

【包含的类
  - NoWheelDoubleSpinBox: 禁止鼠标滚轮的双精度浮点输入
  - NoWheelSpinBox:      禁止鼠标滚轮的整数输入框
  - GlassPanel:          毛玻璃效果面板容
  - ShortcutCaptureDialog: 快捷键捕获对话框
  - _CountProxy:         列表控件的计数代理包装器
  - ConfigPage:          主设置页面类 

【数据持久化
  所有设置变更最终写config.ini（用户配置）phishing.db（数据库
"""
import os
import sys
import sqlite3
import configparser
import hashlib
import threading
import json
import subprocess
import time
import html
import shutil
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from datetime import datetime
try:
    from qt_compat import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
                             QLabel, QLineEdit, QPushButton, QTableWidget,
                             QTableWidgetItem, QHeaderView, QComboBox,
                             QCheckBox, QMessageBox, QFileDialog, QTabWidget,
                             QListWidget, QListWidgetItem, QListView, QAbstractItemView,
                             QSplitter, QSpinBox, QDoubleSpinBox, QDialog,
                             QScrollArea, QInputDialog,
                             QDialogButtonBox, QFormLayout, QGridLayout,
                             QSizePolicy)
except ImportError:
    from qt_compat import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
                             QLabel, QLineEdit, QPushButton, QTableWidget,
                             QTableWidgetItem, QHeaderView, QComboBox,
                             QCheckBox, QMessageBox, QFileDialog, QTabWidget,
                             QListWidget, QListWidgetItem, QListView, QAbstractItemView,
                             QSplitter, QSpinBox, QDoubleSpinBox, QDialog,
                             QScrollArea, QInputDialog,
                             QDialogButtonBox, QFormLayout, QGridLayout)
    try:
        from PySide6.QtWidgets import QSizePolicy
    except ImportError:
        from PyQt5.QtWidgets import QSizePolicy
from qt_compat import Qt, QTimer, QKeySequence, pyqtSignal
from qt_compat import QColor, QBrush, QPainter, QLinearGradient, QPen
from qt_compat import QMenu
from theme import (
    apply_theme,
    available_theme_presets,
    current_theme_state,
    get_checkbox_style,
    theme_palette,
    normalize_stylesheet,
    polish_combo_popup_view,
)
from visual_effects import (
    HoverLiftButton,
    create_menu_button,
    localize_dialog_buttons,
    polish_glass_page,
    polish_dialog_window,
    polish_menu,
    polish_message_box,
)
from auth_utils import ensure_auth_schema, evaluate_password_strength, export_audit_logs, log_audit_event
from browser_extension_service import (
    MANAGED_CONFIG_FILE,
    STATUS_APPROVED,
    STATUS_EXPIRED,
    STATUS_NONE,
    STATUS_PENDING,
    STATUS_REVOKED,
    ensure_browser_extension_schema,
    ensure_extension_api_key_for_user,
    get_extension_assignment,
    get_extension_policy,
    get_extension_status_payload,
    issue_extension_api_key,
    list_extension_api_requests,
    reject_extension_api_key,
    request_extension_api_key,
    revoke_extension_api_key,
    save_extension_policy,
    update_extension_key_validity,
    write_managed_extension_config,
)
from offline_detector import ensure_builtin_offline_library_seeded
from tools.maintenance.maintenance_tools import (
    backup_database,
    export_config_bundle,
    export_health_report,
    export_operations_bundle,
    import_config_bundle,
    restore_database,
    run_system_health_check,
)
from performance_monitor import summarize_metrics_by_name

try:
    from config.key_manager import get_key_manager
    km = get_key_manager()
except ImportError:
    km = None
    print("[WARN] key_manager module not found; API key management is unavailable.")

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
CONFIG_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'config.ini')
EXTENSION_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'browser_extension', 'phishing_detector_extension')
EXTENSION_DOC_FILE = os.path.join(EXTENSION_DIR, '插件安装说明.md')
EXTENSION_PROFILE_ROOT = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'cache', 'browser_extension_profiles')
API_SERVER_ENTRY = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'services', 'api_server.py')
EDGE_BROWSER_PATHS = (
    r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
    r'C:\Program Files\Microsoft\Edge\Application\msedge.exe',
)
CHROME_BROWSER_PATHS = (
    r'C:\Program Files\Google\Chrome\Application\chrome.exe',
    r'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe',
)


def _init_local_schema_with_retry(retries=4, timeout=15.0, base_delay=0.2):
    last_error = None
    for attempt in range(max(1, int(retries))):
        try:
            with sqlite3.connect(DB_PATH, timeout=timeout) as conn:
                conn.execute(f'PRAGMA busy_timeout={int(timeout * 1000)}')
                ensure_auth_schema(conn)
                ensure_browser_extension_schema(conn)
                return
        except sqlite3.OperationalError as exc:
            last_error = exc
            if 'locked' not in str(exc).lower() or attempt >= retries - 1:
                raise
            time.sleep(base_delay * (attempt + 1))
    if last_error is not None:
        raise last_error


class NoWheelDoubleSpinBox(QDoubleSpinBox):
    def wheelEvent(self, event):
        event.ignore()


class NoWheelSpinBox(QSpinBox):
    def wheelEvent(self, event):
        event.ignore()


class GlassPanel(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WA_StyledBackground, True)
        
    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        
        gradient = QLinearGradient(0, 0, 0, self.height())
        gradient.setColorAt(0, QColor(10, 20, 40, 200))
        gradient.setColorAt(0.5, QColor(15, 30, 55, 180))
        gradient.setColorAt(1, QColor(10, 20, 40, 200))
        
        painter.setBrush(gradient)
        painter.setPen(QPen(QColor(0, 255, 200, 40), 1))
        painter.drawRoundedRect(self.rect().adjusted(1, 1, -1, -1), 15, 15)


class ShortcutCaptureDialog(QDialog):
    def __init__(self, current_key='', parent=None):
        super().__init__(parent)
        self._captured_key = str(current_key or '').strip()
        self.setWindowTitle('按下快捷')
        polish_dialog_window(self, min_width=420, min_height=220)
        self.setModal(True)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(14)

        hint = QLabel('请直接按下新的快捷键组合。\nEsc 取消，按 Backspace/Delete 清空当前快捷键')
        hint.setWordWrap(True)
        hint.setStyleSheet('color:#9fd7ff;font-size:13px;')
        layout.addWidget(hint)

        self.preview_label = QLabel(self._captured_key or '等待按键...')
        self.preview_label.setAlignment(Qt.AlignCenter)
        self.preview_label.setMinimumHeight(68)
        self.preview_label.setStyleSheet(
            'background:rgba(5,18,35,0.92);border:1px solid rgba(78,178,255,0.28);'
            'border-radius:16px;color:#eef8ff;font-size:22px;font-weight:800;padding:10px;'
        )
        layout.addWidget(self.preview_label)

        self.status_label = QLabel('识别后会自动保存到当前选中的快捷键')
        self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet('color:#7fa6ca;font-size:12px;')
        layout.addWidget(self.status_label)

        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        localize_dialog_buttons(buttons)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def captured_key(self):
        return self._captured_key

    def keyPressEvent(self, event):
        key = event.key()
        modifiers = event.modifiers()
        modifier_keys = {Qt.Key_Control, Qt.Key_Shift, Qt.Key_Alt, Qt.Key_Meta}

        if key == Qt.Key_Escape and modifiers == Qt.NoModifier:
            self.reject()
            return
        if key in (Qt.Key_Backspace, Qt.Key_Delete) and modifiers == Qt.NoModifier:
            self._captured_key = ''
            self.preview_label.setText('未设')
            self.status_label.setText('已清空，关闭窗口后可使用“重置选中”恢复默认值')
            return
        if key in modifier_keys:
            event.accept()
            return

        try:
            modifier_value = getattr(modifiers, 'value', modifiers)
            key_value = getattr(key, 'value', key)
            sequence = QKeySequence(int(modifier_value) | int(key_value)).toString(QKeySequence.PortableText)
        except Exception:
            sequence = ''
        if not sequence:
            self.status_label.setText('未识别到有效按键，请重新按一次')
            event.accept()
            return

        self._captured_key = str(sequence).strip()
        self.preview_label.setText(self._captured_key)
        self.status_label.setText('已识别，正在应用新的快捷..')
        event.accept()
        QTimer.singleShot(80, self.accept)


class _CountProxy:
    def __init__(self, row_mode=False):
        self._count = 0
        self._row_mode = bool(row_mode)

    def set_count(self, count):
        self._count = max(0, int(count or 0))

    def count(self):
        return self._count

    def rowCount(self):
        return self._count if self._row_mode else 0


class ConfigPage(QWidget):
    """
    系统设置页面 - 管理系统配置和特征库
    
    负责管理
    - 关键词库：钓鱼关键词的增删改
    - 黑白名单：域名黑白名单管
    - API密钥：第三方API密钥配置
    - 检测参数：检测引擎权重和阈值设
    - 界面设置：主题和显示选项
    """
    config_changed = pyqtSignal()
    regression_finished = pyqtSignal(dict)

    def __init__(self, role='user', parent=None, include_user_management_tab=False, include_api_tab=False, extension_only_mode=False):
        """
        初始化系统设置页面
        
        参数:
            role: 用户角色（admin/user
            parent: 父组
        """
        super().__init__(parent)
        self.role = role
        self.include_user_management_tab = bool(include_user_management_tab)
        self.include_api_tab = bool(include_api_tab)
        self.extension_only_mode = bool(extension_only_mode)
        self.main_window = parent
        self._keywords_loaded = False
        self._whitelist_loaded = False
        self._blacklist_loaded = False
        self._users_loaded = False
        self._api_loaded = False
        self._theme_loading = False
        self._runtime_settings_loading = False
        self._keyword_rows_cache = None
        self._whitelist_cache = None
        self._blacklist_cache = None
        self._blacklist_url_cache = None
        self._blacklist_domain_cache = None
        self._feature_list_views = {}
        self.keyword_table = _CountProxy(row_mode=True)
        self.white_list = _CountProxy()
        self.black_list = _CountProxy()
        self._preload_thread_started = False
        self._reference_views_primed = False
        self._keyword_fill_token = 0
        self._whitelist_fill_token = 0
        self._blacklist_fill_token = 0
        self._user_fill_token = 0
        self._loaded_config = None
        self.detection_profile = 'full'
        self._lazy_tab_building = set()
        self._config_tab_prewarm_started = False
        self._regression_task_running = False
        self._theme_preview_timer = QTimer(self)
        self._theme_preview_timer.setSingleShot(True)
        self._theme_preview_timer.setInterval(90)
        self._style_refresh_timer = QTimer(self)
        self._style_refresh_timer.setSingleShot(True)
        self._style_refresh_timer.timeout.connect(self.refresh_theme_styles)
        self._settings_runtime_refresh_timer = QTimer(self)
        self._settings_runtime_refresh_timer.setSingleShot(True)
        self._settings_runtime_refresh_timer.timeout.connect(self._refresh_settings_runtime_panels)
        _init_local_schema_with_retry()
        try:
            ensure_builtin_offline_library_seeded(DB_PATH)
        except Exception as exc:
            print(f'[WARN] seed offline feature library failed: {exc}')
        
        self.msg_box_style = normalize_stylesheet("""
            QMessageBox {
                background-color: rgba(10, 20, 40, 250);
                color: #ffffff;
            }
            QLabel {
                color: #ffffff;
                font-size: 14px;
                padding: 10px;
            }
            QPushButton {
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #00ffc8, stop:1 #00d4ff);
                border: none;
                border-radius: 6px;
                padding: 8px 20px;
                color: #050810;
                font-weight: bold;
                font-size: 14px;
                min-width: 80px;
            }
            QPushButton:hover {
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #00ffdd, stop:1 #00e5ff);
            }
        """)
        
        self.init_ui()
        self.load_config()
        self._glass_effects = polish_glass_page(self)
        self.refresh_theme_styles()
        QTimer.singleShot(0, self._load_initial_tab_data)
        QTimer.singleShot(1200, lambda: self.isVisible() and self._start_background_preload())

    def _load_initial_tab_data(self):
        if not hasattr(self, 'tab_widget'):
            return
        current_index = self.tab_widget.currentIndex()
        current_title = self.tab_widget.tabText(current_index)
        if current_title == '\u68c0\u6d4b\u8bbe\u7f6e' and 'settings' not in self._lazy_pages_ready:
            if self.isVisible():
                self._schedule_visible_lazy_tab('settings', 0)
            return
        self.on_tab_changed(current_index)

    def _preload_reference_tabs(self):
        try:
            if not self._keywords_loaded:
                self.load_keywords()
                self._keywords_loaded = True
            if not self._whitelist_loaded:
                self.load_whitelist()
                self._whitelist_loaded = True
            if not self._blacklist_loaded:
                self.load_blacklist()
                self._blacklist_loaded = True
            if self.include_api_tab and self.role in ('admin', 'super_admin') and not self._api_loaded:
                self.load_api_keys()
                self._api_loaded = True
            if self.include_user_management_tab and self.role in ('admin', 'super_admin') and not self._users_loaded:
                self.load_users()
                self._users_loaded = True
        except Exception as exc:
            print(f'[WARN] preload config tabs failed: {exc}')

    def _start_background_preload(self):
        if self._preload_thread_started:
            return
        self._preload_thread_started = True
        threading.Thread(target=self._preload_reference_data_worker, daemon=True).start()

    def warm_up(self):
        self._schedule_style_refresh(60)

    def showEvent(self, event):
        super().showEvent(event)
        if not self._preload_thread_started:
            QTimer.singleShot(200, self._start_background_preload)
        current_title = self.tab_widget.tabText(self.tab_widget.currentIndex()) if hasattr(self, 'tab_widget') else ''
        if current_title == '\u68c0\u6d4b\u8bbe\u7f6e' and 'settings' not in self._lazy_pages_ready:
            self._schedule_visible_lazy_tab('settings', 0)
        elif current_title == '\u68c0\u6d4b\u8bbe\u7f6e':
            self._schedule_settings_runtime_refresh(60)
        elif current_title == '\u9ed1\u767d\u540d\u5355' and 'whitelist' not in self._lazy_pages_ready:
            self._schedule_visible_lazy_tab('whitelist', 120)
        if not self._reference_views_primed:
            self._reference_views_primed = True
            QTimer.singleShot(900, self._prewarm_reference_views)

    def _schedule_style_refresh(self, delay=0):
        delay = max(0, int(delay))
        if self._style_refresh_timer.isActive():
            remaining = self._style_refresh_timer.remainingTime()
            if remaining >= 0 and remaining <= delay:
                return
            self._style_refresh_timer.stop()
        self._style_refresh_timer.start(delay)

    def _schedule_settings_runtime_refresh(self, delay=0):
        delay = max(0, int(delay))
        if not getattr(self, 'settings_page', None):
            return
        if self._settings_runtime_refresh_timer.isActive():
            remaining = self._settings_runtime_refresh_timer.remainingTime()
            if remaining >= 0 and remaining <= delay:
                return
            self._settings_runtime_refresh_timer.stop()
        self._settings_runtime_refresh_timer.start(delay)

    def _refresh_settings_runtime_panels(self):
        if not self.isVisible() or not getattr(self, 'settings_page', None):
            return
        self._refresh_settings_observability()
        if hasattr(self, 'extension_summary_label'):
            self._refresh_extension_manager_summary()

    def _schedule_config_tab_prewarm(self):
        if self._config_tab_prewarm_started:
            return
        self._config_tab_prewarm_started = True
        schedule = [('settings', 0)]
        if self.role in ('admin', 'super_admin'):
            schedule.append(('whitelist', 120))
            schedule.append(('keyword', 260))
            if self.include_api_tab:
                schedule.append(('api', 420))
            if self.include_user_management_tab:
                schedule.append(('user', 560))
        for key, delay in schedule:
            self._schedule_lazy_tab(key, delay)
        QTimer.singleShot(760, self._prewarm_config_tab_data)

    def _prewarm_config_tab_data(self):
        if not hasattr(self, 'tab_widget'):
            return
        if getattr(self, 'whitelist_page', None) is not None:
            if not self._whitelist_loaded:
                self._whitelist_loaded = True
                self.load_whitelist()
            if not self._blacklist_loaded:
                self._blacklist_loaded = True
                self.load_blacklist()
        if self.role in ('admin', 'super_admin') and getattr(self, 'keyword_page', None) is not None and not self._keywords_loaded:
            self._keywords_loaded = True
            self.load_keywords()
        if self.include_api_tab and self.role in ('admin', 'super_admin') and getattr(self, 'api_page', None) is not None and not self._api_loaded:
            self._api_loaded = True
            self.load_api_keys()
        if (
            self.include_user_management_tab
            and self.role in ('admin', 'super_admin')
            and getattr(self, 'user_page', None) is not None
            and not self._users_loaded
        ):
            self._users_loaded = True
            self.load_users()

    def _prewarm_reference_views(self):
        if not self.isVisible():
            return
        self._prime_reference_view_counts()

    def _prime_reference_view_counts(self):
        counts = self._reference_counts()

        if hasattr(self, 'keyword_table') and self.role in ('admin', 'super_admin'):
            visible_rows = min(int(counts.get('keywords') or 0), 320)
            if hasattr(self.keyword_table, 'set_count'):
                self.keyword_table.set_count(visible_rows)
            elif self.keyword_table.rowCount() != visible_rows:
                self.keyword_table.setUpdatesEnabled(False)
                self.keyword_table.setRowCount(visible_rows)
                self.keyword_table.setUpdatesEnabled(True)
            if visible_rows and hasattr(self.keyword_table, 'setToolTip'):
                if int(counts.get('keywords') or 0) > visible_rows:
                    self.keyword_table.setToolTip(f'关键词总量 {counts["keywords"]} 条，当前将在打开页签后加载前 {visible_rows} 条')
                else:
                    self.keyword_table.setToolTip(f'当前 {counts["keywords"]} 条关键词')

        if hasattr(self, 'white_list'):
            visible_rows = min(int(counts.get('whitelist') or 0), 500)
            if hasattr(self.white_list, 'set_count'):
                self.white_list.set_count(visible_rows)
            elif self.white_list.count() != visible_rows:
                self.white_list.setUpdatesEnabled(False)
                self.white_list.clear()
                if visible_rows:
                    self.white_list.addItems([''] * visible_rows)
                self.white_list.setUpdatesEnabled(True)
            if visible_rows and hasattr(self.white_list, 'setToolTip'):
                if int(counts.get('whitelist') or 0) > visible_rows:
                    self.white_list.setToolTip(f'白名单共 {counts["whitelist"]} 条，当前将在打开页签后加载前 {visible_rows} 条')
                else:
                    self.white_list.setToolTip(f'白名单共 {counts["whitelist"]} 条')

        if hasattr(self, 'black_list'):
            visible_rows = min(int(counts.get('blacklist') or 0), 500)
            if hasattr(self.black_list, 'set_count'):
                self.black_list.set_count(visible_rows)
            elif self.black_list.count() != visible_rows:
                self.black_list.setUpdatesEnabled(False)
                self.black_list.clear()
                if visible_rows:
                    self.black_list.addItems([''] * visible_rows)
                self.black_list.setUpdatesEnabled(True)
            if visible_rows and hasattr(self.black_list, 'setToolTip'):
                if int(counts.get('blacklist') or 0) > visible_rows:
                    self.black_list.setToolTip(f'黑名单共 {counts["blacklist"]} 条，当前将在打开页签后加载前 {visible_rows} 条')
                else:
                    self.black_list.setToolTip(f'黑名单共 {counts["blacklist"]} 条')

        self._refresh_settings_observability()

    def _preload_reference_data_worker(self):
        try:
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    SELECT id, feature_value, risk_weight, description
                    FROM feature_library
                    WHERE feature_type = 'keyword' AND risk_weight > 0
                    ORDER BY risk_weight DESC
                    """
                )
                self._keyword_rows_cache = cursor.fetchall()
                cursor.execute(
                    "SELECT feature_value, description FROM feature_library WHERE feature_type='domain' AND risk_weight < 0"
                )
                self._whitelist_cache = cursor.fetchall()
                cursor.execute(
                    "SELECT feature_value, description FROM feature_library WHERE (feature_type='keyword' AND risk_weight>0.7) OR feature_type='regex'"
                )
                self._blacklist_cache = cursor.fetchall()
        except (sqlite3.Error, OSError) as exc:
            print(f'[WARN] preload reference data failed: {exc}')

    def _fill_keyword_batch(self, rows, start_index, token, batch_size=72):
        if token != self._keyword_fill_token or not hasattr(self, 'keyword_table'):
            return
        end_index = min(start_index + batch_size, len(rows))
        for i in range(start_index, end_index):
            kid, keyword, weight, description = rows[i]
            keyword_item = QTableWidgetItem(keyword)
            meta = self._parse_feature_description(description)
            tooltip_parts = [f'关键 {keyword}']
            if meta.get('title'):
                tooltip_parts.append(f'网站标题: {meta["title"]}')
            if meta.get('reason'):
                tooltip_parts.append(f'风险原因: {meta["reason"]}')
            keyword_item.setToolTip('\n'.join(tooltip_parts))
            self.keyword_table.setItem(i, 0, keyword_item)
            weight_item = QTableWidgetItem(str(weight))
            weight_item.setTextAlignment(Qt.AlignCenter)
            weight_item.setToolTip(keyword_item.toolTip())
            self.keyword_table.setItem(i, 1, weight_item)
        if end_index < len(rows):
            QTimer.singleShot(0, lambda rows=rows, idx=end_index, tok=token: self._fill_keyword_batch(rows, idx, tok, batch_size))
            return
        self.keyword_table.setSortingEnabled(True)
        self.keyword_table.setUpdatesEnabled(True)
        self.keyword_table.setColumnWidth(1, 96)

    def _fill_list_batch(self, widget, rows, start_index, token_attr, token, batch_size=120):
        if token != getattr(self, token_attr):
            return
        end_index = min(start_index + batch_size, len(rows))
        widget.addItems(rows[start_index:end_index])
        if end_index < len(rows):
            QTimer.singleShot(0, lambda w=widget, r=rows, idx=end_index, attr=token_attr, tok=token: self._fill_list_batch(w, r, idx, attr, tok, batch_size))
            return
        widget.setUpdatesEnabled(True)

    def _fill_user_batch(self, rows, start_index, token, batch_size=18):
        if token != self._user_fill_token or not hasattr(self, 'user_table'):
            return
        end_index = min(start_index + batch_size, len(rows))
        for i in range(start_index, end_index):
            uid, username, role, created, last_login, is_active = rows[i]
            
            # 列：复选框
            checkbox = QTableWidgetItem()
            checkbox.setFlags(checkbox.flags() & ~Qt.ItemIsEditable)
            checkbox.setCheckState(Qt.Unchecked)
            self.user_table.setItem(i, 0, checkbox)
            
            # -5列：用户信息
            self.user_table.setItem(i, 1, QTableWidgetItem(username))
            self.user_table.setItem(i, 2, QTableWidgetItem(role))
            self.user_table.setItem(i, 3, QTableWidgetItem(created if created else ""))
            self.user_table.setItem(i, 4, QTableWidgetItem(last_login if last_login else ""))
            status_item = QTableWidgetItem("启用" if is_active else "禁用")
            status_item.setForeground(QBrush(QColor("green" if is_active else "red")))
            self.user_table.setItem(i, 5, status_item)
            
            # 列（隐藏）：存储ID
            self.user_table.setItem(i, 7, QTableWidgetItem(str(uid)))

            btn_widget = QWidget()
            btn_widget.setStyleSheet("background-color: transparent;")
            btn_layout = QHBoxLayout(btn_widget)
            btn_layout.setContentsMargins(4, 4, 4, 4)
            btn_layout.setSpacing(0)
            btn_layout.setAlignment(Qt.AlignCenter)

            btn_widget.setMinimumSize(112, 42)
            op_btn = create_menu_button("操作", width=86, height=34)
            menu = polish_menu(QMenu(self))

            if self._can_manage_user_role(role):
                action_edit = menu.addAction("编辑")
                action_edit.triggered.connect(lambda ch, current_uid=uid: self.edit_user(current_uid))
                if role != 'super_admin':
                    action_toggle = menu.addAction("禁用" if is_active else "启用")
                    action_toggle.triggered.connect(lambda ch, current_uid=uid: self.toggle_user(current_uid))
                    action_delete = menu.addAction("删除")
                    action_delete.triggered.connect(lambda ch, current_uid=uid: self.delete_user(current_uid))

            if menu.actions():
                op_btn.setMenu(menu)
            else:
                op_btn.setEnabled(False)
                op_btn.setText('只读')
            btn_layout.addWidget(op_btn)
            self.user_table.setCellWidget(i, 6, btn_widget)

        if end_index < len(rows):
            QTimer.singleShot(0, lambda current_rows=rows, idx=end_index, current_token=token: self._fill_user_batch(current_rows, idx, current_token, batch_size))
            return
        self.user_table.setUpdatesEnabled(True)

    @staticmethod
    def _parse_feature_description(description):
        raw_text = str(description or '').strip()
        meta = {'title': '', 'reason': '', 'raw': raw_text}
        if not raw_text:
            return meta
        try:
            payload = json.loads(raw_text)
        except (TypeError, ValueError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, dict):
            meta['title'] = str(payload.get('title') or '').strip()
            meta['reason'] = str(payload.get('reason') or payload.get('note') or '').strip()
            return meta
        meta['reason'] = raw_text
        return meta

    @staticmethod
    def _build_feature_description(note_text):
        note_text = str(note_text or '').strip()
        if not note_text:
            return None
        return json.dumps({'reason': note_text}, ensure_ascii=False)

    def _make_feature_list_item(self, value, description, feature_label='条目'):
        import json as _json
        raw_value = str(value or '').strip()
        display_value = raw_value
        
        if raw_value.startswith('{') and '"reason"' in raw_value:
            try:
                parsed = _json.loads(raw_value)
                if isinstance(parsed, dict):
                    display_value = parsed.get('url', parsed.get('domain',
                                      parsed.get('value', f"[{parsed.get('reason', '未知')}]")))
            except (ValueError, TypeError):
                pass
        
        meta = self._parse_feature_description(description)
        item = QListWidgetItem(display_value)
        item.setData(Qt.UserRole, raw_value)
        tooltip_lines = [f'{feature_label}: {display_value}']
        if raw_value != display_value:
            tooltip_lines.append(f'原始数据: {raw_value[:80]}')
        if meta.get('title'):
            tooltip_lines.append(f'网站标题: {meta["title"]}')
        if meta.get('reason'):
            tooltip_lines.append(f'风险原因: {meta["reason"]}')
        item.setToolTip('\n'.join(tooltip_lines))
        return item

    def _raw_list_item_value(self, item):
        if item is None:
            return ''
        raw_value = item.data(Qt.UserRole) if hasattr(item, 'data') else None
        if raw_value:
            return str(raw_value)
        return item.text().split('  |  ', 1)[0].strip()

    def _register_feature_list_view(self, key, count_label, summary_label, prev_btn, next_btn, page_label, default_limit=500):
        self._feature_list_views[key] = {
            'count_label': count_label,
            'summary_label': summary_label,
            'prev_btn': prev_btn,
            'next_btn': next_btn,
            'page_label': page_label,
            'default_limit': max(1, int(default_limit or 500)),
            'limit': max(1, int(default_limit or 500)),
            'page_index': 0,
        }

    def _reset_feature_list_view(self, key):
        view = self._feature_list_views.get(key)
        if view:
            view['page_index'] = 0

    def _change_feature_list_page(self, key, delta, callback):
        view = self._feature_list_views.get(key)
        if not view:
            callback()
            return
        next_index = max(0, int(view.get('page_index', 0)) + int(delta or 0))
        if next_index == int(view.get('page_index', 0)):
            return
        view['page_index'] = next_index
        callback()

    def _build_feature_search_row(self, placeholder, accent_hex, accent_rgba, callback, view_key=None):
        row = QHBoxLayout()
        row.setSpacing(8)
        count_label = QLabel('0')
        count_label.setStyleSheet(f'color:{accent_hex};font-size:12px;font-weight:700;background:transparent;')
        row.addWidget(count_label)
        row.addStretch()
        search_input = QLineEdit()
        search_input.setPlaceholderText(placeholder)
        search_input.setClearButtonEnabled(True)
        search_input.setMinimumWidth(240)
        search_input.setStyleSheet(f"""
            QLineEdit {{
                background-color: rgba(255, 255, 255, 0.04);
                border: 1px solid {accent_rgba};
                border-radius: 7px;
                padding: 6px 10px;
                color: white;
            }}
            QLineEdit:focus {{
                border: 1px solid {accent_hex};
            }}
        """)
        if view_key:
            search_input.textChanged.connect(lambda *_: (self._reset_feature_list_view(view_key), callback()))
        else:
            search_input.textChanged.connect(callback)
        row.addWidget(search_input)
        return row, search_input, count_label

    def _build_feature_footer_row(self, key, accent_hex, callback):
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addStretch()
        summary_label = QLabel('当前显示 0 / 0')
        summary_label.setStyleSheet(f'color:{accent_hex};font-size:12px;font-weight:700;background:transparent;')
        row.addWidget(summary_label)
        prev_btn = self._create_button('上一', 90, 28, lambda: self._change_feature_list_page(key, -1, callback))
        row.addWidget(prev_btn)
        page_label = QLabel('1 / 1')
        page_label.setStyleSheet(f'color:{accent_hex};font-size:12px;font-weight:700;background:transparent;')
        row.addWidget(page_label)
        next_btn = self._create_button('下一', 90, 28, lambda: self._change_feature_list_page(key, 1, callback))
        row.addWidget(next_btn)
        return row, summary_label, prev_btn, next_btn, page_label

    def _filter_feature_rows(self, rows, query_text):
        keyword = str(query_text or '').strip().lower()
        if not keyword:
            return list(rows or [])
        filtered = []
        for value, description in rows or []:
            haystack = f'{value or ""} {description or ""}'.lower()
            if keyword in haystack:
                filtered.append((value, description))
        return filtered

    def _compose_feature_search_where(self, base_where, query_text):
        keyword = str(query_text or '').strip().lower()
        params = []
        where_sql = str(base_where or '').strip()
        if keyword:
            where_sql += " AND (LOWER(feature_value) LIKE ? OR LOWER(COALESCE(description, '')) LIKE ?)"
            like_value = f'%{keyword}%'
            params.extend([like_value, like_value])
        return where_sql, params

    def _query_feature_page_rows(self, base_where, query_text='', order_sql='ORDER BY feature_value COLLATE NOCASE', limit=500, page_index=0):
        effective_limit = max(1, int(limit or 500))
        safe_page_index = max(0, int(page_index or 0))
        where_sql, params = self._compose_feature_search_where(base_where, query_text)
        count_sql = f"SELECT COUNT(*) FROM feature_library {where_sql}"
        rows_sql = f"""
            SELECT feature_value, description
            FROM feature_library
            {where_sql}
            {order_sql}
            LIMIT ? OFFSET ?
        """
        with sqlite3.connect(DB_PATH, timeout=15.0) as conn:
            conn.execute('PRAGMA busy_timeout=15000')
            cursor = conn.cursor()
            cursor.execute(count_sql, params)
            total_count = int((cursor.fetchone() or [0])[0] or 0)
            total_pages = max(1, (total_count + effective_limit - 1) // effective_limit) if total_count else 1
            safe_page_index = min(safe_page_index, total_pages - 1)
            offset = safe_page_index * effective_limit
            cursor.execute(rows_sql, [*params, effective_limit, offset])
            rows = cursor.fetchall()
        return rows, total_count, safe_page_index, total_pages

    def _populate_feature_list_widget(self, widget, rows, feature_label, count_label=None, limit=500, view_key=None, total_count=None, page_index=None):
        if not hasattr(widget, 'clear') or not hasattr(widget, 'addItem'):
            return
        if hasattr(widget, 'setUpdatesEnabled'):
            widget.setUpdatesEnabled(False)
        widget.clear()
        if hasattr(widget, 'blockSignals'):
            widget.blockSignals(True)
        effective_limit = max(1, int(limit or 500))
        view = self._feature_list_views.get(view_key) if view_key else None
        if view:
            effective_limit = max(1, int(view.get('limit', view.get('default_limit', effective_limit))))
        resolved_page_index = max(0, int(page_index if page_index is not None else (view.get('page_index', 0) if view else 0)))
        if total_count is None:
            total_count = len(rows or [])
            total_pages = max(1, (total_count + effective_limit - 1) // effective_limit) if total_count else 1
            if resolved_page_index >= total_pages:
                resolved_page_index = max(0, total_pages - 1)
                if view is not None:
                    view['page_index'] = resolved_page_index
            start = resolved_page_index * effective_limit
            end = start + effective_limit
            visible_rows = list((rows or [])[start:end])
        else:
            total_count = max(0, int(total_count or 0))
            total_pages = max(1, (total_count + effective_limit - 1) // effective_limit) if total_count else 1
            if resolved_page_index >= total_pages:
                resolved_page_index = max(0, total_pages - 1)
            if view is not None:
                view['page_index'] = resolved_page_index
            start = resolved_page_index * effective_limit
            visible_rows = list(rows or [])
        
        for value, description in visible_rows:
            widget.addItem(self._make_feature_list_item(value, description, feature_label))
        if hasattr(widget, 'blockSignals'):
            widget.blockSignals(False)
        if hasattr(widget, 'setUpdatesEnabled'):
            widget.setUpdatesEnabled(True)
        widget.updateGeometry()
        if widget.parent():
            widget.parent().update()

        if count_label is not None:
            if total_count > len(visible_rows):
                count_label.setText(f'匹配 {total_count} 条，当前显示 {len(visible_rows)} 条')
            else:
                count_label.setText(f'{total_count} 条')
        if total_count > len(visible_rows):
            widget.setToolTip(
                f'{feature_label} {total_count} 条，当前显示 {start + 1}-{min(total_count, start + len(visible_rows))} 条'
            )
        else:
            widget.setToolTip(f'{feature_label} {total_count} 条')
        if view:
            summary_label = view.get('summary_label')
            prev_btn = view.get('prev_btn')
            next_btn = view.get('next_btn')
            page_label = view.get('page_label')
            if summary_label is not None:
                if total_count:
                    summary_label.setText(
                        f'当前显示 {start + 1}-{min(total_count, start + len(visible_rows))} / {total_count} '
                    )
                else:
                    summary_label.setText('暂无匹配结果')
            if page_label is not None:
                page_label.setText(f'{resolved_page_index + 1} / {total_pages}')
            if prev_btn is not None:
                prev_btn.setEnabled(total_count > 0 and resolved_page_index > 0)
            if next_btn is not None:
                next_btn.setEnabled(total_count > 0 and (resolved_page_index + 1) < total_pages)
        return visible_rows

    def _copy_feature_item_value(self, item):
        value = self._raw_list_item_value(item)
        if not value:
            return
        value = self._coerce_feature_value_for_detection(value)
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(value)

    def _coerce_feature_value_for_detection(self, value):
        text = str(value or '').strip()
        if not text or '://' not in text:
            return text
        lowered = text.lower()
        if lowered.startswith(('http://', 'https://')):
            return text
        try:
            parsed = urllib.parse.urlsplit(text)
        except Exception:
            return text
        host = str(parsed.hostname or '').strip()
        if not host:
            return text
        netloc = host
        try:
            if parsed.port:
                netloc = f'{host}:{parsed.port}'
        except ValueError:
            return text
        path = parsed.path or '/'
        if path != '/' and path.endswith('/'):
            path = path.rstrip('/')
        return urllib.parse.urlunsplit(('http', netloc, path, parsed.query, ''))

    def _show_feature_list_menu(self, widget, pos, delete_callback=None):
        item = widget.itemAt(pos) if widget is not None else None
        if item is None:
            return
        menu = QMenu(self)
        copy_action = menu.addAction('复制')
        copy_action.triggered.connect(lambda: self._copy_feature_item_value(item))
        if callable(delete_callback):
            delete_action = menu.addAction('删除')
            delete_action.triggered.connect(lambda: delete_callback(item))
        menu.exec(widget.viewport().mapToGlobal(pos))

    def _bind_feature_list_interactions(self, widget, delete_callback=None):
        if widget is None:
            return
        widget.setContextMenuPolicy(Qt.CustomContextMenu)
        widget.itemClicked.connect(self._copy_feature_item_value)
        widget.customContextMenuRequested.connect(
            lambda pos, current_widget=widget, current_delete=delete_callback: self._show_feature_list_menu(
                current_widget,
                pos,
                current_delete,
            )
        )

    def _selected_shortcut_action(self):
        current_item = self.shortcut_table.currentItem() if hasattr(self, 'shortcut_table') else None
        if current_item is not None:
            action = current_item.data(Qt.UserRole)
            if action:
                return str(action)
        for item in getattr(self.shortcut_table, 'selectedItems', lambda: [])():
            action = item.data(Qt.UserRole)
            if action:
                return str(action)
        return ''

    def refresh_theme_styles(self):
        mode = self.theme_mode_combo.currentData() if hasattr(self, 'theme_mode_combo') else None
        accent_name = self.theme_accent_combo.currentData() if hasattr(self, 'theme_accent_combo') else None
        tokens = theme_palette(mode=mode, accent=accent_name)
        palette_mode = tokens.get('mode', 'dark')
        accent = tokens.get('accent', '#28c9ff')
        accent_soft = tokens.get('accent_soft', 'rgba(40, 201, 255, 0.722)')
        window_bg = tokens.get('window_bg', '#07111f')
        panel_bg = tokens.get('panel', 'rgba(5, 18, 35, 0.878)')
        card_bg = tokens.get('surface', 'rgba(9, 27, 48, 0.961)')
        menu_bg = tokens.get('menu_bg', card_bg)
        text_main = tokens.get('text', '#eef8ff')
        text_dim = tokens.get('text_dim', '#9dbddd')
        secondary_text = '#415c76' if palette_mode == 'light' else text_dim
        header_bg = tokens.get('header_bg', card_bg)
        header_text = tokens.get('header_text', accent)
        self.setStyleSheet(f'background:{window_bg};')
        for combo in self.findChildren(QComboBox):
            self._polish_combo(combo, tokens, min_width=180)

        if hasattr(self, 'tab_widget'):
            self.tab_widget.setStyleSheet(
                f"QTabWidget{{background-color:transparent;}}"
                f"QTabWidget::pane{{background-color:{panel_bg};border:none;border-radius:18px;}}"
                f"QTabBar::tab{{background-color:{card_bg};color:{text_dim};padding:10px 20px;border-radius:12px;margin-right:6px;border:none;}}"
                f"QTabBar::tab:selected{{background-color:{accent_soft};color:#ffffff;font-weight:800;border:none;}}"
                f"QTabBar::tab:hover{{border:none;color:{text_main};}}"
            )

        group_style = (
            f"QGroupBox{{color:{accent};font-weight:bold;border:none;border-radius:14px;"
            f"margin-top:10px;padding-top:12px;background-color:{panel_bg};}}"
            "QGroupBox::title{subcontrol-origin:margin;left:12px;padding:0 6px;}"
            f"QLabel{{color:{text_main};background-color:transparent;font-size:13px;}}"
            f"QCheckBox{{color:{text_main};spacing:8px;font-size:13px;background-color:transparent;}}"
        )
        for group in self.findChildren(QGroupBox):
            group.setStyleSheet(group_style)

        checkbox_style = get_checkbox_style(text_main)
        for checkbox in self.findChildren(QCheckBox):
            checkbox.setStyleSheet(checkbox_style)

        spin_style = (
            f"background-color:{card_bg};color:{text_main};border:1px solid transparent;"
            "border-radius:12px;padding:7px 10px;font-size:13px;font-weight:700;"
        )
        for spin in (
            getattr(self, 'similarity_threshold', None),
            getattr(self, 'weight_offline', None),
            getattr(self, 'weight_online', None),
            getattr(self, 'weight_ai', None),
            getattr(self, 'weight_multimodal', None),
            getattr(self, 'weight_behavior', None),
            getattr(self, 'weight_adaptive', None),
            getattr(self, 'weight_graph', None),
            getattr(self, 'ai_context_length', None),
            getattr(self, 'core_wait_spin', None),
            getattr(self, 'extended_wait_spin', None),
            getattr(self, 'api_timeout_spin', None),
            getattr(self, 'thread_workers_spin', None),
            getattr(self, 'connection_pool_spin', None),
            getattr(self, 'playwright_timeout_spin', None),
        ):
            if spin is not None:
                spin.setMinimumHeight(40)
                spin.setMinimumWidth(280)
                spin.setStyleSheet(
                    f"QAbstractSpinBox{{{spin_style}}}"
                    f"QAbstractSpinBox::up-button,QAbstractSpinBox::down-button{{width:24px;border:none;background:transparent;}}"
                    f"QAbstractSpinBox::up-arrow,QAbstractSpinBox::down-arrow{{width:10px;height:10px;}}"
                )

        for line_edit in self.findChildren(QLineEdit):
            line_edit.setMinimumHeight(38)
            line_edit.setStyleSheet(
                f"QLineEdit{{background-color:{card_bg};color:{text_main};border:1px solid transparent;"
                "border-radius:10px;padding:8px 10px;font-size:13px;}"
                f"QLineEdit:focus{{border:1px solid {accent_soft};background-color:{panel_bg};}}"
            )

        for list_widget in self.findChildren(QListWidget):
            list_widget.setStyleSheet(
                f"QListWidget{{background-color:{card_bg};color:{text_main};border:none;"
                "border-radius:14px;padding:6px;font-size:13px;}"
                f"QListWidget::item{{padding:8px 10px;border-radius:8px;}}"
                f"QListWidget::item:selected{{background-color:{accent_soft};color:#ffffff;}}"
                f"QListWidget::item:hover{{background-color:{panel_bg};}}"
            )

        for table in self.findChildren(QTableWidget):
            table.setStyleSheet(
                f"QTableWidget{{background-color:{card_bg};color:{text_main};border:none;"
                f"border-radius:16px;gridline-color:rgba(255,255,255,12);alternate-background-color:{panel_bg};font-size:13px;}}"
                f"QHeaderView::section{{background-color:{header_bg};color:{header_text};border:none;"
                f"padding:10px 8px;font-size:13px;font-weight:800;}}"
                f"QTableWidget::item:selected{{background-color:{accent_soft};color:#ffffff;}}"
                "QTableCornerButton::section{border:none;}"
            )

        label_style = f"color:{text_main};font-size:13px;background-color:transparent;"
        for label in self.findChildren(QLabel):
            if label.parent() in {getattr(self, 'theme_mode_combo', None), getattr(self, 'theme_accent_combo', None)}:
                continue
            if label.text().endswith(':') or '参数' in label.text() or '设置' in label.text():
                label.setStyleSheet(label_style)

        button_style = (
            f"QPushButton{{background-color:{card_bg};color:{text_main};border:1px solid transparent;"
            "border-radius:12px;padding:8px 16px;font-size:13px;font-weight:700;}"
            f"QPushButton:hover{{border-color:transparent;background-color:{panel_bg};}}"
            f"QPushButton:pressed{{background-color:{accent_soft};color:#ffffff;}}"
        )
        for button in self.findChildren(QPushButton):
            if isinstance(button, HoverLiftButton):
                continue
            button.setStyleSheet(button_style)

        for button in self.findChildren(HoverLiftButton):
            button.update()

        if hasattr(self, 'save_feedback_label'):
            self.save_feedback_label.setStyleSheet(f'color:{secondary_text};font-size:12px;background-color:transparent;font-weight:700;')
        if hasattr(self, 'detect_profile_label'):
            self.detect_profile_label.setStyleSheet(
                f'background-color:{card_bg};color:{text_main};border:1px solid transparent;'
                'border-radius:12px;padding:10px 14px;font-size:13px;font-weight:700;line-height:1.5;'
            )
            self.detect_profile_label.setMinimumHeight(64)
        if hasattr(self, 'reference_summary_label'):
            self.reference_summary_label.setStyleSheet(f'color:{text_main};font-size:13px;font-weight:800;background:transparent;')
        if hasattr(self, 'performance_summary_label'):
            self.performance_summary_label.setStyleSheet(f'color:{secondary_text};font-size:12px;font-weight:700;background:transparent;')

    def _info(self, title, text, informative_text='', detailed_text=''):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Information)
        if informative_text:
            box.setInformativeText(informative_text)
        if detailed_text:
            box.setDetailedText(detailed_text)
        polish_message_box(box)
        return box.exec_()

    def _warn(self, title, text, informative_text='', detailed_text=''):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Warning)
        if informative_text:
            box.setInformativeText(informative_text)
        if detailed_text:
            box.setDetailedText(detailed_text)
        polish_message_box(box)
        return box.exec_()

    def _error(self, title, text, informative_text='', detailed_text=''):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Critical)
        if informative_text:
            box.setInformativeText(informative_text)
        if detailed_text:
            box.setDetailedText(detailed_text)
        polish_message_box(box)
        return box.exec_()

    def _confirm(self, title, text, informative_text='', detailed_text=''):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Question)
        box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        if informative_text:
            box.setInformativeText(informative_text)
        if detailed_text:
            box.setDetailedText(detailed_text)
        polish_message_box(box)
        return box.exec_() == QMessageBox.Yes

    def _apply_theme_runtime(self, mode, accent, preview=False):
        window = self.window()
        runtime_preview = getattr(window, 'preview_runtime_theme', None)
        runtime_apply = getattr(window, 'apply_runtime_theme', None)
        if preview and callable(runtime_preview):
            runtime_preview(mode, accent)
            return
        if callable(runtime_apply):
            runtime_apply(mode, accent)
            return
        app = QApplication.instance()
        if app is not None:
            apply_theme(app, theme_name=mode, accent=accent)

    def _normalize_detection_profile(self, profile):
        profile_value = str(profile or 'full').strip().lower()
        if profile_value not in {'quick', 'full', 'online', 'offline'}:
            profile_value = 'full'
        return profile_value

    def _detection_profile_text(self, profile):
        profile_value = self._normalize_detection_profile(profile)
        mapping = {
            'full': '全量模式（核心结果先返回，扩展结果后台补充）',
            'quick': '快速模式（只返回核心离线/在线结果，不等待扩展分析）',
            'online': '在线模式（只调用在线情报源，适合快速核验网站标题、IP 与外部信誉）',
            'offline': '离线模式（只使用本地规则、关键词、相似度和白名单，速度最快且不依赖联网）',
        }
        return mapping.get(profile_value, mapping['full'])

    def _populate_detection_profile_options(self):
        if not hasattr(self, 'detect_profile_combo'):
            return
        self.detect_profile_combo.blockSignals(True)
        self.detect_profile_combo.clear()
        self.detect_profile_combo.addItem('全量模式', 'full')
        self.detect_profile_combo.addItem('快速模', 'quick')
        self.detect_profile_combo.addItem('在线模式', 'online')
        self.detect_profile_combo.addItem('离线模式', 'offline')
        self.detect_profile_combo.blockSignals(False)

    def _on_detection_profile_changed(self):
        if not hasattr(self, 'detect_profile_combo'):
            return
        self.detection_profile = self._normalize_detection_profile(self.detect_profile_combo.currentData())
        if hasattr(self, 'detect_profile_label'):
            self.detect_profile_label.setText(self._detection_profile_text(self.detection_profile))

    def _polish_combo(self, combo, tokens, min_width=180):
        if combo is None:
            return
        accent = tokens.get('accent', '#28c9ff')
        surface = tokens.get('surface', tokens.get('panel', 'rgba(9, 27, 48, 0.96)'))
        panel_bg = tokens.get('panel', 'rgba(5, 18, 35, 0.88)')
        text_main = tokens.get('text', '#eef8ff')
        combo.setMinimumHeight(40)
        combo.setMinimumWidth(max(combo.minimumWidth(), min_width))
        view = combo.view()
        if view is None or not isinstance(view, QListView):
            view = QListView(combo)
            combo.setView(view)
        combo.setStyleSheet(normalize_stylesheet(
            f"QComboBox{{background-color:{surface};color:{text_main};border:1px solid {accent};"
            "border-radius:12px;padding:8px 14px 8px 12px;font-size:13px;font-weight:700;}"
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

    def _detector_signature_from_config(self, config):
        detection = config['Detection'] if 'Detection' in config else {}
        settings = config['Settings'] if 'Settings' in config else {}
        engines = config['Engines'] if 'Engines' in config else {}
        engine_items = tuple(
            (key, str(engines.get(f'{key}_enabled', 'True')).strip().lower())
            for key in sorted(getattr(self, 'engine_checks', {}).keys())
        )
        return (
            round(float(detection.get('similarity_threshold', 0.8)), 4),
            round(float(detection.get('weight_offline', 0.3)), 4),
            round(float(detection.get('weight_online', 0.4)), 4),
            round(float(detection.get('weight_ai', 0.3)), 4),
            int(detection.get('ai_context_length', 512)),
            self._normalize_detection_profile(settings.get('detection_profile', 'full')),
            engine_items,
        )

    def _current_detector_signature(self):
        engine_items = tuple(
            (key, str(cb.isChecked()).lower())
            for key, cb in sorted(getattr(self, 'engine_checks', {}).items())
        )
        return (
            round(float(self.similarity_threshold.value()), 4),
            round(float(self.weight_offline.value()), 4),
            round(float(self.weight_online.value()), 4),
            round(float(self.weight_ai.value()), 4),
            int(self.ai_context_length.value()),
            getattr(self, 'detection_profile', 'full'),
            engine_items,
        )

    def _update_theme_accent_options(self, mode):
        presets = available_theme_presets()
        mode_value = self.theme_mode_combo.currentData() if hasattr(self, 'theme_mode_combo') and self.theme_mode_combo.currentData() else str(mode).strip().lower()
        current = self.theme_accent_combo.currentData() if hasattr(self, 'theme_accent_combo') else ''
        accents = presets.get(str(mode_value).strip().lower(), [])
        self.theme_accent_combo.blockSignals(True)
        self.theme_accent_combo.clear()
        for accent in accents:
            self.theme_accent_combo.addItem(self._accent_label(accent), accent)
        index = self.theme_accent_combo.findData(current)
        if index < 0 and accents:
            index = 0
        if index >= 0:
            self.theme_accent_combo.setCurrentIndex(index)
        self.theme_accent_combo.blockSignals(False)

    def init_ui(self):
        """初始化设置页面UI布局"""
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(15, 15, 15, 15)

        self.tab_widget = QTabWidget()
        self.tab_widget.setObjectName('ConfigTabs')
        self.tab_widget.setStyleSheet('QTabWidget::pane{background:transparent;border:none;}QTabBar::tab{padding:10px 18px;margin-right:6px;}')
        main_layout.addWidget(self.tab_widget)

        self._lazy_tabs = {}
        self._lazy_pages_ready = set()

        self.whitelist_page = None
        self.settings_page = None
        self.template_library_page = None
        self.keyword_page = None
        self.api_page = None
        self.user_page = None

        self._add_lazy_tab('settings', self.settings_page, '\u68c0\u6d4b\u8bbe\u7f6e', self._create_settings_page)
        if self.role in ('admin', 'super_admin'):
            self._add_lazy_tab('template_library', self.template_library_page, '多模态模板库', self._create_template_library_page)
            self._add_lazy_tab('whitelist', self.whitelist_page, '\u9ed1\u767d\u540d\u5355', self._create_whitelist_page)
            self._add_lazy_tab('keyword', self.keyword_page, '\u5173\u952e\u5b57\u5e93', self._create_keyword_page)
            if self.include_user_management_tab:
                self._add_lazy_tab('user', self.user_page, '\u7528\u6237\u7ba1\u7406', self._create_user_page)
            if self.include_api_tab and self.role == 'super_admin':
                self._add_lazy_tab('api', self.api_page, 'API\u5bc6\u94a5', self._create_api_page)

        bottom_layout = QHBoxLayout()
        bottom_layout.addStretch()
        main_layout.addLayout(bottom_layout)

        settings_index = next((i for i in range(self.tab_widget.count()) if self.tab_widget.tabText(i) == '\u68c0\u6d4b\u8bbe\u7f6e'), 0)
        self.tab_widget.setCurrentIndex(settings_index)
        self.tab_widget.currentChanged.connect(self.on_tab_changed)

    def _add_lazy_tab(self, key, page, title, builder):
        widget = page if page is not None else self._create_lazy_placeholder(title)
        self.tab_widget.addTab(widget, title)
        self._lazy_tabs[key] = {'title': title, 'builder': builder}
        if page is not None:
            self._lazy_pages_ready.add(key)

    def _create_lazy_placeholder(self, title):
        holder = QWidget()
        layout = QVBoxLayout(holder)
        layout.setContentsMargins(18, 18, 18, 18)
        label = QLabel(f'\u6b63\u5728\u51c6\u5907{title}...')
        label.setStyleSheet('color:#9dbddd;background:transparent;font-size:13px;')
        layout.addWidget(label)
        layout.addStretch()
        return holder

    def _create_template_library_page(self):
        from intelligence_page import IntelligencePage

        username = getattr(self.main_window, 'username', '')
        return IntelligencePage(
            username,
            self.role,
            self,
            visible_sections=('template',),
            default_section='template',
        )

    def _schedule_lazy_tab(self, key, delay=0):
        if key in self._lazy_pages_ready or key in self._lazy_tab_building:
            return
        self._lazy_tab_building.add(key)

        def build():
            self._lazy_tab_building.discard(key)
            self._ensure_lazy_tab(key)

        QTimer.singleShot(max(0, int(delay)), build)

    def _schedule_visible_lazy_tab(self, key, delay=0):
        if key in self._lazy_pages_ready or key in self._lazy_tab_building:
            return
        self._lazy_tab_building.add(key)

        def build():
            self._lazy_tab_building.discard(key)
            if not self.isVisible():
                return
            self._ensure_lazy_tab(key)

        QTimer.singleShot(max(0, int(delay)), build)

    def _ensure_lazy_tab(self, key):
        info = self._lazy_tabs.get(key)
        if not info or key in self._lazy_pages_ready:
            return getattr(self, f'{key}_page', None)
        builder = info.get('builder')
        if builder is None:
            self._lazy_pages_ready.add(key)
            return getattr(self, f'{key}_page', None)
        page = builder()
        setattr(self, f'{key}_page', page)
        index = next((i for i in range(self.tab_widget.count()) if self.tab_widget.tabText(i) == info['title']), -1)
        if index >= 0:
            current = self.tab_widget.currentIndex()
            self.tab_widget.blockSignals(True)
            self.tab_widget.removeTab(index)
            self.tab_widget.insertTab(index, page, info['title'])
            self.tab_widget.blockSignals(False)
            if current == index:
                self.tab_widget.setCurrentIndex(index)
        self._lazy_pages_ready.add(key)
        if key == 'settings':
            self._apply_loaded_config()
            self._apply_extension_only_mode()
            if self.isVisible():
                self._schedule_settings_runtime_refresh(80)
        self._schedule_style_refresh(0)
        return page

    def on_tab_changed(self, index):
        title = self.tab_widget.tabText(index)
        current_page = self.tab_widget.widget(index)
        if title == '\u68c0\u6d4b\u8bbe\u7f6e':
            if 'settings' not in self._lazy_pages_ready:
                if not self.isVisible():
                    return
                self._schedule_lazy_tab('settings', 0)
                return
            current_page = self.settings_page or current_page
        elif title == '多模态模板库':
            if 'template_library' not in self._lazy_pages_ready:
                if not self.isVisible():
                    return
                self._schedule_lazy_tab('template_library', 0)
                return
            current_page = self.template_library_page or current_page
        elif title == '\u9ed1\u767d\u540d\u5355':
            if 'whitelist' not in self._lazy_pages_ready:
                if not self.isVisible():
                    return
                self._schedule_lazy_tab('whitelist', 0)
                return
            current_page = self.whitelist_page or current_page
        elif title == '\u5173\u952e\u5b57\u5e93':
            if 'keyword' not in self._lazy_pages_ready:
                if not self.isVisible():
                    return
                self._schedule_lazy_tab('keyword', 0)
                return
            current_page = self.keyword_page or current_page
        elif title == 'API\u5bc6\u94a5':
            if 'api' not in self._lazy_pages_ready:
                if not self.isVisible():
                    return
                self._schedule_lazy_tab('api', 0)
                return
            current_page = self.api_page or current_page
        elif self.include_user_management_tab and title == '\u7528\u6237\u7ba1\u7406':
            if 'user' not in self._lazy_pages_ready:
                if not self.isVisible():
                    return
                self._schedule_lazy_tab('user', 0)
                return
            current_page = self.user_page or current_page

        if current_page is getattr(self, 'keyword_page', None) and not self._keywords_loaded:
            self._keywords_loaded = True
            QTimer.singleShot(0, self.load_keywords)
        elif current_page is getattr(self, 'whitelist_page', None):
            self._schedule_whitelist_blacklist_load()
        elif current_page is getattr(self, 'api_page', None) and not self._api_loaded:
            self._api_loaded = True
            QTimer.singleShot(0, self.load_api_keys)
        elif self.include_user_management_tab and current_page is getattr(self, 'user_page', None) and not self._users_loaded:
            self._users_loaded = True
            QTimer.singleShot(0, self.load_users)

    def _create_button(self, text, width, height, callback=None):
        btn = QPushButton(text)
        btn.setFixedSize(width, height)
        if callback:
            btn.clicked.connect(callback)
        return btn

    def _schedule_whitelist_blacklist_load(self):
        import threading as _threading
        
        if not self._whitelist_loaded:
            self._whitelist_loaded = True
            QTimer.singleShot(50, self.load_whitelist)
        
        def _load_remaining():
            if not self._blacklist_loaded:
                self._blacklist_loaded = True
                QTimer.singleShot(0, self.load_blacklist)
            QTimer.singleShot(200, self._load_blacklist_url_deferred)
            QTimer.singleShot(400, self._load_blacklist_domain_deferred)

        QTimer.singleShot(300, _load_remaining)

    def _load_blacklist_url_deferred(self):
        if not getattr(self, '_blacklist_url_loaded', True):
            self._blacklist_url_loaded = True
            self.load_blacklist_url()

    def _load_blacklist_domain_deferred(self):
        if not getattr(self, '_blacklist_domain_loaded', True):
            self._blacklist_domain_loaded = True
            self.load_blacklist_domain()

    def _reference_counts(self):
        counts = {
            'keywords': len(self._keyword_rows_cache) if isinstance(self._keyword_rows_cache, list) else None,
            'whitelist': len(self._whitelist_cache) if isinstance(self._whitelist_cache, list) else None,
            'blacklist': len(self._blacklist_cache) if isinstance(self._blacklist_cache, list) else None,
            'history': None,
        }
        try:
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                if counts['keywords'] is None:
                    cursor.execute(
                        """
                        SELECT COUNT(*)
                        FROM feature_library
                        WHERE feature_type = 'keyword' AND risk_weight > 0
                        """
                    )
                    counts['keywords'] = int(cursor.fetchone()[0] or 0)
                if counts['whitelist'] is None:
                    cursor.execute(
                        "SELECT COUNT(*) FROM feature_library WHERE feature_type='domain' AND risk_weight < 0"
                    )
                    counts['whitelist'] = int(cursor.fetchone()[0] or 0)
                if counts['blacklist'] is None:
                    cursor.execute(
                        """
                        SELECT COUNT(*)
                        FROM feature_library
                        WHERE (feature_type='keyword' AND risk_weight>0.7) OR feature_type='regex'
                        """
                    )
                    counts['blacklist'] = int(cursor.fetchone()[0] or 0)
                cursor.execute("SELECT COUNT(*) FROM detection_history")
                counts['history'] = int(cursor.fetchone()[0] or 0)
        except (sqlite3.Error, OSError) as exc:
            print(f'[WARN] load reference counts failed: {exc}')
        return counts

    def _baseline_sample_count(self):
        baseline_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'cache', 'effect_baseline_samples.json'
        )
        try:
            with open(baseline_path, 'r', encoding='utf-8') as handle:
                payload = json.load(handle)
            return len(payload) if isinstance(payload, list) else 0
        except (json.JSONDecodeError, OSError):
            return 0

    @staticmethod
    def _friendly_metric_name(name):
        mapping = {
            'boot_to_workspace': '启动进入主界',
            'detect': '检测首个结果返',
            'history': '历史',
            'config': '设置',
            'stats': '统计',
            'sandbox': '安全沙箱',
            'intelligence': '智能分析',
            'home': '返回首页',
            'home_return': '返回首页',
        }
        key = str(name or '').strip()
        return mapping.get(key, key or '当前页面')

    @staticmethod
    def _friendly_report_name(path):
        return os.path.basename(str(path or '')).strip() or '未生成报告文'

    def _parse_regression_payload(self, output_text):
        text = str(output_text or '').strip()
        candidates = [text]
        if text:
            lines = text.splitlines()
            for index in range(len(lines)):
                candidates.append('\n'.join(lines[index:]).strip())
            candidates.append(lines[-1].strip())
        for candidate in candidates:
            if not candidate:
                continue
            try:
                payload = json.loads(candidate)
                if isinstance(payload, dict):
                    return payload
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
        return None

    def _friendly_regression_summary(self, payload, return_code):
        if not isinstance(payload, dict):
            return '检查脚本已经执行完成' if int(return_code or 0) == 0 else f'检查脚本执行失败，返回 {return_code}'

        total = int(payload.get('total') or 0)
        passed = int(payload.get('passed') or 0)
        failed = max(0, total - passed)
        parts = []

        if total > 0:
            if failed == 0:
                parts.append(f'共检查 {total} 项，全部通过')
            else:
                parts.append(f'共检查 {total} 项，通过 {passed} 项，未通过 {failed} 项')
        elif int(return_code or 0) == 0:
            parts.append('检查脚本已经执行完成')
        else:
            parts.append(f'检查脚本执行失败，返回 {return_code}')

        accuracy = payload.get('accuracy')
        if accuracy is not None:
            try:
                parts.append(f'样本判断准确率约 {float(accuracy) * 100:.1f}%')
            except (TypeError, ValueError):
                pass

        benign_pass_rate = payload.get('benign_pass_rate')
        phishing_pass_rate = payload.get('phishing_pass_rate')
        if benign_pass_rate is not None and phishing_pass_rate is not None:
            try:
                parts.append(
                    f'正常样本通过 {float(benign_pass_rate) * 100:.1f}%，可疑样本通过 {float(phishing_pass_rate) * 100:.1f}%'
                )
            except (TypeError, ValueError):
                pass

        failed_items = []
        for item in payload.get('results') or []:
            if not item.get('ok', False):
                failed_items.append(str(item.get('name') or item.get('url') or '未命名检查项'))
        if failed_items:
            visible = ''.join(failed_items[:3])
            suffix = ' 等项' if len(failed_items) > 3 else ''
            parts.append(f'需要关注：{visible}{suffix}')

        return ' '.join(parts).strip()

    def _friendly_regression_explanation(self, title, payload, success):
        title_text = str(title or '回归检')
        if 'URL' in title_text:
            base = '这组检查主要确认网址输入是否能正确识别空值、非法端口、错误协议等边界情况'
        elif 'API' in title_text:
            base = '这组检查主要确认接口的参数校验、返回格式、限流和密钥校验是否正常'
        else:
            base = '这组检查主要确认当前规则与样本判断结果是否保持稳定'
        if success:
            return base + ' 当前结果可继续使用'
        return base + ' 当前仍有项目未通过，建议先查看报告再继续改动'

    def _metric_snapshot_text(self):
        try:
            startup_metrics = summarize_metrics_by_name('startup')
            detection_metrics = summarize_metrics_by_name('detection')
            page_switch_metrics = summarize_metrics_by_name('page_switch')
            recovery_metrics = summarize_metrics_by_name('network_recovery')
        except Exception as exc:
            print(f'[WARN] summarize metrics failed: {exc}')
            startup_metrics = {}
            detection_metrics = {}
            page_switch_metrics = {}
            recovery_metrics = {}

        parts = []
        startup = startup_metrics.get('boot_to_workspace') or {}
        detect = detection_metrics.get('detect') or {}
        recovery = recovery_metrics.get('partial_first_result') or {}
        if startup:
            parts.append(f"最近一次启动进入主界面 {startup.get('latest', 0.0):.3f} 秒")
        if detect:
            parts.append(f"最近一次检测首个结果约 {detect.get('latest', 0.0):.3f} 秒")
        if page_switch_metrics:
            slowest_name, slowest_payload = max(
                page_switch_metrics.items(),
                key=lambda current: current[1].get('latest', 0.0),
            )
            parts.append(
                f"当前切换最慢的是“{self._friendly_metric_name(slowest_name)}”，耗时 {slowest_payload.get('latest', 0.0):.3f} 秒"
            )
        if recovery:
            parts.append(f"网络异常时，系统回退到可用结果大约需 {recovery.get('latest', 0.0):.3f} 秒")
        if not parts:
            return '当前还没有足够的性能样本。你正常启动程序、切换页面并做一次检测后，这里会自动更新'
        return '；'.join(parts) + '。'

    def _refresh_settings_observability(self):
        if not hasattr(self, 'reference_summary_label') and not hasattr(self, 'performance_summary_label'):
            return
        counts = self._reference_counts()
        if hasattr(self, 'reference_summary_label'):
            self.reference_summary_label.setText(
                f"当前系统内共有 {counts.get('keywords', 0)} 条关键词、{counts.get('whitelist', 0)} 条可信域名、"
                f"{counts.get('blacklist', 0)} 条高风险特征，以及 {counts.get('history', 0)} 条历史检测记录"
            )
        if hasattr(self, 'performance_summary_label'):
            self.performance_summary_label.setText(self._metric_snapshot_text())

    # ---------- 鍏抽敭瀛楀簱绠＄悊 ----------
    def _create_keyword_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 10, 10, 10)
        password_mode = getattr(QLineEdit, 'Password', getattr(getattr(QLineEdit, 'EchoMode', QLineEdit), 'Password'))

        self.keyword_table = QTableWidget()
        self.keyword_table.setColumnCount(2)  # 只保留：关键词、权
        self.keyword_table.setHorizontalHeaderLabels(["关键", "权重"])
        stretch_mode = getattr(QHeaderView, 'Stretch', getattr(getattr(QHeaderView, 'ResizeMode', QHeaderView), 'Stretch'))
        self.keyword_table.horizontalHeader().setSectionResizeMode(0, stretch_mode)
        self.keyword_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.keyword_table.setSelectionMode(QAbstractItemView.ExtendedSelection)  # 允许多
        self.keyword_table.setEditTriggers(QAbstractItemView.NoEditTriggers)  # 禁止编辑，只读展
        self.keyword_table.setSortingEnabled(False)
        self.keyword_table.verticalHeader().setVisible(False)  # 隐藏行号
        self.keyword_table.verticalHeader().setDefaultSectionSize(42)
        self.keyword_table.setColumnWidth(1, 96)
        self.keyword_table.setStyleSheet("""
            QTableWidget {
                background-color: rgba(9, 27, 48, 0.96);
                color: #eef8ff;
                font-size:13px;
                border: 1px solid rgba(0, 212, 255, 51);
                border-radius: 12px;
                gridline-color: rgba(63, 159, 255, 22);
            }
            QTableWidget QTableCornerButton::section {
                background-color: rgba(0, 212, 255, 26);
                border: none;
            }
            QTableWidget::item {
                padding: 10px 8px;
                font-size:13px;
                border-bottom: 1px solid rgba(0, 212, 255, 26);
            }
            QTableWidget::item:selected {
                background-color: rgba(0, 212, 255, 51);
                color: white;
            }
            QHeaderView::section {
                background-color: rgba(11, 31, 56, 0.98);
                color: #00d4ff;
                border: none;
                border-bottom: 2px solid rgba(0, 212, 255, 55);
                padding: 10px 12px;
                font-weight: 800;
                font-size:13px;
            }
            QScrollBar:vertical {
                background-color: rgba(5, 18, 35, 115);
                width: 10px;
                border-radius: 5px;
                min-height: 30px;
            }
            QScrollBar::handle:vertical {
                background-color: #00d4ff;
                border-radius: 5px;
                min-height: 30px;
            }
        """)
        layout.addWidget(self.keyword_table)

        # 添加新关键词区域
        add_group = QGroupBox("添加新关键词")
        add_group.setStyleSheet("""
            QGroupBox {
                color: #00d4ff;
                font-weight: bold;
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 12px;
                margin-top: 10px;
                padding-top: 10px;
                background-color: rgba(9, 27, 48, 0.96);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
            QLabel {
                color: #00d4ff;
                background-color: transparent;
            }
            QLineEdit {
                background-color: rgba(0, 212, 255, 26);
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 5px;
                padding: 5px 10px;
                color: white;
            }
            QLineEdit:focus {
                border: 1px solid #00d4ff;
            }
            QDoubleSpinBox {
                background-color: rgba(0, 212, 255, 26);
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 5px;
                padding: 5px;
                color: white;
            }
        """)
        add_layout = QHBoxLayout(add_group)
        add_layout.addWidget(QLabel("关键"))
        self.new_keyword_edit = QLineEdit()
        self.new_keyword_edit.setPlaceholderText("输入关键")
        add_layout.addWidget(self.new_keyword_edit)
        add_layout.addWidget(QLabel("权重:"))
        self.new_keyword_weight = QDoubleSpinBox()
        self.new_keyword_weight.setRange(0.1, 1.0)
        self.new_keyword_weight.setSingleStep(0.1)
        self.new_keyword_weight.setValue(0.8)
        add_layout.addWidget(self.new_keyword_weight)
        add_btn = self._create_button("添加", 60, 30, self.add_keyword)
        add_layout.addWidget(add_btn)
        layout.addWidget(add_group)

        # 鎵归噺鎿嶄綔鎸夐
        batch_layout = QHBoxLayout()
        self.import_keyword_btn = self._create_button("导入 TXT", 120, 30, self.import_keywords)
        batch_layout.addWidget(self.import_keyword_btn)
        self.export_keyword_btn = self._create_button("导出 TXT", 120, 30, self.export_keywords)
        batch_layout.addWidget(self.export_keyword_btn)
        self.clear_keyword_btn = self._create_button("清空全部", 120, 30, self.clear_keywords)
        batch_layout.addWidget(self.clear_keyword_btn)
        # 新增删除选中按钮
        self.delete_selected_btn = self._create_button("删除选中", 120, 30, self.delete_selected_keywords)
        batch_layout.addWidget(self.delete_selected_btn)
        # 自定义规则编辑器入口
        self.custom_rules_btn = self._create_button("自定义规", 120, 30, self.open_custom_rules_editor)
        batch_layout.addWidget(self.custom_rules_btn)
        batch_layout.addStretch()
        layout.addLayout(batch_layout)

        return page

    def load_keywords(self):
        if not hasattr(self, 'keyword_table'):
            return
        self._keyword_fill_token += 1
        token = self._keyword_fill_token
        self.keyword_table.setUpdatesEnabled(False)
        self.keyword_table.setSortingEnabled(False)
        self.keyword_table.verticalHeader().setFixedWidth(28)
        self.keyword_table.verticalHeader().setDefaultSectionSize(42)

        visible_limit = 150
        rows = self._keyword_rows_cache
        if rows is None:
            conn = sqlite3.connect(DB_PATH)
            conn.execute('PRAGMA busy_timeout=10000')
            cursor = conn.cursor()
            cursor.execute("""
                           SELECT id, feature_value, risk_weight, description
                           FROM feature_library
                           WHERE feature_type = 'keyword'
                             AND risk_weight > 0
                           ORDER BY risk_weight DESC
                           LIMIT ?
                           """, (visible_limit,))
            rows = cursor.fetchall()
            conn.close()
            self._keyword_rows_cache = rows

        self.keyword_table.setRowCount(len(rows))
        self._fill_keyword_batch(list(rows), 0, token, batch_size=160)
        self._refresh_settings_observability()
        total_hint = len(self._keyword_rows_cache) if isinstance(self._keyword_rows_cache, list) and len(self._keyword_rows_cache) > len(rows) else len(rows)
        if total_hint > len(rows):
            self.keyword_table.setToolTip(f'关键词总量 {total_hint} 条+，当前优先显示 {len(rows)} 条高权重关键词')
        else:
            self.keyword_table.setToolTip(f'当前 {len(rows)} 条关键词')

    def delete_selected_keywords(self):
        selected_rows = set()
        for item in self.keyword_table.selectedItems():
            selected_rows.add(item.row())
        if not selected_rows:
            QMessageBox.warning(self, "提示", "请先选中要删除的行")
            return
        reply = QMessageBox.question(self, "确认删除", f"确定删除选中{len(selected_rows)} 条关键词吗？",
                                     QMessageBox.Yes | QMessageBox.No)
        if reply != QMessageBox.Yes:
            return
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        for row in selected_rows:
            kid = int(self.keyword_table.item(row, 0).text())
            cursor.execute("DELETE FROM feature_library WHERE id=?", (kid,))
        conn.commit()
        conn.close()
        self._keyword_rows_cache = None
        self.load_keywords()


    def add_keyword(self):
        keyword = self.new_keyword_edit.text().strip()
        weight = self.new_keyword_weight.value()
        if not keyword:
            QMessageBox.warning(self, "输入错误", "关键词不能为空！")
            return
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT INTO feature_library (feature_type, feature_value, risk_weight, source)
                VALUES (?, ?, ?, ?)
            """, ('keyword', keyword, weight, '用户添加'))
            conn.commit()
            QMessageBox.information(self, "成功", "关键词添加成功")
            self.new_keyword_edit.clear()
            self._keyword_rows_cache = None
            self.load_keywords()
        except sqlite3.IntegrityError:
            QMessageBox.warning(self, "添加失败", "该关键词已存在")
        except (sqlite3.Error, OSError) as e:
            QMessageBox.critical(self, "错误", f"添加失败：{str(e)}")
        finally:
            conn.close()

    def delete_keyword(self, kid):
        reply = QMessageBox.question(self, "确认删除", "确定删除该关键词吗？",
                                      QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE id=?", (kid,))
            conn.commit()
            conn.close()
            self._keyword_rows_cache = None
            self.load_keywords()

    def open_custom_rules_editor(self):
        """打开自定义规则编辑器对话框"""
        dialog = CustomRulesDialog(self)
        dialog.exec_()

    def import_keywords(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "导入关键TXT", "", "文本文件 (*.txt)")
        if not file_path:
            return
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            count = 0
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                parts = line.split(',')
                keyword = parts[0].strip()
                weight = float(parts[1]) if len(parts) > 1 else 0.8
                try:
                    cursor.execute("""
                        INSERT OR IGNORE INTO feature_library
                        (feature_type, feature_value, risk_weight, source)
                        VALUES (?, ?, ?, ?)
                    """, ('keyword', keyword, weight, 'TXT导入'))
                    if cursor.rowcount > 0:
                        count += 1
                except (sqlite3.Error, OSError, IOError):
                    pass
            conn.commit()
            conn.close()
            QMessageBox.information(self, "导入完成", f"成功导入 {count} 个关键词")
            self._keyword_rows_cache = None
            self.load_keywords()
        except Exception as e:
            QMessageBox.critical(self, "导入失败", f"读取文件失败：{str(e)}")

    def export_keywords(self):
        file_path, _ = QFileDialog.getSaveFileName(self, "导出关键TXT", os.path.join(os.path.expanduser("~"), "keywords.txt"), "文本文件 (*.txt)")
        if not file_path:
            return
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT feature_value, risk_weight FROM feature_library WHERE feature_type='keyword'")
        rows = cursor.fetchall()
        conn.close()
        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                for keyword, weight in rows:
                    f.write(f"{keyword},{weight}\n")
            QMessageBox.information(self, "导出成功", f"已导出 {len(rows)} 个关键词")
        except (OSError, IOError, PermissionError) as e:
            QMessageBox.critical(self, "导出失败", f"写入文件失败：{str(e)}")

    def clear_keywords(self):
        reply = QMessageBox.question(self, "确认清空", "确定要清空所有自定义关键词吗",
                                      QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE feature_type='keyword' AND source='用户添加'")
            conn.commit()
            conn.close()
            self._keyword_rows_cache = None
            self.load_keywords()

    # ---------- 黑白名单管理（所有用户可见）----------
    def _create_whitelist_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 10, 10, 10)

        splitter = QSplitter()
        splitter.setOrientation(Qt.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setStyleSheet("""
            QSplitter::handle {
                background-color: rgba(0, 212, 255, 76);
                width: 2px;
            }
        """)

        # ========== 左侧：白名单 ==========
        white_group = QGroupBox("白名单")
        white_group.setStyleSheet("""
            QGroupBox {
                color: #00ffc8;
                font-weight: bold;
                border: 1px solid rgba(0, 255, 200, 76);
                border-radius: 12px;
                margin-top: 10px;
                padding-top: 10px;
                background-color: rgba(0, 255, 200, 13);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
        """)
        white_group.setMinimumHeight(500)
        white_layout = QVBoxLayout(white_group)
        
        white_header_row, self.white_search_input, self.white_count_label = self._build_feature_search_row(
            "搜索白名单域名或备注",
            "#00ffc8",
            "rgba(0, 255, 200, 0.32)",
            self.load_whitelist,
            view_key='white',
        )
        white_layout.addLayout(white_header_row)
        
        self.white_list = QListWidget()
        self.white_list.setUniformItemSizes(True)
        self.white_list.setMinimumHeight(400)
        self.white_list.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self._bind_feature_list_interactions(self.white_list, self.delete_white_item)
        self.white_list.setStyleSheet("""
            QListWidget {
                background-color: rgba(5, 18, 35, 115);
                border: 1px solid rgba(0, 255, 200, 51);
                border-radius: 8px;
                color: white;
                padding: 5px;
            }
            QScrollBar:vertical {
                background-color: rgba(5, 18, 35, 115);
                width: 10px;
                border-radius: 5px;
                min-height: 30px;
            }
            QScrollBar::handle:vertical {
                background-color: #00ffc8;
                border-radius: 5px;
                min-height: 30px;
            }
            QListWidget::item {
                padding: 10px 8px;
                font-size:13px;
                border-radius: 5px;
                min-height: 30px;
            }
            QListWidget::item:selected {
                background-color: rgba(0, 255, 200, 51);
            }
            QListWidget::item:hover {
                background-color: rgba(0, 255, 200, 26);
            }
        """)
        white_layout.addWidget(self.white_list, 1)
        
        white_footer_row, self.white_visible_label, self.white_prev_btn, self.white_next_btn, self.white_page_label = self._build_feature_footer_row('white', "#00ffc8", self.load_whitelist)
        white_layout.addLayout(white_footer_row)
        self._register_feature_list_view('white', self.white_count_label, self.white_visible_label, self.white_prev_btn, self.white_next_btn, self.white_page_label)
        
        white_input_layout = QVBoxLayout()
        white_value_row = QHBoxLayout()
        self.white_input = QLineEdit()
        self.white_input.setPlaceholderText("输入安全域名 (google.com)")
        self.white_input.setStyleSheet("""
            QLineEdit {
                background-color: rgba(0, 255, 200, 26);
                border: 1px solid rgba(0, 255, 200, 76);
                border-radius: 5px;
                padding: 5px 10px;
                color: white;
            }
            QLineEdit:focus {
                border: 1px solid #00ffc8;
            }
        """)
        white_value_row.addWidget(self.white_input)
        white_add_btn = self._create_button("添加", 80, 30, self.add_white)
        white_value_row.addWidget(white_add_btn)
        white_input_layout.addLayout(white_value_row)
        
        self.white_note_input = QLineEdit()
        self.white_note_input.setPlaceholderText("可信原因/网站标题（可选）")
        self.white_note_input.setStyleSheet(self.white_input.styleSheet())
        white_input_layout.addWidget(self.white_note_input)
        white_layout.addLayout(white_input_layout)
        
        splitter.addWidget(white_group)

        # ========== 右侧：黑名单（合并URL+域名=========
        black_group = QGroupBox("黑名单")
        black_group.setStyleSheet("""
            QGroupBox {
                color: #ff4757;
                font-weight: bold;
                border: 1px solid rgba(255, 71, 87, 76);
                border-radius: 12px;
                margin-top: 10px;
                padding-top: 10px;
                background-color: rgba(255, 71, 87, 13);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
        """)
        black_group.setMinimumHeight(500)
        black_layout = QVBoxLayout(black_group)
        
        black_header_row, self.black_unified_search_input, self.black_unified_count_label = self._build_feature_search_row(
            "搜索黑名单(URL或域名)",
            "#ff6b78",
            "rgba(255, 71, 87, 0.32)",
            self.load_blacklist_unified,
            view_key='black_unified',
        )
        black_layout.addLayout(black_header_row)
        
        self.black_unified_list = QListWidget()
        self.black_unified_list.setUniformItemSizes(True)
        self.black_unified_list.setMinimumHeight(400)
        self.black_unified_list.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self._bind_feature_list_interactions(self.black_unified_list, self.delete_black_unified_item)
        self.black_unified_list.setStyleSheet("""
            QListWidget {
                background-color: rgba(5, 18, 35, 115);
                border: 1px solid rgba(255, 71, 87, 51);
                border-radius: 8px;
                color: white;
                padding: 5px;
            }
            QScrollBar:vertical {
                background-color: rgba(5, 18, 35, 115);
                width: 10px;
                border-radius: 5px;
                min-height: 30px;
            }
            QScrollBar::handle:vertical {
                background-color: #ff4757;
                border-radius: 5px;
                min-height: 30px;
            }
            QListWidget::item {
                padding: 10px 8px;
                font-size:13px;
                border-radius: 5px;
                min-height: 30px;
            }
            QListWidget::item:selected {
                background-color: rgba(255, 71, 87, 51);
            }
            QListWidget::item:hover {
                background-color: rgba(255, 71, 87, 26);
            }
        """)
        black_layout.addWidget(self.black_unified_list, 1)
        
        black_footer_row, self.black_unified_visible_label, self.black_unified_prev_btn, self.black_unified_next_btn, self.black_unified_page_label = self._build_feature_footer_row('black_unified', "#ff6b78", self.load_blacklist_unified)
        black_layout.addLayout(black_footer_row)
        self._register_feature_list_view('black_unified', self.black_unified_count_label, self.black_unified_visible_label, self.black_unified_prev_btn, self.black_unified_next_btn, self.black_unified_page_label)
        
        black_input_layout = QVBoxLayout()
        black_value_row = QHBoxLayout()
        self.black_unified_input = QLineEdit()
        self.black_unified_input.setPlaceholderText("输入URL或域(http://phishing.com evil.com)")
        self.black_unified_input.setStyleSheet("""
            QLineEdit {
                background-color: rgba(255, 71, 87, 26);
                border: 1px solid rgba(255, 71, 87, 76);
                border-radius: 5px;
                padding: 5px 10px;
                color: white;
            }
            QLineEdit:focus {
                border: 1px solid #ff4757;
            }
        """)
        black_value_row.addWidget(self.black_unified_input)
        black_add_btn = self._create_button("添加", 80, 30, self.add_black_unified)
        black_value_row.addWidget(black_add_btn)
        black_input_layout.addLayout(black_value_row)
        
        self.black_unified_note_input = QLineEdit()
        self.black_unified_note_input.setPlaceholderText("风险原因/备注（可选）")
        self.black_unified_note_input.setStyleSheet(self.black_unified_input.styleSheet())
        black_input_layout.addWidget(self.black_unified_note_input)
        black_layout.addLayout(black_input_layout)
        
        splitter.addWidget(black_group)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)

        layout.addWidget(splitter)

        # 底部操作按钮（简化为4个）
        batch_layout = QHBoxLayout()
        self.import_white_btn = self._create_button("📥 导入白名单TXT", 180, 35, lambda: self.import_list('white'))
        batch_layout.addWidget(self.import_white_btn)
        self.import_black_btn = self._create_button("📥 导入黑名单TXT", 180, 35, lambda: self.import_blacklist_unified_file())
        batch_layout.addWidget(self.import_black_btn)
        self.clear_white_btn = self._create_button("🗑 清空白名单", 160, 35, lambda: self.clear_list('white'))
        batch_layout.addWidget(self.clear_white_btn)
        self.clear_black_btn = self._create_button("🗑 清空黑名单", 160, 35, lambda: self.clear_blacklist_unified())
        batch_layout.addWidget(self.clear_black_btn)
        batch_layout.addStretch()
        layout.addLayout(batch_layout)

        # 自动加载黑名单数
        QTimer.singleShot(200, lambda: self.load_blacklist_unified())
        QTimer.singleShot(250, lambda: self.load_whitelist())

        return page

    def load_blacklist_unified(self):
        self._blacklist_fill_token = getattr(self, '_blacklist_fill_token', 0) + 1
        view = self._feature_list_views.get('black_unified', {})
        search_text = getattr(self, 'black_unified_search_input', None)
        search_query = search_text.text() if search_text else ''
        
        rows, total_count, page_index, _ = self._query_feature_page_rows(
            "WHERE feature_type IN ('blacklist_url', 'blacklist_domain')",
            search_query,
            limit=view.get('limit', 500),
            page_index=view.get('page_index', 0),
        )
        
        formatted_rows = []
        for row in rows:
            feature_value = row[0] if row else ''
            description = row[1] if len(row) > 1 else ''
            
            raw_val = str(feature_value).strip()
            
            import json as _json
            display_value = raw_val
            
            if raw_val.startswith('{') and '"reason"' in raw_val:
                try:
                    parsed = _json.loads(raw_val)
                    if isinstance(parsed, dict):
                        display_value = parsed.get('url', parsed.get('domain',
                                          parsed.get('value', f"[{parsed.get('reason', '未知')}]")))
                except:
                    pass
            
            is_url = any(raw_val.startswith(p) for p in ('http://', 'https://', 'ftp://'))
            
            if is_url:
                display_text = str(display_value)[:95]
            else:
                display_text = str(display_value)[:70]
                
            formatted_rows.append((display_text, description))
        
        self._populate_feature_list_widget(
            self.black_unified_list,
            formatted_rows,
            '黑名(URL+域名)',
            count_label=getattr(self, 'black_unified_count_label', None),
            limit=500,
            view_key='black_unified',
            total_count=total_count,
            page_index=page_index,
        )
        self._refresh_settings_observability()

    def add_black_unified(self):
        input_text = getattr(self, 'black_unified_input', None)
        note_input = getattr(self, 'black_unified_note_input', None)
        
        if not input_text:
            return
            
        value = input_text.text().strip()
        if not value:
            return
            
        note = note_input.text().strip() if note_input else ''
        
        from urllib.parse import urlparse
        parsed = urlparse(value)
        
        db_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'phishing.db')
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            
            if parsed.scheme in ('http', 'https'):
                feature_type = 'blacklist_url'
                domain = parsed.hostname or ''
                display_name = f"URL: {value}"
                
                cursor.execute("""
                    INSERT OR IGNORE INTO feature_library 
                    (feature_type, feature_value, description, risk_weight, source, added_time)
                    VALUES ('blacklist_url', ?, ?, 1.0, 'manual', datetime('now'))
                """, (value.rstrip('/'), f"{note} | 域名: {domain}" if note else f"域名: {domain}"))
                
                if domain:
                    cursor.execute("""
                        INSERT OR IGNORE INTO feature_library 
                        (feature_type, feature_value, description, risk_weight, source, added_time)
                        VALUES ('blacklist_domain', ?, ?, 1.0, 'manual', datetime('now'))
                    """, (domain.lower(), f"{note} | 来源URL: {value}" if note else f"来源URL: {value}"))
            else:
                feature_type = 'blacklist_domain'
                display_name = f"域名: {value}"
                
                cursor.execute("""
                    INSERT OR IGNORE INTO feature_library 
                    (feature_type, feature_value, description, risk_weight, source, added_time)
                    VALUES ('blacklist_domain', ?, ?, 1.0, 'manual', datetime('now'))
                """, (value.lower(), note or '手动添加'))
            
            conn.commit()
            conn.close()
            
            input_text.clear()
            if note_input:
                note_input.clear()
                
            self.load_blacklist_unified()
            self.show_popup_message("已加入黑名单", display_name, 2000)
            
        except Exception as e:
            self.show_popup_message("添加失败", str(e), 3000)

    def delete_black_unified_item(self, item):
        if not item:
            return
            
        text = item.text()
        value = text.replace("🔗 URL: ", "").replace("🌐 域名: ", "").split(" | ")[0].strip()
        
        if not value:
            return
            
        db_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'phishing.db')
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            
            if text.startswith("🔗 URL:"):
                cursor.execute("DELETE FROM feature_library WHERE feature_type='blacklist_url' AND feature_value=?", (value,))
                domain = value.split('/')[2] if '://' in value else value.split('/')[0]
                if domain:
                    cursor.execute("DELETE FROM feature_library WHERE feature_type='blacklist_domain' AND feature_value=?", (domain.lower(),))
            else:
                cursor.execute("DELETE FROM feature_library WHERE feature_type='blacklist_domain' AND feature_value=?", (value.lower(),))
            
            conn.commit()
            conn.close()
            
            row = self.black_unified_list.row(item)
            self.black_unified_list.takeItem(row)
            self.load_blacklist_unified()
            
        except Exception as e:
            self.show_popup_message("删除失败", str(e), 3000)

    def import_blacklist_unified_file(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self, '导入黑名单文',
            '',
            '文本文件 (*.txt);;所有文(*)'
        )
        
        if not file_path or not os.path.exists(file_path):
            return
            
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = [line.strip() for line in f if line.strip() and line.strip().startswith('http')]
                
            if not lines:
                self.show_popup_message("⚠️ 导入失败", "文件中没有找到有效的URL", 3000)
                return
                
            from urllib.parse import urlparse
            db_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'phishing.db')
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            
            imported = 0
            for url in lines:
                try:
                    parsed = urlparse(url)
                    cursor.execute("""
                        INSERT OR IGNORE INTO feature_library 
                        (feature_type, feature_value, description, risk_weight, source, added_time)
                        VALUES ('blacklist_url', ?, ?, 1.0, 'import', datetime('now'))
                    """, (url.rstrip(''), f'从文件导" {os.path.basename(file_path)}'))
                    
                    domain = parsed.hostname
                    if domain:
                        cursor.execute("""
                            INSERT OR IGNORE INTO feature_library 
                            (feature_type, feature_value, description, risk_weight, source, added_time)
                            VALUES ('blacklist_domain', ?, ?, 1.0, 'import', datetime('now'))
                        """, (domain.lower(), f'从文件导" {os.path.basename(file_path)}'))
                        
                    imported += 1
                except:
                    continue
                    
            conn.commit()
            conn.close()
            
            self.load_blacklist_unified()
            self.show_popup_message("导入完成", f"成功导入 {imported} 条黑名单记录", 3000)
            
        except Exception as e:
            self.show_popup_message("导入失败", str(e), 3000)

    def clear_blacklist_unified(self):
        reply = QMessageBox.question(
            self, '确认清空',
            '确定要清空所有黑名单记录吗？\n此操作不可恢复！',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        
        if reply != QMessageBox.Yes:
            return
            
        db_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'phishing.db')
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE feature_type IN ('blacklist_url', 'blacklist_domain')")
            conn.commit()
            conn.close()
            
            self.black_unified_list.clear()
            if hasattr(self, 'black_unified_count_label'):
                self.black_unified_count_label.setText("0")
            self.show_popup_message("清空完成", "所有黑名单记录已删除", 2000)
            
        except Exception as e:
            self.show_popup_message("清空失败", str(e), 3000)

    def load_whitelist(self):
        self._whitelist_fill_token += 1
        view = self._feature_list_views.get('white', {})
        rows, total_count, page_index, _ = self._query_feature_page_rows(
            "WHERE feature_type='domain' AND risk_weight < 0",
            self.white_search_input.text() if hasattr(self, 'white_search_input') else '',
            limit=view.get('limit', 500),
            page_index=view.get('page_index', 0),
        )
        self._populate_feature_list_widget(
            self.white_list,
            rows,
            '白名单域',
            count_label=getattr(self, 'white_count_label', None),
            limit=500,
            view_key='white',
            total_count=total_count,
            page_index=page_index,
        )
        self._refresh_settings_observability()

    def load_blacklist(self):
        self._blacklist_fill_token += 1
        view = self._feature_list_views.get('black', {})
        rows, total_count, page_index, _ = self._query_feature_page_rows(
            "WHERE ((feature_type='keyword' AND risk_weight>0.7) OR feature_type='regex')",
            self.black_search_input.text() if hasattr(self, 'black_search_input') else '',
            limit=view.get('limit', 500),
            page_index=view.get('page_index', 0),
        )
        self._populate_feature_list_widget(
            self.black_list,
            rows,
            '高风险特',
            count_label=getattr(self, 'black_count_label', None),
            limit=500,
            view_key='black',
            total_count=total_count,
            page_index=page_index,
        )
        self._refresh_settings_observability()

    def add_white(self):
        domain = self.white_input.text().strip()
        note = self.white_note_input.text().strip() if hasattr(self, 'white_note_input') else ''
        if not domain:
            return
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT OR IGNORE INTO feature_library (feature_type, feature_value, description, risk_weight, source)
                VALUES (?, ?, ?, ?, ?)
            """, ('domain', domain, self._build_feature_description(note), -0.5, '用户添加'))
            conn.commit()
            self.white_input.clear()
            if hasattr(self, 'white_note_input'):
                self.white_note_input.clear()
            self._whitelist_cache = None
            self.load_whitelist()
        except Exception as e:
            QMessageBox.critical(self, "错误", f"添加失败：{str(e)}")
        finally:
            conn.close()

    def add_black(self):
        value = self.black_input.text().strip()
        note = self.black_note_input.text().strip() if hasattr(self, 'black_note_input') else ''
        if not value:
            return
        if any(c in value for c in '*+.?[]()'):
            ftype = 'regex'
            weight = 0.9
        else:
            ftype = 'keyword'
            weight = 0.9
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT OR IGNORE INTO feature_library (feature_type, feature_value, description, risk_weight, source)
                VALUES (?, ?, ?, ?, ?)
            """, (ftype, value, self._build_feature_description(note), weight, '用户添加'))
            conn.commit()
            self.black_input.clear()
            if hasattr(self, 'black_note_input'):
                self.black_note_input.clear()
            self._blacklist_cache = None
            self.load_blacklist()
        except Exception as e:
            QMessageBox.critical(self, "错误", f"添加失败：{str(e)}")
        finally:
            conn.close()

    def delete_white_item(self, item):
        domain = self._raw_list_item_value(item)
        if self._confirm("确认删除", f"确定从白名单删除 {domain} 吗？"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE feature_type='domain' AND feature_value=?", (domain,))
            conn.commit()
            conn.close()
            self._whitelist_cache = None
            self.load_whitelist()

    def delete_black_item(self, item):
        value = self._raw_list_item_value(item)
        if self._confirm("确认删除", f"确定从黑名单删除 {value} 吗？"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE (feature_type='keyword' OR feature_type='regex') AND feature_value=?", (value,))
            conn.commit()
            conn.close()
            self._blacklist_cache = None
            self.load_blacklist()

    def import_list(self, list_type):
        label = '白名单' if list_type == 'white' else '高风险特征'
        file_path, _ = QFileDialog.getOpenFileName(self, f"导入{label}", "", "文本文件 (*.txt)")
        if not file_path:
            return
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            count = 0
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            for line in lines:
                item = line.strip()
                if not item:
                    continue
                if list_type == 'white':
                    cursor.execute("""
                        INSERT OR IGNORE INTO feature_library (feature_type, feature_value, risk_weight, source)
                        VALUES (?, ?, ?, ?)
                    """, ('domain', item, -0.5, 'TXT导入'))
                else:
                    if any(c in item for c in '*+.?[]()'):
                        ftype = 'regex'
                        weight = 0.9
                    else:
                        ftype = 'keyword'
                        weight = 0.9
                    cursor.execute("""
                        INSERT OR IGNORE INTO feature_library (feature_type, feature_value, risk_weight, source)
                        VALUES (?, ?, ?, ?)
                    """, (ftype, item, weight, 'TXT导入'))
                if cursor.rowcount > 0:
                    count += 1
            conn.commit()
            conn.close()
            QMessageBox.information(self, "导入完成", f"成功导入 {count} 条")
            self._whitelist_cache = None
            self._blacklist_cache = None
            self.load_whitelist()
            self.load_blacklist()
        except Exception as e:
            QMessageBox.critical(self, "导入失败", str(e))

    def import_blacklist_url(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "导入黑名单URL", "", "文本文件 (*.txt)")
        if not file_path:
            return
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            count = 0
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            for line in lines:
                url = line.strip()
                if not url:
                    continue
                if not url.startswith(('http://', 'https://')):
                    url = 'http://' + url
                url = url.rstrip('/')
                cursor.execute("""
                    INSERT OR IGNORE INTO feature_library (feature_type, feature_value, risk_weight, source)
                    VALUES (?, ?, ?, ?)
                """, ('blacklist_url', url, 1.0, 'TXT导入'))
                if cursor.rowcount > 0:
                    count += 1
            conn.commit()
            conn.close()
            QMessageBox.information(self, "导入完成", f"成功导入 {count} 条黑名单URL")
            self._blacklist_url_cache = None
            self.load_blacklist_url()
        except Exception as e:
            QMessageBox.critical(self, "导入失败", str(e))

    def import_blacklist_domain(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "导入黑名单域", "", "文本文件 (*.txt)")
        if not file_path:
            return
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
            count = 0
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            for line in lines:
                domain = line.strip().lower()
                if not domain:
                    continue
                cursor.execute("""
                    INSERT OR IGNORE INTO feature_library (feature_type, feature_value, risk_weight, source)
                    VALUES (?, ?, ?, ?)
                """, ('blacklist_domain', domain, 1.0, 'TXT导入'))
                if cursor.rowcount > 0:
                    count += 1
            conn.commit()
            conn.close()
            QMessageBox.information(self, "导入完成", f"成功导入 {count} 条黑名单域名")
            self._blacklist_domain_cache = None
            self.load_blacklist_domain()
        except Exception as e:
            QMessageBox.critical(self, "导入失败", str(e))

    def clear_list(self, list_type):
        label = '白名单' if list_type == 'white' else '高风险特征'
        reply = QMessageBox.question(self, "确认清空", f"确定清空{label}吗？",
                                      QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            if list_type == 'white':
                cursor.execute("DELETE FROM feature_library WHERE feature_type='domain' AND risk_weight<0")
            else:
                cursor.execute("DELETE FROM feature_library WHERE (feature_type='keyword' AND risk_weight>0.7) OR feature_type='regex'")
            conn.commit()
            conn.close()
            self._whitelist_cache = None
            self._blacklist_cache = None
            self.load_whitelist()
            self.load_blacklist()

    # ---------- 黑名单URL和黑名单域名管理方法 ----------
    def load_blacklist_url(self):
        if not hasattr(self, 'blacklist_url_list'):
            return
        view = self._feature_list_views.get('blacklist_url', {})
        rows, total_count, page_index, _ = self._query_feature_page_rows(
            "WHERE feature_type='blacklist_url'",
            self.blacklist_url_search_input.text() if hasattr(self, 'blacklist_url_search_input') else '',
            limit=view.get('limit', 500),
            page_index=view.get('page_index', 0),
        )
        self._populate_feature_list_widget(
            self.blacklist_url_list,
            rows,
            '黑名单URL',
            count_label=getattr(self, 'blacklist_url_count_label', None),
            limit=500,
            view_key='blacklist_url',
            total_count=total_count,
            page_index=page_index,
        )

    def load_blacklist_domain(self):
        if not hasattr(self, 'blacklist_domain_list'):
            return
        view = self._feature_list_views.get('blacklist_domain', {})
        rows, total_count, page_index, _ = self._query_feature_page_rows(
            "WHERE feature_type='blacklist_domain'",
            self.blacklist_domain_search_input.text() if hasattr(self, 'blacklist_domain_search_input') else '',
            limit=view.get('limit', 500),
            page_index=view.get('page_index', 0),
        )
        self._populate_feature_list_widget(
            self.blacklist_domain_list,
            rows,
            '黑名单域',
            count_label=getattr(self, 'blacklist_domain_count_label', None),
            limit=500,
            view_key='blacklist_domain',
            total_count=total_count,
            page_index=page_index,
        )

    def add_blacklist_url(self):
        url = self.blacklist_url_input.text().strip()
        note = self.blacklist_url_note_input.text().strip() if hasattr(self, 'blacklist_url_note_input') else ''
        if not url:
            return
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT OR IGNORE INTO feature_library (feature_type, feature_value, description, risk_weight, source)
                VALUES (?, ?, ?, ?, ?)
            """, ('blacklist_url', url.rstrip('/'), self._build_feature_description(note), 1.0, '用户添加'))
            conn.commit()
            self.blacklist_url_input.clear()
            if hasattr(self, 'blacklist_url_note_input'):
                self.blacklist_url_note_input.clear()
            self._blacklist_url_cache = None
            self.load_blacklist_url()
            QMessageBox.information(self, "成功", f"已添加黑名单URL: {url}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"添加失败：{str(e)}")
        finally:
            conn.close()

    def add_blacklist_domain(self):
        domain = self.blacklist_domain_input.text().strip()
        note = self.blacklist_domain_note_input.text().strip() if hasattr(self, 'blacklist_domain_note_input') else ''
        if not domain:
            return
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        try:
            cursor.execute("""
                INSERT OR IGNORE INTO feature_library (feature_type, feature_value, description, risk_weight, source)
                VALUES (?, ?, ?, ?, ?)
            """, ('blacklist_domain', domain.lower(), self._build_feature_description(note), 1.0, '用户添加'))
            conn.commit()
            self.blacklist_domain_input.clear()
            if hasattr(self, 'blacklist_domain_note_input'):
                self.blacklist_domain_note_input.clear()
            self._blacklist_domain_cache = None
            self.load_blacklist_domain()
            QMessageBox.information(self, "成功", f"已添加黑名单域名: {domain}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"添加失败：{str(e)}")
        finally:
            conn.close()

    def delete_blacklist_url_item(self, item):
        url = self._raw_list_item_value(item)
        if self._confirm("确认删除", f"确定从黑名单URL删除 {url} 吗？"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE feature_type='blacklist_url' AND feature_value=?", (url,))
            conn.commit()
            conn.close()
            self._blacklist_url_cache = None
            self.load_blacklist_url()

    def delete_blacklist_domain_item(self, item):
        domain = self._raw_list_item_value(item)
        if self._confirm("确认删除", f"确定从黑名单域名删除 {domain} 吗？"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE feature_type='blacklist_domain' AND feature_value=?", (domain,))
            conn.commit()
            conn.close()
            self._blacklist_domain_cache = None
            self.load_blacklist_domain()

    def clear_blacklist_url(self):
        if self._confirm("确认清空", "确定要清空所有黑名单URL吗？"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE feature_type='blacklist_url'")
            conn.commit()
            conn.close()
            self._blacklist_url_cache = None
            self.load_blacklist_url()

    def clear_blacklist_domain(self):
        if self._confirm("确认清空", "确定要清空所有黑名单域名吗？"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM feature_library WHERE feature_type='blacklist_domain'")
            conn.commit()
            conn.close()
            self._blacklist_domain_cache = None
            self.load_blacklist_domain()

    # ---------- API 密钥管理（仅管理员和超级管理员可见）----------
    def _create_api_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 10, 10, 10)

        vt_group = QGroupBox("VirusTotal API")
        vt_group.setStyleSheet("""
            QGroupBox {
                color: #00d4ff;
                font-weight: bold;
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 12px;
                margin-top: 10px;
                padding-top: 10px;
                background-color: rgba(9, 27, 48, 0.96);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
            QLabel {
                color: #eef8ff;
                font-size:13px;
                background-color: transparent;
            }
            QLineEdit {
                background-color: rgba(0, 212, 255, 26);
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 5px;
                padding: 10px 8px;
                font-size:13px;
                color: white;
            }
            QLineEdit:focus {
                border: 1px solid #00d4ff;
            }
        """)
        vt_layout = QGridLayout(vt_group)
        vt_layout.addWidget(QLabel("API 密钥:"), 0, 0)
        self.vt_key_edit = QLineEdit()
        password_mode = getattr(QLineEdit, 'Password', getattr(getattr(QLineEdit, 'EchoMode', QLineEdit), 'Password'))
        self.vt_key_edit.setEchoMode(password_mode)
        self.vt_key_edit.setPlaceholderText("输入 VirusTotal API 密钥")
        vt_layout.addWidget(self.vt_key_edit, 0, 1)
        self.vt_save_btn = self._create_button("保存", 60, 30, self.save_vt_key)
        vt_layout.addWidget(self.vt_save_btn, 0, 2)
        self.vt_status = QLabel("")
        self.vt_status.setStyleSheet("color: #00ffc8; background-color: transparent;")
        vt_layout.addWidget(self.vt_status, 1, 0, 1, 3)
        layout.addWidget(vt_group)

        gsb_group = QGroupBox("Google Safe Browsing")
        gsb_group.setStyleSheet("""
            QGroupBox {
                color: #00d4ff;
                font-weight: bold;
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 12px;
                margin-top: 10px;
                padding-top: 10px;
                background-color: rgba(9, 27, 48, 0.96);
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
            QLabel {
                color: #eef8ff;
                font-size:13px;
                background-color: transparent;
            }
            QLineEdit {
                background-color: rgba(0, 212, 255, 26);
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 5px;
                padding: 10px 8px;
                font-size:13px;
                color: white;
            }
            QLineEdit:focus {
                border: 1px solid #00d4ff;
            }
        """)
        gsb_layout = QGridLayout(gsb_group)
        gsb_layout.addWidget(QLabel("API 密钥:"), 0, 0)
        self.gsb_key_edit = QLineEdit()
        self.gsb_key_edit.setEchoMode(password_mode)
        self.gsb_key_edit.setPlaceholderText("输入 Google API 密钥")
        gsb_layout.addWidget(self.gsb_key_edit, 0, 1)
        self.gsb_save_btn = self._create_button("保存", 60, 30, self.save_gsb_key)
        gsb_layout.addWidget(self.gsb_save_btn, 0, 2)
        self.gsb_status = QLabel("")
        self.gsb_status.setStyleSheet("color: #00ffc8; background-color: transparent;")
        gsb_layout.addWidget(self.gsb_status, 1, 0, 1, 3)
        layout.addWidget(gsb_group)

        info_label = QLabel("注意：API 密钥会加密存储在 config/ 目录下")
        info_label.setStyleSheet("color: #bccde4; background-color: transparent;")
        layout.addWidget(info_label)

        layout.addStretch()
        return page

    def load_api_keys(self):
        if not hasattr(self, 'vt_status'):
            return
        if km:
            vt_key = km.load_api_key('virustotal')
            if vt_key:
                self.vt_key_edit.setText(vt_key)
                self.vt_status.setText("已配")
            else:
                self.vt_status.setText("未配")
            gsb_key = km.load_api_key('google_safebrowsing')
            if gsb_key:
                self.gsb_key_edit.setText(gsb_key)
                self.gsb_status.setText("已配")
            else:
                self.gsb_status.setText("未配")
        else:
            self.vt_status.setText("密钥管理模块不可")
            self.gsb_status.setText("密钥管理模块不可")

    def save_vt_key(self):
        if not km:
            QMessageBox.warning(self, "错误", "密钥管理模块不可")
            return
        key = self.vt_key_edit.text().strip()
        if key:
            km.save_api_key('virustotal', key)
            self.vt_status.setText("已配")
            QMessageBox.information(self, "成功", "VirusTotal API 密钥已保存")
        else:
            QMessageBox.warning(self, "输入错误", "密钥不能为空")

    def save_gsb_key(self):
        if not km:
            QMessageBox.warning(self, "错误", "密钥管理模块不可")
            return
        key = self.gsb_key_edit.text().strip()
        if key:
            km.save_api_key('google_safebrowsing', key)
            self.gsb_status.setText("已配")
            QMessageBox.information(self, "成功", "Google Safe Browsing API 密钥已保存")
        else:
            QMessageBox.warning(self, "输入错误", "密钥不能为空")

    # ---------- 检测设置（所有用户可见）----------
    def _create_settings_page(self):
        page = QWidget()
        page_layout = QVBoxLayout(page)
        page_layout.setContentsMargins(0, 0, 0, 0)
        page_layout.setSpacing(0)

        scroll = QScrollArea(page)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.NoFrame if hasattr(QScrollArea, 'NoFrame') else 0)
        scroll.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        scroll.setStyleSheet(
            'QScrollArea{background:transparent;border:none;}'
            'QScrollBar:vertical{background:transparent;width:10px;margin:4px 2px 4px 2px;}'
            'QScrollBar::handle:vertical{background:rgba(74, 185, 255, 120);border-radius:5px;min-height:28px;}'
        )
        page_layout.addWidget(scroll)

        content = QWidget()
        scroll.setWidget(content)

        layout = QVBoxLayout(content)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(12)

        overview_group = QGroupBox("运行摘要")
        self.overview_group = overview_group
        overview_layout = QVBoxLayout(overview_group)
        overview_layout.setContentsMargins(20, 24, 20, 18)
        overview_layout.setSpacing(10)
        self.reference_summary_label = QLabel("正在读取特征库和历史记录规模...")
        self.reference_summary_label.setWordWrap(True)
        self.reference_summary_label.setStyleSheet("color:#dff5ff;font-size:13px;font-weight:700;")
        overview_layout.addWidget(self.reference_summary_label)
        self.performance_summary_label = QLabel("正在整理启动、切页与检测性能指标...")
        self.performance_summary_label.setWordWrap(True)
        self.performance_summary_label.setStyleSheet("color:#9fd7ff;font-size:12px;")
        overview_layout.addWidget(self.performance_summary_label)
        layout.addWidget(overview_group)

        param_group = QGroupBox("检测参")
        self.param_group = param_group
        param_group.setMinimumHeight(720)
        param_layout = QGridLayout(param_group)
        param_layout.setContentsMargins(20, 30, 20, 18)
        param_layout.setHorizontalSpacing(20)
        param_layout.setVerticalSpacing(14)
        param_layout.setColumnMinimumWidth(0, 160)
        param_layout.setColumnMinimumWidth(1, 200)
        param_layout.setColumnStretch(1, 2)
        for row_index in range(12):
            param_layout.setRowMinimumHeight(row_index, 44)
        param_layout.setRowMinimumHeight(12, 72)

        self.similarity_threshold = QDoubleSpinBox()
        self.similarity_threshold.setRange(0.1, 1.0)
        self.similarity_threshold.setSingleStep(0.05)
        self.similarity_threshold.setDecimals(2)
        self.similarity_threshold.setValue(0.8)

        self.weight_offline = NoWheelDoubleSpinBox()
        self.weight_offline.setRange(0.0, 1.0)
        self.weight_offline.setSingleStep(0.05)
        self.weight_offline.setDecimals(2)
        self.weight_offline.setMinimumHeight(36)
        self.weight_offline.setStyleSheet(
            "QDoubleSpinBox{background:rgba(15,35,65,0.95);border:1px solid rgba(63,159,255,55);"
            "border-radius:8px;padding:6px 12px;color:#eef8ff;font-size:14px;font-weight:700;}"
            "QDoubleSpinBox:hover{border-color:rgba(94,228,255,87);background:rgba(20,45,80,0.95);}"
            "QDoubleSpinBox:focus{border-color:#28c9ff;}"
        )
        self.weight_offline.setValue(0.30)

        self.weight_online = NoWheelDoubleSpinBox()
        self.weight_online.setRange(0.0, 1.0)
        self.weight_online.setSingleStep(0.05)
        self.weight_online.setDecimals(2)
        self.weight_online.setMinimumHeight(36)
        self.weight_online.setStyleSheet(
            "QDoubleSpinBox{background:rgba(15,35,65,0.95);border:1px solid rgba(63,159,255,55);"
            "border-radius:8px;padding:6px 12px;color:#eef8ff;font-size:14px;font-weight:700;}"
            "QDoubleSpinBox:hover{border-color:rgba(94,228,255,87);background:rgba(20,45,80,0.95);}"
            "QDoubleSpinBox:focus{border-color:#28c9ff;}"
        )
        self.weight_online.setValue(0.34)

        self.weight_ai = NoWheelDoubleSpinBox()
        self.weight_ai.setRange(0.0, 1.0)
        self.weight_ai.setSingleStep(0.05)
        self.weight_ai.setDecimals(2)
        self.weight_ai.setMinimumHeight(36)
        self.weight_ai.setStyleSheet(
            "QDoubleSpinBox{background:rgba(15,35,65,0.95);border:1px solid rgba(63,159,255,55);"
            "border-radius:8px;padding:6px 12px;color:#eef8ff;font-size:14px;font-weight:700;}"
            "QDoubleSpinBox:hover{border-color:rgba(94,228,255,87);background:rgba(20,45,80,0.95);}"
            "QDoubleSpinBox:focus{border-color:#28c9ff;}"
        )
        self.weight_ai.setValue(0.06)

        self.weight_multimodal = NoWheelDoubleSpinBox()
        self.weight_multimodal.setRange(0.0, 1.0)
        self.weight_multimodal.setSingleStep(0.05)
        self.weight_multimodal.setDecimals(2)
        self.weight_multimodal.setMinimumHeight(36)
        self.weight_multimodal.setStyleSheet(
            "QDoubleSpinBox{background:rgba(15,35,65,0.95);border:1px solid rgba(63,159,255,55);"
            "border-radius:8px;padding:6px 12px;color:#eef8ff;font-size:14px;font-weight:700;}"
            "QDoubleSpinBox:hover{border-color:rgba(94,228,255,87);background:rgba(20,45,80,0.95);}"
            "QDoubleSpinBox:focus{border-color:#28c9ff;}"
        )
        self.weight_multimodal.setValue(0.12)

        self.weight_behavior = NoWheelDoubleSpinBox()
        self.weight_behavior.setRange(0.0, 1.0)
        self.weight_behavior.setSingleStep(0.05)
        self.weight_behavior.setDecimals(2)
        self.weight_behavior.setValue(0.10)

        self.weight_adaptive = NoWheelDoubleSpinBox()
        self.weight_adaptive.setRange(0.0, 1.0)
        self.weight_adaptive.setSingleStep(0.05)
        self.weight_adaptive.setDecimals(2)
        self.weight_adaptive.setValue(0.05)

        self.weight_graph = NoWheelDoubleSpinBox()
        self.weight_graph.setRange(0.0, 1.0)
        self.weight_graph.setSingleStep(0.05)
        self.weight_graph.setDecimals(2)
        self.weight_graph.setValue(0.02)

        self.ai_context_length = QSpinBox()
        self.ai_context_length.setRange(256, 4096)
        self.ai_context_length.setSingleStep(256)
        self.ai_context_length.setValue(512)
        self.ai_context_length.setToolTip("数值越大，AI 能看到的上下文越多，但检测耗时也会更长")

        threshold_label = QLabel("相似度阈值：")
        threshold_label.setMinimumHeight(28)
        param_layout.addWidget(threshold_label, 0, 0)
        param_layout.addWidget(self.similarity_threshold, 0, 1)
        
        weight_title = QLabel("【检测引擎权重】（总和应为1.0")
        weight_title.setStyleSheet("color: #5ad0ff; font-weight: bold;")
        weight_title.setMinimumHeight(28)
        param_layout.addWidget(weight_title, 1, 0, 1, 2)
        
        offline_label = QLabel("离线检测权重：")
        offline_label.setMinimumHeight(28)
        param_layout.addWidget(offline_label, 2, 0)
        param_layout.addWidget(self.weight_offline, 2, 1)
        online_label = QLabel("在线检测权重：")
        online_label.setMinimumHeight(28)
        param_layout.addWidget(online_label, 3, 0)
        param_layout.addWidget(self.weight_online, 3, 1)
        ai_weight_label = QLabel("AI 检测权重：")
        ai_weight_label.setMinimumHeight(28)
        param_layout.addWidget(ai_weight_label, 4, 0)
        param_layout.addWidget(self.weight_ai, 4, 1)
        multimodal_label = QLabel("多模态权重：")
        multimodal_label.setMinimumHeight(28)
        param_layout.addWidget(multimodal_label, 5, 0)
        param_layout.addWidget(self.weight_multimodal, 5, 1)
        behavior_label = QLabel("行为分析权重")
        behavior_label.setMinimumHeight(28)
        param_layout.addWidget(behavior_label, 6, 0)
        param_layout.addWidget(self.weight_behavior, 6, 1)
        adaptive_label = QLabel("自适应学习权重")
        adaptive_label.setMinimumHeight(28)
        param_layout.addWidget(adaptive_label, 7, 0)
        param_layout.addWidget(self.weight_adaptive, 7, 1)
        graph_label = QLabel("关系图谱权重")
        graph_label.setMinimumHeight(28)
        param_layout.addWidget(graph_label, 8, 0)
        param_layout.addWidget(self.weight_graph, 8, 1)
        
        ai_context_label = QLabel("AI 上下文长度：")
        ai_context_label.setMinimumHeight(28)
        param_layout.addWidget(ai_context_label, 9, 0)
        param_layout.addWidget(self.ai_context_length, 9, 1)
        
        timeout_title = QLabel("【超时配置】（秒）")
        timeout_title.setStyleSheet("color: #5ad0ff; font-weight: bold;")
        timeout_title.setMinimumHeight(28)
        param_layout.addWidget(timeout_title, 10, 0, 1, 2)
        
        self.core_wait_spin = QDoubleSpinBox()
        self.core_wait_spin.setRange(1.0, 30.0)
        self.core_wait_spin.setSingleStep(0.5)
        self.core_wait_spin.setDecimals(1)
        self.core_wait_spin.setValue(3.2)
        core_wait_label = QLabel("核心检测超时：")
        core_wait_label.setMinimumHeight(28)
        param_layout.addWidget(core_wait_label, 11, 0)
        param_layout.addWidget(self.core_wait_spin, 11, 1)
        
        self.extended_wait_spin = QDoubleSpinBox()
        self.extended_wait_spin.setRange(0.5, 20.0)
        self.extended_wait_spin.setSingleStep(0.5)
        self.extended_wait_spin.setDecimals(1)
        self.extended_wait_spin.setValue(1.6)
        extended_wait_label = QLabel("扩展检测超时：")
        extended_wait_label.setMinimumHeight(28)
        param_layout.addWidget(extended_wait_label, 12, 0)
        param_layout.addWidget(self.extended_wait_spin, 12, 1)
        
        self.api_timeout_spin = QSpinBox()
        self.api_timeout_spin.setRange(5, 60)
        self.api_timeout_spin.setSingleStep(5)
        self.api_timeout_spin.setValue(10)
        api_timeout_label = QLabel("API请求超时")
        api_timeout_label.setMinimumHeight(28)
        param_layout.addWidget(api_timeout_label, 13, 0)
        param_layout.addWidget(self.api_timeout_spin, 13, 1)

        self.detect_profile_combo = QComboBox()
        self._populate_detection_profile_options()
        self.detect_profile_combo.currentIndexChanged.connect(lambda *_: self._on_detection_profile_changed())
        self.detect_profile_label = QLabel("全量模式（核心结果先返回，扩展结果后台补充）")
        self.detect_profile_label.setObjectName('DetectProfileLabel')
        self.detect_profile_label.setWordWrap(True)
        profile_box = QWidget()
        profile_box_layout = QVBoxLayout(profile_box)
        profile_box_layout.setContentsMargins(0, 0, 0, 0)
        profile_box_layout.setSpacing(8)
        profile_box_layout.addWidget(self.detect_profile_combo)
        profile_box_layout.addWidget(self.detect_profile_label)
        profile_label = QLabel("检测模式：")
        profile_label.setMinimumHeight(28)
        param_layout.addWidget(profile_label, 14, 0)
        param_layout.addWidget(profile_box, 14, 1)
        layout.addWidget(param_group)

        engine_group = QGroupBox("引擎开")
        self.engine_group = engine_group
        engine_group.setMinimumHeight(240)
        engine_layout = QGridLayout(engine_group)
        engine_layout.setContentsMargins(20, 28, 20, 18)
        engine_layout.setHorizontalSpacing(18)
        engine_layout.setVerticalSpacing(12)

        self.engine_checks = {}
        engines = [
            ('google', 'Google Safe Browsing'),
            ('sucuri', 'Sucuri'),
            ('ip_reputation', 'IP 信誉'),
            ('urlscan', 'URLScan.io'),
            ('virustotal', 'VirusTotal'),
            ('ai', 'AI 检'),
            ('multimodal', '多模态分析'),
            ('behavior', '行为分析'),
            ('adaptive', '自适应分析'),
        ]
        for i, (key, label) in enumerate(engines):
            cb = QCheckBox(label)
            cb.setChecked(True)
            self.engine_checks[key] = cb
            engine_layout.addWidget(cb, i // 2, i % 2)
        layout.addWidget(engine_group)

        basic_group = QGroupBox("基础设置")
        self.basic_group = basic_group
        basic_group.setMinimumHeight(230)
        basic_layout = QVBoxLayout(basic_group)
        basic_layout.setContentsMargins(20, 28, 20, 18)
        basic_layout.setSpacing(12)

        self.auto_save_history = QCheckBox("检测后自动保存历史记录")
        self.auto_save_history.setChecked(True)
        self.auto_save_history.setMinimumHeight(30)
        basic_layout.addWidget(self.auto_save_history)

        self.clear_input_after_detect = QCheckBox("检测后自动清空输入")
        self.clear_input_after_detect.setMinimumHeight(30)
        basic_layout.addWidget(self.clear_input_after_detect)

        self.show_elapsed_time = QCheckBox("显示检测耗时")
        self.show_elapsed_time.setChecked(True)
        self.show_elapsed_time.setMinimumHeight(30)
        basic_layout.addWidget(self.show_elapsed_time)

        self.clipboard_monitor_check = QCheckBox("启用剪贴板监")
        self.clipboard_monitor_check.setChecked(False)
        self.clipboard_monitor_check.setToolTip("监听剪贴板中的 URL，用于快速检测")
        self.clipboard_monitor_check.setMinimumHeight(30)
        self.clipboard_monitor_check.toggled.connect(
            lambda checked: self._apply_runtime_auxiliary_setting('clipboard_monitor', checked)
        )
        basic_layout.addWidget(self.clipboard_monitor_check)

        self.floating_icon_check = QCheckBox("显示桌面悬浮")
        self.floating_icon_check.setChecked(False)
        self.floating_icon_check.setToolTip("在桌面右下角显示悬浮入口，用于快速切换 URL 检测")
        self.floating_icon_check.setMinimumHeight(30)
        self.floating_icon_check.toggled.connect(
            lambda checked: self._apply_runtime_auxiliary_setting('floating_icon', checked)
        )
        basic_layout.addWidget(self.floating_icon_check)

        layout.addWidget(basic_group)

        extension_group = QGroupBox("浏览器扩展管")
        self.extension_group = extension_group
        extension_layout = QGridLayout(extension_group)
        extension_layout.setContentsMargins(20, 28, 20, 18)
        extension_layout.setHorizontalSpacing(18)
        extension_layout.setVerticalSpacing(12)
        extension_layout.setColumnStretch(1, 1)

        browser_label = QLabel("目标浏览器：")
        browser_label.setMinimumHeight(28)
        extension_layout.addWidget(browser_label, 0, 0)

        self.extension_browser_combo = QComboBox()
        self.extension_browser_combo.addItem("自动选择（推荐）", "auto")
        self.extension_browser_combo.addItem("Microsoft Edge", "edge")
        self.extension_browser_combo.addItem("Google Chrome", "chrome")
        self.extension_browser_combo.currentIndexChanged.connect(self._refresh_extension_manager_summary)
        extension_layout.addWidget(self.extension_browser_combo, 0, 1)

        self.extension_summary_label = QLabel()
        self.extension_summary_label.setWordWrap(True)
        self.extension_summary_label.setStyleSheet("color:#dff5ff;font-size:12px;background-color:transparent;")
        extension_layout.addWidget(self.extension_summary_label, 1, 0, 1, 2)

        self.extension_api_status_label = QLabel("正在读取当前账号的浏览器扩展 API Key 状..")
        self.extension_api_status_label.setWordWrap(True)
        self.extension_api_status_label.setStyleSheet("color:#b8ddff;font-size:12px;background-color:transparent;")
        extension_layout.addWidget(self.extension_api_status_label, 2, 0, 1, 2)

        extension_btn_row = QHBoxLayout()
        extension_btn_row.setSpacing(10)
        self.extension_launch_btn = self._create_button("加载到已安装浏览", 180, 34, self._launch_browser_extension)
        extension_btn_row.addWidget(self.extension_launch_btn)
        self.extension_start_api_btn = self._create_button("启动本地API", 120, 34, self._start_local_api_server_from_ui)
        extension_btn_row.addWidget(self.extension_start_api_btn)
        self.extension_guided_launch_btn = self._create_button("启动独立测试窗口", 150, 34, self._guided_launch_browser_extension)
        extension_btn_row.addWidget(self.extension_guided_launch_btn)
        self.extension_request_key_btn = self._create_button("一键申请API Key", 140, 34, self._request_extension_api_key_for_current_user)
        extension_btn_row.addWidget(self.extension_request_key_btn)
        extension_btn_row.addStretch()
        extension_layout.addLayout(extension_btn_row, 3, 0, 1, 2)

        extension_btn_row_2 = QHBoxLayout()
        extension_btn_row_2.setSpacing(10)
        self.extension_diagnose_btn = self._create_button("诊断扩展环境", 130, 34, self._diagnose_extension_environment)
        extension_btn_row_2.addWidget(self.extension_diagnose_btn)
        self.extension_open_dir_btn = self._create_button("打开扩展目录", 130, 34, self._open_extension_directory)
        extension_btn_row_2.addWidget(self.extension_open_dir_btn)
        self.extension_open_doc_btn = self._create_button("打开安装说明", 130, 34, self._open_extension_install_doc)
        extension_btn_row_2.addWidget(self.extension_open_doc_btn)
        extension_btn_row_2.addStretch()
        extension_layout.addLayout(extension_btn_row_2, 4, 0, 1, 2)

        self.extension_result_label = QLabel("日常使用请点击“加载到已安装浏览器”。如果你要排查旧界面或缓存问题，再使用“启动独立测试窗口”")
        self.extension_result_label.setWordWrap(True)
        self.extension_result_label.setStyleSheet("color:#9dbddd;font-size:12px;background-color:transparent;")
        extension_layout.addWidget(self.extension_result_label, 5, 0, 1, 2)

        layout.addWidget(extension_group)

        if self.role in ('admin', 'super_admin'):
            extension_admin_group = QGroupBox("浏览器扩展 Key 管理")
            self.extension_admin_group = extension_admin_group
            admin_layout = QVBoxLayout(extension_admin_group)
            admin_layout.setContentsMargins(20, 24, 20, 18)
            admin_layout.setSpacing(12)

            policy_form = QGridLayout()
            policy_form.setHorizontalSpacing(16)
            policy_form.setVerticalSpacing(12)

            self.extension_auto_issue_check = QCheckBox("自动发放浏览器扩展 API Key")
            self.extension_auto_issue_check.setChecked(True)
            policy_form.addWidget(self.extension_auto_issue_check, 0, 0, 1, 3)

            validity_label = QLabel("默认有效期：")
            policy_form.addWidget(validity_label, 1, 0)
            self.extension_validity_value_spin = QSpinBox()
            self.extension_validity_value_spin.setRange(1, 3650)
            self.extension_validity_value_spin.setValue(30)
            self.extension_validity_value_spin.setMinimumWidth(96)
            self.extension_validity_value_spin.setButtonSymbols(QSpinBox.NoButtons)
            self.extension_validity_value_spin.setStyleSheet(
                "QSpinBox{background:#071829;color:#eef8ff;border:1px solid rgba(63,159,255,90);"
                "border-radius:10px;padding:7px 10px;font-size:13px;font-weight:700;}"
            )
            policy_form.addWidget(self.extension_validity_value_spin, 1, 1)
            self.extension_validity_unit_combo = QComboBox()
            self.extension_validity_unit_combo.addItem("小时", "hours")
            self.extension_validity_unit_combo.addItem("天", "days")
            self.extension_validity_unit_combo.addItem("年", "years")
            self.extension_validity_unit_combo.addItem("永久", "permanent")
            self.extension_validity_unit_combo.setMinimumWidth(120)
            self.extension_validity_unit_combo.currentIndexChanged.connect(self._toggle_extension_policy_validity_mode)
            policy_form.addWidget(self.extension_validity_unit_combo, 1, 2)

            api_base_label = QLabel("本地 API 地址")
            policy_form.addWidget(api_base_label, 2, 0)
            self.extension_api_base_edit = QLineEdit()
            self.extension_api_base_edit.setPlaceholderText("例如：http://127.0.0.1:8787")
            policy_form.addWidget(self.extension_api_base_edit, 2, 1, 1, 2)

            test_url_label = QLabel("自动测试链接")
            policy_form.addWidget(test_url_label, 3, 0)
            self.extension_test_url_edit = QLineEdit()
            self.extension_test_url_edit.setPlaceholderText("例如：https://example.com/")
            policy_form.addWidget(self.extension_test_url_edit, 3, 1, 1, 2)

            admin_layout.addLayout(policy_form)

            admin_btn_row = QHBoxLayout()
            admin_btn_row.setSpacing(10)
            self.extension_policy_save_btn = self._create_button("保存Key管理", 150, 34, self._save_extension_policy_from_ui)
            admin_btn_row.addWidget(self.extension_policy_save_btn)
            self.extension_request_refresh_btn = self._create_button("刷新申请列表", 130, 34, self.load_extension_api_requests)
            admin_btn_row.addWidget(self.extension_request_refresh_btn)
            self.extension_request_approve_btn = self._create_button("同意发放", 110, 34, self._approve_selected_extension_request)
            admin_btn_row.addWidget(self.extension_request_approve_btn)
            self.extension_request_reject_btn = self._create_button("拒绝申请", 110, 34, self._reject_selected_extension_request)
            admin_btn_row.addWidget(self.extension_request_reject_btn)
            self.extension_request_revoke_btn = self._create_button("撤销 Key", 110, 34, self._revoke_selected_extension_key)
            admin_btn_row.addWidget(self.extension_request_revoke_btn)
            admin_btn_row.addStretch()
            admin_layout.addLayout(admin_btn_row)

            issued_key_row = QHBoxLayout()
            issued_key_row.setSpacing(10)
            issued_key_row.addWidget(QLabel("选中 Key 新有效期"))
            self.extension_selected_validity_value_spin = QSpinBox()
            self.extension_selected_validity_value_spin.setRange(1, 3650)
            self.extension_selected_validity_value_spin.setValue(30)
            self.extension_selected_validity_value_spin.setMinimumWidth(96)
            self.extension_selected_validity_value_spin.setButtonSymbols(QSpinBox.NoButtons)
            self.extension_selected_validity_value_spin.setStyleSheet(
                "QSpinBox{background:#071829;color:#eef8ff;border:1px solid rgba(63,159,255,90);"
                "border-radius:10px;padding:7px 10px;font-size:13px;font-weight:700;}"
            )
            issued_key_row.addWidget(self.extension_selected_validity_value_spin)
            self.extension_selected_validity_unit_combo = QComboBox()
            self.extension_selected_validity_unit_combo.addItem("小时", "hours")
            self.extension_selected_validity_unit_combo.addItem("天", "days")
            self.extension_selected_validity_unit_combo.addItem("年", "years")
            self.extension_selected_validity_unit_combo.addItem("永久", "permanent")
            self.extension_selected_validity_unit_combo.setMinimumWidth(120)
            self.extension_selected_validity_unit_combo.currentIndexChanged.connect(self._toggle_extension_selected_validity_mode)
            issued_key_row.addWidget(self.extension_selected_validity_unit_combo)
            self.extension_request_update_validity_btn = self._create_button("更新选中 Key 有效期", 190, 34, self._update_selected_extension_key_validity)
            self.extension_request_update_validity_btn.setEnabled(False)
            issued_key_row.addWidget(self.extension_request_update_validity_btn)
            issued_key_row.addStretch()
            admin_layout.addLayout(issued_key_row)

            self.extension_admin_hint_label = QLabel("这里用于统一管理浏览器扩展的 API Key 发放策略、审核状态和有效时间。管理员只能处理普通用户，超级管理员可以处理全部用户")
            self.extension_admin_hint_label.setWordWrap(True)
            self.extension_admin_hint_label.setStyleSheet("color:#9dbddd;font-size:12px;background-color:transparent;")
            admin_layout.addWidget(self.extension_admin_hint_label)

            self.extension_request_table = QTableWidget()
            self.extension_request_table.setColumnCount(8)
            self.extension_request_table.setHorizontalHeaderLabels(["用户", "角色", "状态", "Key", "有效期至", "剩余时间", "申请时间", "审核"])
            extension_header = self.extension_request_table.horizontalHeader()
            extension_header.setSectionResizeMode(0, QHeaderView.Fixed)
            extension_header.setSectionResizeMode(1, QHeaderView.Fixed)
            extension_header.setSectionResizeMode(2, QHeaderView.Fixed)
            extension_header.setSectionResizeMode(3, QHeaderView.Stretch)
            extension_header.setSectionResizeMode(4, QHeaderView.Fixed)
            extension_header.setSectionResizeMode(5, QHeaderView.Fixed)
            extension_header.setSectionResizeMode(6, QHeaderView.Fixed)
            extension_header.setSectionResizeMode(7, QHeaderView.Fixed)
            self.extension_request_table.setColumnWidth(0, 170)
            self.extension_request_table.setColumnWidth(1, 96)
            self.extension_request_table.setColumnWidth(2, 90)
            self.extension_request_table.setColumnWidth(4, 150)
            self.extension_request_table.setColumnWidth(5, 130)
            self.extension_request_table.setColumnWidth(6, 170)
            self.extension_request_table.setColumnWidth(7, 130)
            self.extension_request_table.verticalHeader().setDefaultSectionSize(46)
            self.extension_request_table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.extension_request_table.setSelectionMode(QAbstractItemView.SingleSelection)
            self.extension_request_table.itemSelectionChanged.connect(self._populate_extension_request_validity_editor)
            admin_layout.addWidget(self.extension_request_table)

            layout.addWidget(extension_admin_group)
            extension_admin_group.setVisible(False)

        resource_group = QGroupBox("资源管理")
        self.resource_group = resource_group
        resource_group.setMinimumHeight(200)
        resource_layout = QGridLayout(resource_group)
        resource_layout.setContentsMargins(20, 28, 20, 18)
        resource_layout.setHorizontalSpacing(18)
        resource_layout.setVerticalSpacing(12)
        resource_layout.setColumnMinimumWidth(0, 180)
        resource_layout.setColumnStretch(1, 1)
        for row_index in range(4):
            resource_layout.setRowMinimumHeight(row_index, 44)

        resource_title = QLabel("【性能与并发")
        resource_title.setStyleSheet("color: #5ad0ff; font-weight: bold;")
        resource_title.setMinimumHeight(28)
        resource_layout.addWidget(resource_title, 0, 0, 1, 2)

        self.thread_workers_spin = QSpinBox()
        self.thread_workers_spin.setRange(2, 16)
        self.thread_workers_spin.setSingleStep(1)
        self.thread_workers_spin.setValue(6)
        self.thread_workers_spin.setToolTip("在线检测并发线程数，数值越大并发越高，但资源占用也越高")
        thread_workers_label = QLabel("并发线程数：")
        thread_workers_label.setMinimumHeight(28)
        resource_layout.addWidget(thread_workers_label, 1, 0)
        resource_layout.addWidget(self.thread_workers_spin, 1, 1)

        self.connection_pool_spin = QSpinBox()
        self.connection_pool_spin.setRange(5, 50)
        self.connection_pool_spin.setSingleStep(5)
        self.connection_pool_spin.setValue(10)
        self.connection_pool_spin.setToolTip("HTTP连接池大小，影响网络请求并发能力")
        connection_pool_label = QLabel("连接池大小：")
        connection_pool_label.setMinimumHeight(28)
        resource_layout.addWidget(connection_pool_label, 2, 0)
        resource_layout.addWidget(self.connection_pool_spin, 2, 1)

        self.playwright_timeout_spin = QSpinBox()
        self.playwright_timeout_spin.setRange(5, 60)
        self.playwright_timeout_spin.setSingleStep(5)
        self.playwright_timeout_spin.setValue(9)
        self.playwright_timeout_spin.setToolTip("Playwright无头浏览器页面加载超时时间（秒）")
        playwright_timeout_label = QLabel("浏览器超时：")
        playwright_timeout_label.setMinimumHeight(28)
        resource_layout.addWidget(playwright_timeout_label, 3, 0)
        resource_layout.addWidget(self.playwright_timeout_spin, 3, 1)

        layout.addWidget(resource_group)

        tools_group = QGroupBox("系统工具")
        self.tools_group = tools_group
        tools_group.setMinimumHeight(120)
        tools_layout = QGridLayout(tools_group)
        tools_layout.setContentsMargins(20, 28, 20, 18)
        tools_layout.setHorizontalSpacing(14)
        tools_layout.setVerticalSpacing(12)

        self.db_backup_btn = HoverLiftButton("备份数据")
        self.db_backup_btn.clicked.connect(self._backup_database)
        tools_layout.addWidget(self.db_backup_btn, 0, 0)
        self.db_restore_btn = HoverLiftButton("恢复数据")
        self.db_restore_btn.clicked.connect(self._restore_database)
        tools_layout.addWidget(self.db_restore_btn, 0, 1)

        self.tools_hint_label = QLabel("支持数据库备份恢复。更多系统工具请使用左下角设置菜单中的【系统设置】")
        self.tools_hint_label.setWordWrap(True)
        self.tools_hint_label.setStyleSheet("color:#9dbddd;font-size:12px;background-color:transparent;")
        tools_layout.addWidget(self.tools_hint_label, 1, 0, 1, 2)

        layout.addWidget(tools_group)

        shortcut_group = QGroupBox("快捷键设")
        self.shortcut_group = shortcut_group
        shortcut_group.setMinimumHeight(200)
        shortcut_layout = QVBoxLayout(shortcut_group)
        shortcut_layout.setContentsMargins(20, 28, 20, 18)
        shortcut_layout.setSpacing(12)

        self.shortcut_table = QTableWidget()
        self.shortcut_table.setColumnCount(4)
        self.shortcut_table.setHorizontalHeaderLabels(["快捷键", "描述", "快捷键", "描述"])
        self.shortcut_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.shortcut_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.shortcut_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.shortcut_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Interactive)
        self.shortcut_table.setColumnWidth(1, 138)
        self.shortcut_table.setColumnWidth(3, 138)
        self.shortcut_table.horizontalHeader().setStretchLastSection(False)
        self.shortcut_table.verticalHeader().setVisible(False)
        self.shortcut_table.setSelectionBehavior(QAbstractItemView.SelectItems)
        self.shortcut_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.shortcut_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.shortcut_table.setAlternatingRowColors(False)
        self.shortcut_table.setMaximumHeight(220)
        self.shortcut_table.itemDoubleClicked.connect(lambda *_: self._edit_shortcut())
        self.shortcut_table.setStyleSheet("""
            QTableWidget {
                background-color: rgba(9, 27, 48, 0.96);
                color: #eef8ff;
                font-size:13px;
                border: 1px solid rgba(0, 212, 255, 51);
                border-radius: 12px;
            }
            QTableWidget::item {
                padding: 5px;
            }
            QTableWidget::item:selected {
                background-color: rgba(0, 212, 255, 51);
            }
            QHeaderView::section {
                background-color: rgba(11, 31, 56, 0.98);
                color: #00d4ff;
                border: none;
                padding: 5px;
                font-weight: bold;
            }
        """)
        shortcut_layout.addWidget(self.shortcut_table)

        shortcut_btn_layout = QHBoxLayout()
        self.edit_shortcut_btn = HoverLiftButton("编辑快捷")
        self.edit_shortcut_btn.clicked.connect(self._edit_shortcut)
        shortcut_btn_layout.addWidget(self.edit_shortcut_btn)
        self.reset_shortcut_btn = HoverLiftButton("重置选中")
        self.reset_shortcut_btn.clicked.connect(self._reset_shortcut)
        shortcut_btn_layout.addWidget(self.reset_shortcut_btn)
        self.reset_all_shortcuts_btn = HoverLiftButton("重置全部")
        self.reset_all_shortcuts_btn.clicked.connect(self._reset_all_shortcuts)
        shortcut_btn_layout.addWidget(self.reset_all_shortcuts_btn)
        shortcut_btn_layout.addStretch()
        shortcut_layout.addLayout(shortcut_btn_layout)

        self._load_shortcuts()
        # 隐藏快捷键设置（与主窗口功能重复
        # layout.addWidget(shortcut_group)

        self.save_btn = self._create_button("保存设置", 130, 35, self.save_settings)
        layout.addWidget(self.save_btn)
        self.save_feedback_label = QLabel("主题会立即预览；悬浮窗和剪贴板监控点击后会马上生效，点“保存设置”可在下次启动继续保持")
        self.save_feedback_label.setStyleSheet("color:#9dbddd;font-size:12px;background-color:transparent;")
        layout.addWidget(self.save_feedback_label)

        self._apply_role_specific_settings_visibility()
        if self.isVisible():
            self._schedule_settings_runtime_refresh(120)
        layout.addStretch()
        return page

    def _backup_database(self):
        backup_dir = os.path.join(os.path.dirname(__file__), 'backups')
        os.makedirs(backup_dir, exist_ok=True)
        default_name = f'phishing-backup-{datetime.now().strftime("%Y%m%d-%H%M%S")}.db'
        path, _ = QFileDialog.getSaveFileName(self, "备份数据", os.path.join(backup_dir, default_name), "SQLite数据(*.db)")
        if not path:
            return
        try:
            backup_database(path)
            self._info("备份完成", f"数据库已备份到：\n{path}")
        except Exception as exc:
            self._error("备份失败", str(exc))

    def _restore_database(self):
        path, _ = QFileDialog.getOpenFileName(self, "恢复数据", os.path.join(os.path.dirname(__file__), 'backups'), "SQLite数据(*.db)")
        if not path:
            return
        if not self._confirm("确认恢复", "恢复数据库会覆盖当前数据，确定继续吗"):
            return
        try:
            restore_database(path)
            if hasattr(self.main_window, 'history_page') and self.main_window.history_page:
                self.main_window.history_page.load_history()
            if hasattr(self.main_window, 'stats_page') and self.main_window.stats_page:
                refresh = getattr(self.main_window.stats_page, 'refresh_stats', None)
                if callable(refresh):
                    refresh()
            self._info("恢复完成", f"数据库已从以下备份恢复：\n{path}")
        except Exception as exc:
            self._error("恢复失败", str(exc))

    def _extension_required_files(self):
        return [
            'manifest.json',
            'background.js',
            'content.js',
            'popup.html',
            'popup.css',
            'popup.js',
            'options.html',
            'options.css',
            'options.js',
            os.path.join('icons', 'icon16.png'),
            os.path.join('icons', 'icon48.png'),
            os.path.join('icons', 'icon128.png'),
        ]

    def _available_browser_paths(self):
        result = {}
        for browser_key, candidates in (('edge', EDGE_BROWSER_PATHS), ('chrome', CHROME_BROWSER_PATHS)):
            for candidate in candidates:
                if os.path.exists(candidate):
                    result[browser_key] = candidate
                    break
        return result

    def _resolve_browser_choice(self):
        selected = self.extension_browser_combo.currentData() if hasattr(self, 'extension_browser_combo') else 'auto'
        available = self._available_browser_paths()
        if selected and selected != 'auto':
            return selected, available.get(selected), available
        for browser_key in ('edge', 'chrome'):
            if browser_key in available:
                return browser_key, available[browser_key], available
        return 'auto', None, available

    def _validate_extension_files(self):
        missing = []
        for relative_path in self._extension_required_files():
            target = os.path.join(EXTENSION_DIR, relative_path)
            if not os.path.exists(target):
                missing.append(relative_path)
        return missing

    def _browser_profile_dir(self, browser_key, clean=False):
        profile_dir = os.path.join(EXTENSION_PROFILE_ROOT, browser_key)
        if clean and os.path.isdir(profile_dir):
            shutil.rmtree(profile_dir, ignore_errors=True)
        os.makedirs(profile_dir, exist_ok=True)
        return profile_dir

    def _browser_process_name(self, browser_path):
        return os.path.basename(str(browser_path or '')).strip()

    def _is_browser_running(self, browser_path):
        process_name = self._browser_process_name(browser_path)
        if not process_name:
            return False
        try:
            result = subprocess.run(
                ['tasklist', '/FI', f'IMAGENAME eq {process_name}'],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
            )
        except Exception:
            return False
        output = f"{result.stdout or ''}\n{result.stderr or ''}"
        return process_name.lower() in output.lower()

    def _browser_extensions_url(self, browser_key):
        if browser_key == 'chrome':
            return 'chrome://extensions/'
        return 'edge://extensions/'

    def _open_browser_url(self, browser_path, url):
        subprocess.Popen([browser_path, url], cwd=os.path.dirname(browser_path))

    def _copy_text_to_clipboard(self, text):
        app = QApplication.instance()
        if app is None:
            return False
        clipboard = app.clipboard()
        if clipboard is None:
            return False
        clipboard.setText(str(text or ''))
        return True

    def _managed_extension_runtime_defaults(self):
        return {
            'pageToastEnabled': True,
            'showSafePageToast': True,
            'sensitiveMonitorEnabled': True,
            'monitorDangerAlertEnabled': True,
            'monitorSmsEnabled': True,
        }

    def _stop_browser_processes(self, browser_path):
        process_name = self._browser_process_name(browser_path)
        if not process_name:
            return False, '未能识别浏览器进程名'
        try:
            result = subprocess.run(
                ['taskkill', '/IM', process_name, '/F'],
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
            )
        except OSError as exc:
            return False, str(exc)
        output = (result.stdout or '').strip()
        error_output = (result.stderr or '').strip()
        if result.returncode not in (0, 128):
            return False, error_output or output or f'taskkill 返回代码 {result.returncode}'
        for _ in range(20):
            if not self._is_browser_running(browser_path):
                return True, output or '浏览器已关闭'
            time.sleep(0.3)
        return False, '浏览器进程关闭超时，请手动关闭后重试'

    def _open_local_target(self, target_path, target_label):
        if not os.path.exists(target_path):
            self._error(
                "打开失败",
                f"未找到{target_label}",
                informative_text="请先确认相关文件已经生成",
                detailed_text=target_path,
            )
            return
        try:
            os.startfile(target_path)
        except OSError as exc:
            self._error(
                "打开失败",
                f"无法打开{target_label}",
                informative_text="请检查文件权限，或确认系统里已经关联默认打开方式",
                detailed_text=str(exc),
            )

    def _open_extension_directory(self):
        self._open_local_target(EXTENSION_DIR, "浏览器扩展目")

    def _open_extension_install_doc(self):
        self._open_local_target(EXTENSION_DOC_FILE, "浏览器扩展安装说")

    def _extension_diagnostic_state(self):
        missing = self._validate_extension_files()
        browser_key, browser_path, available = self._resolve_browser_choice()
        username, role = self._current_session_identity()
        policy = get_extension_policy()
        api_ok, api_message, api_detail = self._check_local_api_health(policy.get('api_base_url'))
        status_payload = get_extension_status_payload(username, role) if username else {
            'assignment': {
                'status': STATUS_NONE,
                'masked_api_key': '暂未申请 API Key',
                'expires_at': '',
                'is_active': False,
            },
            'policy': policy,
        }
        return {
            'missing': missing,
            'browser_key': browser_key,
            'browser_path': browser_path,
            'available_browsers': available,
            'username': username,
            'role': role,
            'policy': status_payload.get('policy') or policy,
            'assignment': status_payload.get('assignment') or {},
            'api_ok': api_ok,
            'api_message': api_message,
            'api_detail': api_detail,
            'managed_exists': os.path.exists(MANAGED_CONFIG_FILE),
            'managed_config_file': MANAGED_CONFIG_FILE,
        }

    def _diagnose_extension_environment(self):
        state = self._extension_diagnostic_state()
        missing = state['missing']
        assignment = state['assignment']
        recommendations = []

        if missing:
            recommendations.append('先补齐浏览器扩展文件，再进行一键加载')
        if not state['browser_path']:
            recommendations.append('当前没有找到可用浏览器，请先安装 Edge 或 Chrome')
        if not state['api_ok']:
            recommendations.append('先点击“启动本地API”，确认接口可用')
        if not state['username']:
            recommendations.append('当前未识别到登录用户，请重新登录系统')
        elif assignment.get('status') == STATUS_PENDING:
            recommendations.append('当前账号 API Key 申请还在审核中，请等待管理员审核')
        elif not assignment.get('api_key') and not assignment.get('masked_api_key'):
            recommendations.append('当前还没有可用 API Key，请先申请或发放')
        if not recommendations:
            recommendations.append('环境已基本就绪，可以先点击“加载到已安装浏览器”')
            recommendations.append('如果浏览器当前已经打开，系统会自动打开扩展管理页并引导你手动选择扩展目录')

        browser_name_map = {
            'edge': 'Microsoft Edge',
            'chrome': 'Google Chrome',
        }
        available_text = []
        for key in ('edge', 'chrome'):
            available_text.append(f"{browser_name_map.get(key, key)}：{'已找到' if key in state['available_browsers'] else '未找到'}")

        detail_lines = [
            f"当前用户：{state['username'] or '未识'}",
            f"当前角色：{state['role'] or '未识'}",
            f"浏览器目标：{browser_name_map.get(state['browser_key'], '自动选择')}",
            f"浏览器路径：{state['browser_path'] or '未找'}",
            f"浏览器检测：{''.join(available_text)}",
            f"本地 API：{'已启动' if state['api_ok'] else '未启动'}",
            f"API 提示：{state['api_message']}",
            f"API Key 状态：{self._extension_status_text(assignment.get('status') or STATUS_NONE)}",
            f"当前 Key：{assignment.get('masked_api_key') or '暂未申请 API Key'}",
            f"自动发放：{'开' if state['policy'].get('auto_issue_enabled') else '关闭'}",
            f"默认有效期：{state['policy'].get('validity_value')} {state['policy'].get('validity_unit')}",
            f"受管配置文件：{'已生' if state['managed_exists'] else '尚未生成'}",
            f"配置路径：{state['managed_config_file']}",
        ]
        if missing:
            detail_lines.append(f"缺失文件：{', '.join(missing)}")
        if state['api_detail']:
            detail_lines.append(f"API 明细：{state['api_detail']}")

        self._info(
            '扩展环境诊断',
            '已完成浏览器扩展环境诊断',
            informative_text='下一步建议：' + ' '.join(recommendations),
            detailed_text='\n'.join(detail_lines),
        )

    def _write_extension_launch_guide(
        self,
        *,
        browser_name,
        profile_dir,
        managed_payload,
        assignment,
        verify_ok,
        verify_message,
        start_message,
    ):
        os.makedirs(EXTENSION_PROFILE_ROOT, exist_ok=True)
        guide_path = os.path.join(EXTENSION_PROFILE_ROOT, 'browser_extension_launch_guide.html')
        guide_html = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <title>浏览器扩展引导测/title>
  <style>
    body {{
      margin: 0;
      padding: 24px;
      font-family: "Segoe UI", "Microsoft YaHei", sans-serif;
      background: linear-gradient(180deg, #071120, #0d1d36);
      color: #eef7ff;
    }}
    .wrap {{
      max-width: 920px;
      margin: 0 auto;
      display: grid;
      gap: 18px;
    }}
    .card {{
      background: rgba(8, 24, 46, 0.92);
      border: 1px solid rgba(91, 202, 255, 0.18);
      border-radius: 20px;
      padding: 20px 22px;
      box-shadow: 0 18px 36px rgba(0, 0, 0, 0.28);
    }}
    h1, h2 {{ margin: 0 0 12px; }}
    p, li {{ line-height: 1.7; color: #cde6ff; }}
    .ok {{ color: #43df8f; }}
    .warn {{ color: #ffd45a; }}
    .meta {{ display: grid; gap: 8px; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 12px; margin-top: 12px; }}
    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 40px;
      padding: 0 16px;
      border-radius: 12px;
      text-decoration: none;
      color: #fff;
      background: linear-gradient(135deg, #39c3ff, #28d7bf);
      font-weight: 700;
    }}
    code {{
      display: block;
      padding: 10px 12px;
      border-radius: 12px;
      background: rgba(255, 255, 255, 0.06);
      color: #eef7ff;
      word-break: break-all;
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>浏览器扩展引导测/h1>
      <p>这个窗口由钓鱼链接检测系统自动启动。它会加载当前项目里的最新扩展文件，并使用当前账号的受管配置/p>
      <div class="actions">
        <a class="btn" href="{html.escape(managed_payload.get('pendingTestUrl') or 'https://example.com/')}" target="_blank" rel="noreferrer">打开测试链接</a>
        <a class="btn" href="{Path(EXTENSION_DOC_FILE).resolve().as_uri()}" target="_blank" rel="noreferrer">查看安装说明</a>
      </div>
    </div>
    <div class="card">
      <h2>当前状/h2>
      <div class="meta">
        <div>浏览器：<strong>{html.escape(browser_name)}</strong></div>
        <div>当前 Keystrong>{html.escape(assignment.get('masked_api_key') or '暂未申请 API Key')}</strong></div>
        <div>本地 APIspan class="{ 'ok' if verify_ok else 'warn' }">{html.escape(start_message)}</span></div>
        <div>自动验链span class="{ 'ok' if verify_ok else 'warn' }">{html.escape(verify_message)}</span></div>
      </div>
    </div>
    <div class="card">
      <h2>如果你之前看到的是旧的细长界/h2>
      <ol>
        <li>请关闭浏览器里原来已经打开的旧扩展弹窗/li>
        <li>优先使用这个新窗口右上角的扩展图标，不要继续点旧浏览器里的历史实例/li>
        <li>如果这里仍然不对，请回到桌面端点击“诊断扩展环境”，看中文错误提示/li>
      </ol>
    </div>
    <div class="card">
      <h2>本次受管配置</h2>
      <div class="meta">
        <div>专用配置目录/div>
        <code>{html.escape(profile_dir)}</code>
        <div>扩展目录/div>
        <code>{html.escape(EXTENSION_DIR)}</code>
        <div>受管配置文件/div>
        <code>{html.escape(MANAGED_CONFIG_FILE)}</code>
      </div>
    </div>
  </div>
</body>
</html>
"""
        Path(guide_path).write_text(guide_html, encoding='utf-8')
        return guide_path

    def _open_running_browser_extension_manager(self, browser_key, browser_path, assignment):
        browser_names = {
            'edge': 'Microsoft Edge',
            'chrome': 'Google Chrome',
        }
        browser_name = browser_names.get(browser_key, '浏览')
        extensions_url = self._browser_extensions_url(browser_key)
        opened_targets = []
        try:
            self._open_browser_url(browser_path, extensions_url)
            opened_targets.append(extensions_url)
        except OSError as exc:
            self._warn(
                '打开扩展管理页失',
                f'无法自动打开 {browser_name} 的扩展管理页',
                detailed_text=str(exc),
            )
        try:
            os.startfile(EXTENSION_DIR)
            opened_targets.append(EXTENSION_DIR)
        except OSError:
            pass
        copied = self._copy_text_to_clipboard(EXTENSION_DIR)
        copied_hint = '扩展目录路径已复制到剪贴板' if copied else '扩展目录路径复制失败，请手动复制下方路径'
        self._info(
            '已打开当前浏览器的扩展管理',
            f'检测到 {browser_name} 当前正在运行。浏览器安全机制不允许桌面程序把未解压扩展直接注入到正在运行的正式浏览器',
            informative_text=(
                '我已经为你打开扩展管理页，并准备好了扩展目录'
                '请在浏览器里开启“开发者模式”，点击“加载已解压的扩展程序”，选择当前扩展目录'
                f'如果扩展管理页没有自动跳出来，请在当前浏览器地址栏直接输入 {extensions_url}'
                f'{copied_hint}'
            ),
            detailed_text=(
                f'浏览器：{browser_path}\n'
                f'扩展管理页：{extensions_url}\n'
                f'扩展目录：{EXTENSION_DIR}\n'
                f'当前 Key：{assignment.get("masked_api_key") or "暂未申请 API Key"}\n'
                f'已打开目标：{", ".join(opened_targets) if opened_targets else ""}'
            ),
        )

    def _guided_launch_browser_extension(self):
        self._launch_browser_extension(guided=True)

    def _current_session_identity(self):
        owner = getattr(self, 'main_window', None) or self.window()
        username = str(getattr(owner, 'username', '') or '').strip()
        role = str(getattr(owner, 'role', self.role) or self.role or 'user').strip() or 'user'
        return username, role

    def _api_error_text(self, error_code, fallback=''):
        mapping = {
            'missing_api_key': '本地 API 没有收到 API Key，请先发放或同步浏览器扩展 API Key',
            'invalid_api_key': '浏览器扩展 API Key 无效或已经过期，请重新发放后再试',
            'rate_limited': '本地 API 目前触发了限流，请稍后再试',
            'invalid_url': fallback or '测试链接格式不正确，请在 Key管理里检查自动测试链接',
            'detect_failed': fallback or '测试链接检测失败，请稍后重试',
            'not_found': '本地 API 未找到对应接口，请检查 API 服务版本',
        }
        return mapping.get(str(error_code or '').strip(), fallback or '本地 API 返回了无法识别的错误')

    def _extension_status_text(self, status):
        mapping = {
            STATUS_NONE: '暂未申请',
            STATUS_PENDING: '审核',
            STATUS_APPROVED: '已发',
            'rejected': '已拒',
            'revoked': '已撤销',
            'expired': '已过',
        }
        text = str(status or STATUS_NONE).strip() or STATUS_NONE
        return mapping.get(text, text)

    def _extension_user_guidance(self, status, auto_issue_enabled):
        code = str(status or STATUS_NONE).strip() or STATUS_NONE
        if code == STATUS_PENDING:
            return '你的浏览器扩展 API Key 正在审核中，请等待管理员审核'
        if code == STATUS_EXPIRED:
            return '你的浏览器扩展 API Key 已过期，请点击下方“重新申请 API Key”'
        if code == STATUS_REVOKED:
            return '你的浏览器扩展 API Key 已被撤销，请点击下方“重新申请 API Key”'
        if code == 'rejected':
            return '你的浏览器扩展 API Key 申请已被拒绝，请修改后重新申请'
        if code == STATUS_APPROVED:
            return '当前浏览器扩展 API Key 已发放，加载扩展时会自动写入，无需手动输入'
        if auto_issue_enabled:
            return '当前策略已开启自动发放。点击“一键加载到浏览器”时会自动领取并写入扩展'
        return '当前策略未开启自动发放。你可以点击下方“一键申请API Key”，等待管理员审核'

    def _sync_extension_managed_config_for_current_user(self, username, assignment, policy):
        normalized_username = str(username or '').strip()
        if not normalized_username:
            return None
        assignment = assignment or {}
        status = str(assignment.get('status') or STATUS_NONE).strip() or STATUS_NONE
        active = bool(assignment.get('is_active')) and status == STATUS_APPROVED
        api_key = assignment.get('api_key') if active else ''
        status_message = self._extension_user_guidance(status, bool((policy or {}).get('auto_issue_enabled')))
        try:
            return write_managed_extension_config(
                normalized_username,
                api_key=api_key or '',
                masked_api_key=assignment.get('masked_api_key') or '',
                api_base_url=(policy or {}).get('api_base_url') or 'http://127.0.0.1:8787',
                test_url=(policy or {}).get('test_url') or 'https://example.com/',
                assignment_status=status,
                status_message=status_message,
                expires_at=assignment.get('expires_at') or '',
                remaining_lifetime_text=assignment.get('remaining_lifetime_text') or '',
                is_permanent=bool(assignment.get('is_permanent')),
                managed_preferences=self._managed_extension_runtime_defaults(),
            )
        except OSError:
            return None

    def _check_local_api_health(self, api_base_url, timeout=2.5):
        base_url = str(api_base_url or '').strip()
        if not base_url:
            return False, '未配置本地 API 地址', ''
        try:
            health_url = urllib.parse.urljoin(base_url.rstrip('/') + '/', 'health')
            request = urllib.request.Request(health_url, method='GET')
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read().decode('utf-8', errors='replace') or '{}')
            return True, f"本地 API 已启动：{payload.get('status', 'ok')}", ''
        except urllib.error.HTTPError as exc:
            return False, f"本地 API 返回异常状态：{exc.code}", str(exc)
        except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError) as exc:
            return False, '本地 API 当前未启动', str(exc)

    def _start_local_api_server(self, *, show_message=False):
        policy = get_extension_policy()
        api_base_url = policy.get('api_base_url') or 'http://127.0.0.1:8787'
        ok, message, detail = self._check_local_api_health(api_base_url)
        if ok:
            if show_message:
                self._info('本地 API 已就', message, detailed_text=detail)
            return True, message

        parsed = urllib.parse.urlparse(api_base_url)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
            if show_message:
                self._error(
                    '启动失败',
                    '本地 API 地址格式不正确',
                    informative_text='请在后台管理 Key 管理里检查“本地 API 地址”',
                    detailed_text=api_base_url,
                )
            return False, '本地 API 地址格式不正确'

        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        command = [sys.executable, API_SERVER_ENTRY, 'serve', '--host', host, '--port', str(port)]
        startupinfo = None
        creationflags = 0
        if os.name == 'nt' and hasattr(subprocess, 'STARTUPINFO'):
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= getattr(subprocess, 'STARTF_USESHOWWINDOW', 0)
            creationflags = getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0) | getattr(subprocess, 'DETACHED_PROCESS', 0)

        try:
            _api_log_path = os.path.join(os.path.dirname(API_SERVER_ENTRY), '..', 'cache', 'api_server_err.log')
            os.makedirs(os.path.dirname(_api_log_path), exist_ok=True)
            _api_log_fh = open(_api_log_path, 'a', encoding='utf-8')
            proc = subprocess.Popen(
                command,
                cwd=os.path.dirname(API_SERVER_ENTRY),
                stdout=_api_log_fh,
                stderr=subprocess.STDOUT,
                startupinfo=startupinfo,
                creationflags=creationflags,
            )
            _api_log_fh.close()
        except FileNotFoundError as exc:
            if show_message:
                self._error(
                    '启动失败',
                    '没有找到用于启动本地 API 的 Python 环境',
                    informative_text='请确认当前程序安装完整，或检查 Python 解释器路径',
                    detailed_text=str(exc),
                )
            return False, '没有找到用于启动本地 API 的 Python 环境'
        except OSError as exc:
            if show_message:
                self._error(
                    '启动失败',
                    '本地 API 启动失败',
                    informative_text='请检查端口是否被占用，或系统是否阻止了后台服务启动',
                    detailed_text=str(exc),
                )
            return False, '本地 API 启动失败'

        max_retries = 12
        retry_interval = 0.25
        if not show_message:
            max_retries = 5
            retry_interval = 0.15

        for attempt in range(max_retries):
            time.sleep(retry_interval)
            ok, message, detail = self._check_local_api_health(api_base_url, timeout=1.0)
            if ok:
                if show_message:
                    self._info('本地 API 已启动', message)
                return True, message

        if show_message:
            self._error(
                '启动失败',
                f'本地 API 在 {max_retries * retry_interval:.1f}s 内没有成功启动',
                informative_text='请稍后重试，或先检查端口占用情况',
                detailed_text=detail or f'已等待 {max_retries * retry_interval:.1f} 秒',
            )
        return False, '本地 API 在预期时间内没有成功启动'

    def _start_local_api_server_from_ui(self):
        from qt_compat import QProgressDialog, Qt, QApplication

        policy = get_extension_policy()
        api_base_url = policy.get('api_base_url') or 'http://127.0.0.1:8787'

        ok, message, detail = self._check_local_api_health(api_base_url)
        if ok:
            self._info('本地 API 已就绪', message, detailed_text=detail)
            self._refresh_extension_manager_summary()
            return

        parsed = urllib.parse.urlparse(api_base_url)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname:
            self._error(
                '启动失败',
                '本地 API 地址格式不正确',
                informative_text='请在后台管理 Key 管理里检查"本地 API 地址"',
                detailed_text=api_base_url,
            )
            return

        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        command = [sys.executable, API_SERVER_ENTRY, 'serve', '--host', host, '--port', str(port)]
        startupinfo = None
        creationflags = 0
        if os.name == 'nt' and hasattr(subprocess, 'STARTUPINFO'):
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= getattr(subprocess, 'STARTF_USESHOWWINDOW', 0)
            creationflags = getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0) | getattr(subprocess, 'DETACHED_PROCESS', 0)

        try:
            _api_log_path = os.path.join(os.path.dirname(API_SERVER_ENTRY), '..', 'cache', 'api_server_err.log')
            os.makedirs(os.path.dirname(_api_log_path), exist_ok=True)
            _api_log_fh = open(_api_log_path, 'a', encoding='utf-8')
            proc = subprocess.Popen(
                command,
                cwd=os.path.dirname(API_SERVER_ENTRY),
                stdout=_api_log_fh,
                stderr=subprocess.STDOUT,
                startupinfo=startupinfo,
                creationflags=creationflags,
            )
            _api_log_fh.close()
        except (FileNotFoundError, OSError) as exc:
            self._error('启动失败', f'无法启动 API 服务: {exc}')
            return

        from qt_compat import QThread, QObject, pyqtSignal
        import threading

        class ApiStartupWorker(QObject):
            finished = pyqtSignal(bool, str, str)
            progress = pyqtSignal(int)

            def __init__(self, api_base_url_val):
                super().__init__()
                self.api_base_url = api_base_url_val
                self._cancelled = False

            def cancel(self):
                self._cancelled = True

            def run(self):
                max_checks = 15
                for i in range(max_checks):
                    if self._cancelled:
                        self.finished.emit(False, '', '用户取消')
                        return
                    self.progress.emit(i + 1)
                    time.sleep(0.25)
                    ok2, msg, _det = self._check_health()
                    if ok2:
                        self.finished.emit(True, msg, '')
                        return
                self.finished.emit(False, '', '')

            def _check_health(self):
                base_url = str(self.api_base_url or '').strip()
                if not base_url:
                    return False, '', ''
                try:
                    health_url = urllib.parse.urljoin(base_url.rstrip('/') + '/', 'health')
                    request = urllib.request.Request(health_url, method='GET')
                    with urllib.request.urlopen(request, timeout=1) as response:
                        payload = json.loads(response.read().decode('utf-8', errors='replace') or '{}')
                    return True, f"本地 API 已启动：{payload.get('status', 'ok')}", ''
                except Exception:
                    return False, '', ''

        worker = ApiStartupWorker(api_base_url)
        worker_thread = QThread()
        worker.moveToThread(worker_thread)
        worker_thread.started.connect(worker.run)

        progress = QProgressDialog('正在启动本地 API 服务...\n请稍候（最多等待4秒）', '取消', 0, 15, self)
        progress.setWindowModality(Qt.WindowModal)
        progress.setMinimumDuration(200)
        progress.setAutoClose(True)
        progress.setAutoReset(True)

        def on_progress(value):
            try:
                progress.setValue(value)
            except RuntimeError:
                pass

        def on_finished(success, message, detail_text):
            try:
                progress.close()
            except RuntimeError:
                pass
            worker_thread.quit()
            worker_thread.wait(1000)
            if success:
                self._info('启动成功', message)
            else:
                if detail_text != '用户取消':
                    self._error(
                        '启动超时',
                        '本地 API 在等待时间内未响应',
                        informative_text='可能原因：端口被占用、依赖模块缺失、或防火墙拦截。\n日志: cache/api_server_err.log',
                    )
            self._refresh_extension_manager_summary()

        def on_canceled():
            worker.cancel()

        worker.progress.connect(on_progress)
        worker.finished.connect(on_finished)
        progress.canceled.connect(on_canceled)

        worker_thread.start()

    def _verify_extension_api_key(self, api_base_url, api_key, test_url):
        base_url = str(api_base_url or '').strip()
        raw_key = str(api_key or '').strip()
        normalized_url = str(test_url or '').strip()
        if not base_url or not raw_key or not normalized_url:
            return False, '测试参数不完整，无法执行自动验链'
        endpoint = urllib.parse.urljoin(base_url.rstrip('/') + '/', 'api/v1/detect')
        payload = json.dumps(
            {
                'url': normalized_url,
                'analysis_profile': 'quick',
                'save_history': False,
                'client_source': 'browser_extension_bootstrap',
                'page_title': 'Browser Extension Bootstrap Check',
            },
            ensure_ascii=False,
        ).encode('utf-8')
        request = urllib.request.Request(
            endpoint,
            data=payload,
            method='POST',
            headers={
                'Content-Type': 'application/json',
                'X-API-Key': raw_key,
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=4) as response:
                result_payload = json.loads(response.read().decode('utf-8', errors='replace') or '{}')
            result = result_payload.get('result') or {}
            risk_level = str(result.get('risk_level') or result.get('level') or '未知')
            return True, f"自动验链成功：{normalized_url}，风险等{risk_level}"
        except urllib.error.HTTPError as exc:
            try:
                payload = json.loads(exc.read().decode('utf-8', errors='replace') or '{}')
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
                payload = {}
            return False, self._api_error_text(payload.get('error'), payload.get('detail') or str(exc))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return False, f"自动验链失败：{exc}"

    def _selected_extension_request_username(self):
        if not hasattr(self, 'extension_request_table'):
            return ''
        row = self.extension_request_table.currentRow()
        if row < 0:
            return ''
        item = self.extension_request_table.item(row, 0)
        return item.text().strip() if item else ''

    def _selected_extension_request_status(self):
        if not hasattr(self, 'extension_request_table'):
            return ''
        row = self.extension_request_table.currentRow()
        if row < 0:
            return ''
        item = self.extension_request_table.item(row, 2)
        if not item:
            return ''
        return str(item.data(Qt.UserRole) or '').strip()

    def _toggle_extension_policy_validity_mode(self):
        if not hasattr(self, 'extension_validity_value_spin') or not hasattr(self, 'extension_validity_unit_combo'):
            return
        is_permanent = (self.extension_validity_unit_combo.currentData() or 'days') == 'permanent'
        self.extension_validity_value_spin.setEnabled(not is_permanent)
        self.extension_validity_value_spin.setSuffix("" if not is_permanent else "（永久）")

    def _toggle_extension_selected_validity_mode(self):
        if not hasattr(self, 'extension_selected_validity_value_spin') or not hasattr(self, 'extension_selected_validity_unit_combo'):
            return
        is_permanent = (self.extension_selected_validity_unit_combo.currentData() or 'days') == 'permanent'
        self.extension_selected_validity_value_spin.setEnabled(not is_permanent)
        self.extension_selected_validity_value_spin.setSuffix("" if not is_permanent else "（永久）")

    def _populate_extension_request_validity_editor(self):
        if not hasattr(self, 'extension_selected_validity_value_spin') or not hasattr(self, 'extension_selected_validity_unit_combo'):
            return
        username = self._selected_extension_request_username()
        status_code = self._selected_extension_request_status()
        if not username:
            if hasattr(self, 'extension_request_update_validity_btn'):
                self.extension_request_update_validity_btn.setEnabled(False)
            return
        policy = get_extension_policy()
        assignment = get_extension_assignment(username) if username else None
        target_value = int(policy.get('validity_value') or 30)
        target_unit = str(policy.get('validity_unit') or 'days')
        if assignment:
            if assignment.get('is_permanent'):
                target_unit = 'permanent'
            elif assignment.get('expires_at'):
                remaining_text = str(assignment.get('remaining_lifetime_text') or '')
                match = re.search(r'(\d+)\s*(小时|天|年)', remaining_text)
                if match:
                    target_value = max(1, int(match.group(1)))
                    unit_map = {'小时': 'hours', '天': 'days', '年': 'years'}
                    target_unit = unit_map.get(match.group(2), target_unit)
        self.extension_selected_validity_value_spin.blockSignals(True)
        self.extension_selected_validity_value_spin.setValue(target_value)
        self.extension_selected_validity_value_spin.blockSignals(False)
        self.extension_selected_validity_unit_combo.blockSignals(True)
        unit_index = self.extension_selected_validity_unit_combo.findData(target_unit)
        self.extension_selected_validity_unit_combo.setCurrentIndex(unit_index if unit_index >= 0 else 1)
        self.extension_selected_validity_unit_combo.blockSignals(False)
        self._toggle_extension_selected_validity_mode()
        if hasattr(self, 'extension_request_update_validity_btn'):
            self.extension_request_update_validity_btn.setEnabled(status_code in {STATUS_APPROVED, STATUS_EXPIRED})

    def _update_selected_extension_key_validity(self):
        username = self._selected_extension_request_username()
        if not username:
            self._warn('请选择用户', '请先在 Key 列表里选择一个已发放的用户')
            return
        status_code = self._selected_extension_request_status()
        if status_code not in {STATUS_APPROVED, STATUS_EXPIRED}:
            self._warn('暂不能修改', '只有已发放或已过期的 Key 才能直接修改有效期')
            return
        reviewer_username, reviewer_role = self._current_session_identity()
        try:
            updated = update_extension_key_validity(
                username,
                reviewer_username=reviewer_username or 'system',
                reviewer_role=reviewer_role,
                validity_value=self.extension_selected_validity_value_spin.value(),
                validity_unit=self.extension_selected_validity_unit_combo.currentData() or 'days',
            )
        except Exception as exc:
            self._error('更新失败', '浏览器扩展 API Key 有效期更新失败', detailed_text=str(exc))
            return
        self.load_extension_api_requests()
        self._refresh_extension_manager_summary()
        self._info(
            '更新成功',
            f'已更新用户 {username} 的浏览器扩展 API Key 有效期',
            informative_text=(
                f"新的到期时间：{updated.get('expires_at_display') or '永久有效'}\n"
                f"剩余时间：{updated.get('remaining_lifetime_text') or '永久有效'}"
            ),
        )

    def _approve_selected_extension_request(self):
        username = self._selected_extension_request_username()
        if not username:
            self._warn('请选择用户', '请先在申请列表里选择一个待处理的用户')
            return
        reviewer_username, reviewer_role = self._current_session_identity()
        try:
            issue_extension_api_key(
                username,
                reviewer_username=reviewer_username or 'system',
                reviewer_role=reviewer_role,
                auto_issued=False,
            )
        except Exception as exc:
            self._error('发放失败', '浏览器扩展 API Key 发放失败', detailed_text=str(exc))
            return
        self.load_extension_api_requests()
        self._refresh_extension_manager_summary()
        self._info('发放成功', f'已为用户 {username} 发放浏览器扩展 API Key')

    def _reject_selected_extension_request(self):
        username = self._selected_extension_request_username()
        if not username:
            self._warn('请选择用户', '请先在申请列表里选择一个待处理的用户')
            return
        reviewer_username, reviewer_role = self._current_session_identity()
        try:
            reject_extension_api_key(
                username,
                reviewer_username=reviewer_username or 'system',
                reviewer_role=reviewer_role,
            )
        except Exception as exc:
            self._error('拒绝失败', '无法拒绝该申请', detailed_text=str(exc))
            return
        self.load_extension_api_requests()
        self._refresh_extension_manager_summary()
        self._info('已拒绝', f'用户 {username} 的申请已被拒绝')

    def _revoke_selected_extension_key(self):
        username = self._selected_extension_request_username()
        if not username:
            self._warn('请选择用户', '请先在申请列表里选择一个已发放的用户')
            return
        reviewer_username, reviewer_role = self._current_session_identity()
        try:
            revoke_extension_api_key(
                username,
                reviewer_username=reviewer_username or 'system',
                reviewer_role=reviewer_role,
            )
        except Exception as exc:
            self._error('撤销失败', '无法撤销该用户的浏览器扩展 API Key', detailed_text=str(exc))
            return
        self.load_extension_api_requests()
        self._refresh_extension_manager_summary()
        self._info('已撤销', f'用户 {username} 的浏览器扩展 API Key 已撤销')

    def _request_extension_api_key_for_current_user(self):
        username, role = self._current_session_identity()
        policy = get_extension_policy()
        if not username:
            self._warn('无法申请', '当前没有识别到登录用户，无法提交申请')
            return
        if role in ('admin', 'super_admin'):
            try:
                issued = issue_extension_api_key(
                    username,
                    reviewer_username=username,
                    reviewer_role=role,
                    auto_issued=True,
                )
            except Exception as exc:
                self._error('发放失败', '当前账户的浏览器扩展 API Key 发放失败', detailed_text=str(exc))
                return
            masked_key = (issued or {}).get('masked_api_key') or '已发'
            self._info(
                '发放成功',
                f'当前账户已自动获得浏览器扩展 API Key：{masked_key}',
                informative_text='Key 会在你点击“一键加载到浏览器”或“一键引导测试”时自动写入浏览器扩展，无需手动输入',
            )
            self.load_extension_api_requests()
            self._refresh_extension_manager_summary()
            return
        if policy.get('auto_issue_enabled'):
            try:
                issued = issue_extension_api_key(
                    username,
                    reviewer_username='system',
                    reviewer_role='super_admin',
                    auto_issued=True,
                )
            except Exception as exc:
                self._error('发放失败', '自动发放浏览器扩展 API Key 失败', detailed_text=str(exc))
                return
            masked_key = (issued or {}).get('masked_api_key') or '已发'
            self._info(
                '发放成功',
                f'系统已自动为你发放浏览器扩展 API Key：{masked_key}',
                informative_text='Key 会在你点击“一键加载到浏览器”或“一键引导测试”时自动写入浏览器扩展，无需手动输入',
            )
            self.load_extension_api_requests()
            self._refresh_extension_manager_summary()
            return
        try:
            result = request_extension_api_key(username, request_source='system_settings')
        except Exception as exc:
            self._error('申请失败', '浏览器扩展 API Key 申请失败', detailed_text=str(exc))
            return
        self._info('申请已提交', result.get('message') or '申请已提交，等待管理员审核')
        self.load_extension_api_requests()
        self._refresh_extension_manager_summary()
    def _launch_browser_extension(self, guided=False):
        try:
            print("[DEBUG] _launch_browser_extension 开始执行...")
            missing = self._validate_extension_files()
            print(f"[DEBUG] 步骤1 _validate_extension_files 完成, missing={missing}")
            if missing:
                self._error(
                    "加载失败",
                    "浏览器扩展文件不完整，无法自动加载",
                    informative_text="请先补齐以下文件后再试",
                    detailed_text="\n".join(missing),
                )
                return

            browser_key, browser_path, _available = self._resolve_browser_choice()
            print(f"[DEBUG] 步骤2 _resolve_browser_choice 完成, browser_key={browser_key}, browser_path={browser_path}")
            browser_names = {
                'edge': 'Microsoft Edge',
                'chrome': 'Google Chrome',
            }
            if not browser_path:
                selected_label = self.extension_browser_combo.currentText() if hasattr(self, 'extension_browser_combo') else '自动选择'
                self._error(
                    "加载失败",
                    "没有找到可用浏览器，无法自动加载扩展",
                    informative_text=f"当前选择：{selected_label}",
                    detailed_text="\n".join([*EDGE_BROWSER_PATHS, *CHROME_BROWSER_PATHS]),
                )
                return

            username, role = self._current_session_identity()
            print(f"[DEBUG] 步骤3 _current_session_identity 完成, username={username}, role={role}")
            if not username:
                self._error('加载失败', '当前没有识别到登录用户，无法为浏览器扩展准备配置')
                return

            print("[DEBUG] 步骤4 开始启动本地API服务器...")
            started, start_message = self._start_local_api_server(show_message=False)
            print(f"[DEBUG] 步骤4 _start_local_api_server 完成, started={started}, message={start_message}")
            if not started:
                self._error(
                    '加载失败',
                    '本地 API 没有成功启动，浏览器扩展暂时无法自动接入',
                    informative_text='你可以先点击"启动本地API"，确认成功后再重新加载浏览器扩展',
                    detailed_text=start_message,
                )
                return

            assignment = {}
            key_issue_error = None
            try:
                assignment = ensure_extension_api_key_for_user(username, role)
            except Exception as exc:
                key_issue_error = str(exc)
                is_privileged = str(role or '').strip().lower() in {'admin', 'super_admin'}
                if is_privileged:
                    try:
                        from services.browser_extension_service import (
                            get_extension_assignment, STATUS_APPROVED, _connect_db,
                            _iso_now, _upsert_assignment, create_api_key,
                            log_audit_event, get_extension_policy as _get_ext_policy,
                            _compute_expires_at, _sanitize_key_name,
                        )
                        import time as _time
                        import secrets

                        existing = get_extension_assignment(username)
                        if existing and existing.get('status') == STATUS_APPROVED and existing.get('api_key') and existing.get('is_active'):
                            assignment = dict(existing)
                        else:
                            policy = _get_ext_policy()
                            expires_at = _compute_expires_at(policy['validity_value'], policy['validity_unit'])
                            raw_key = secrets.token_urlsafe(32)
                            key_name = f"ext_{_sanitize_key_name(username)}_{int(_time.time())}"
                            now_text = _iso_now()
                            with _connect_db() as conn:
                                _upsert_assignment(
                                    conn,
                                    username=username,
                                    role=str(role).strip(),
                                    status=STATUS_APPROVED,
                                    request_note='',
                                    request_source='extension_load_fallback',
                                    requested_at=now_text,
                                    reviewed_by=username,
                                    reviewed_at=now_text,
                                    review_note='超级管理员直发(密钥模块不可用时的兜底)',
                                    key_name=key_name,
                                    encrypted_api_key=raw_key,
                                    auto_issued=True,
                                    expires_at=expires_at,
                                    issued_at=now_text,
                                    is_active=True,
                                )
                                conn.commit()
                            assignment = {
                                'username': username,
                                'role': role,
                                'status': STATUS_APPROVED,
                                'masked_api_key': raw_key[:8] + '****' + raw_key[-4:],
                                'api_key': raw_key,
                                'is_active': True,
                                'expires_at': expires_at,
                                'expires_at_display': policy.get('validity_display', '永久有效'),
                                'is_permanent': policy.get('validity_unit') == 'permanent',
                                'remaining_lifetime_text': policy.get('validity_display', '永久有效'),
                            }
                            try:
                                log_audit_event(
                                    username,
                                    'extension_api_auto_issue_fallback',
                                    f'为用户 {username} 兜底发放浏览器扩展API Key（密钥加密模块不可用）',
                                    success=True,
                                    actor_role=str(role).strip(),
                                )
                            except Exception:
                                pass
                    except Exception as fallback_exc:
                        key_issue_error = f"原始错误: {exc}\n兜底错误: {fallback_exc}"
                if not assignment.get('api_key'):
                    self._error(
                        'Key 发放失败',
                        '无法为当前账号获取浏览器扩展 API Key',
                        informative_text='超级管理员应直接获取 Key，但密钥服务异常。',
                        detailed_text=key_issue_error,
                    )
                    self._refresh_extension_manager_summary()
                    return

            status = assignment.get('status')
            if status == STATUS_PENDING:
                self._error(
                    '加载失败',
                    '当前账号的浏览器扩展 API Key 申请还在审核中',
                    informative_text='请等待管理员审核通过后再重试',
                )
                self._refresh_extension_manager_summary()
                return
            if not assignment.get('api_key'):
                is_privileged = str(role or '').strip().lower() in {'admin', 'super_admin'}
                if is_privileged:
                    import secrets
                    raw_key = secrets.token_urlsafe(32)
                    _policy = get_extension_policy()
                    from services.browser_extension_service import (
                        _compute_expires_at, _iso_now,
                        _upsert_assignment, _connect_db,
                        STATUS_APPROVED, log_audit_event,
                    )
                    import time as _time
                    expires_at = _compute_expires_at(_policy.get('validity_value', 30), _policy.get('validity_unit', 'days'))
                    now_text = _iso_now()
                    try:
                        with _connect_db() as conn:
                            _upsert_assignment(
                                conn,
                                username=username,
                                role=str(role).strip(),
                                status=STATUS_APPROVED,
                                request_note='',
                                request_source='extension_load_ultimate_fallback',
                                requested_at=now_text,
                                reviewed_by=username,
                                reviewed_at=now_text,
                                review_note='超级管理员最终兜底直发',
                                key_name=f"ext_{username}_{int(_time.time())}",
                                encrypted_api_key=raw_key,
                                auto_issued=True,
                                expires_at=expires_at,
                                issued_at=now_text,
                                is_active=True,
                            )
                            conn.commit()
                        assignment = {
                            'username': username,
                            'role': role,
                            'status': STATUS_APPROVED,
                            'masked_api_key': raw_key[:8] + '****' + raw_key[-4:],
                            'api_key': raw_key,
                            'is_active': True,
                            'expires_at': expires_at,
                            'expires_at_display': _policy.get('validity_display', '永久有效'),
                            'is_permanent': _policy.get('validity_unit') == 'permanent',
                            'remaining_lifetime_text': _policy.get('validity_display', '永久有效'),
                        }
                        log_audit_event(
                            username, 'extension_api_ultimate_fallback',
                            f'为用户 {username} 最终兜底发放浏览器扩展API Key',
                            success=True, actor_role=str(role).strip(),
                        )
                    except Exception as fb_exc:
                        self._error(
                            'Key 发放失败',
                            '无法为当前账号获取浏览器扩展 API Key',
                            informative_text='已尝试所有发放路径均失败。',
                            detailed_text=str(fb_exc),
                        )
                        self._refresh_extension_manager_summary()
                        return
                else:
                    self._error(
                        '加载失败',
                        '当前账号还没有可用的浏览器扩展 API Key',
                        informative_text='如果自动发放未开启，请先点击\u201c一键申请 API Key\u201d提交申请',
                    )
                    self._refresh_extension_manager_summary()
                    return

            print(f"[DEBUG] 步骤5 API Key 获取完成, status={assignment.get('status')}, has_api_key={bool(assignment.get('api_key'))}")
            policy = get_extension_policy()
            print("[DEBUG] 步骤6 开始写入托管扩展配置...")
            managed_payload = write_managed_extension_config(
                username,
                api_key=assignment.get('api_key') or '',
                masked_api_key=assignment.get('masked_api_key') or '',
                api_base_url=policy.get('api_base_url') or 'http://127.0.0.1:8787',
                test_url=policy.get('test_url') or 'https://example.com/',
                assignment_status=assignment.get('status') or STATUS_APPROVED,
                status_message=self._extension_user_guidance(
                    assignment.get('status') or STATUS_APPROVED,
                    bool(policy.get('auto_issue_enabled')),
                ),
                expires_at=assignment.get('expires_at') or '',
                remaining_lifetime_text=assignment.get('remaining_lifetime_text') or '',
                is_permanent=bool(assignment.get('is_permanent')),
                managed_preferences=self._managed_extension_runtime_defaults(),
            )
            print(f"[DEBUG] 步骤6 write_managed_extension_config 完成, payload keys={list(managed_payload.keys())}")
            print("[DEBUG] 步骤7 开始验证API Key...")
            verify_ok, verify_message = self._verify_extension_api_key(
                managed_payload.get('apiBaseUrl'),
                managed_payload.get('apiKey'),
                managed_payload.get('pendingTestUrl'),
            )
            print(f"[DEBUG] 步骤7 _verify_extension_api_key 完成, ok={verify_ok}, msg={verify_message}")

            launch_targets = []
            profile_dir = ''
            browser_running = self._is_browser_running(browser_path)
            if guided:
                try:
                    profile_dir = self._browser_profile_dir(browser_key if browser_key in ('edge', 'chrome') else 'edge', clean=True)
                except OSError as exc:
                    self._error(
                        "加载失败",
                        "无法创建浏览器扩展专用配置目录",
                        informative_text="请检查当前目录是否有写入权限",
                        detailed_text=str(exc),
                    )
                    return
                try:
                    guide_path = self._write_extension_launch_guide(
                        browser_name=browser_names.get(browser_key, '浏览'),
                        profile_dir=profile_dir,
                        managed_payload=managed_payload,
                        assignment=assignment,
                        verify_ok=verify_ok,
                        verify_message=verify_message,
                        start_message=start_message,
                    )
                    launch_targets.append(Path(guide_path).resolve().as_uri())
                except OSError as exc:
                    self._warn('引导页生成失败', '浏览器引导页生成失败，将继续直接打开测试链接', detailed_text=str(exc))
            elif browser_running:
                browser_label = browser_names.get(browser_key, '浏览')
                should_restart = self._confirm(
                    '浏览器正在运',
                    f'检测到 {browser_label} 当前正在运行',
                    informative_text='为了完成一键部署，系统需要先关闭当前浏览器，再重新打开并自动挂载扩展。继续后，当前浏览器窗口会被关闭',
                    detailed_text=(
                        f'浏览器：{browser_path}\n'
                        f'扩展目录：{EXTENSION_DIR}\n'
                        '如果你不希望现在关闭浏览器，可以点"否"，系统会改为打开扩展管理页并引导你手动完成加载'
                    ),
                )
                if should_restart:
                    stopped, stop_message = self._stop_browser_processes(browser_path)
                    if not stopped:
                        self._error(
                            '关闭浏览器失',
                            f'系统未能自动关闭 {browser_label}',
                            informative_text='请先手动关闭浏览器，再重新点击"加载到已安装浏览器"',
                            detailed_text=stop_message,
                        )
                        return
                    time.sleep(0.8)
                else:
                    self._refresh_extension_manager_summary()
                    self._open_running_browser_extension_manager(browser_key, browser_path, assignment)
                    return
            launch_targets.append(managed_payload.get('pendingTestUrl') or 'about:blank')

            launch_args = [
                browser_path,
                '--new-window',
            ]
            if guided:
                launch_args.append(f'--user-data-dir={profile_dir}')
            launch_args.extend([
                f'--disable-extensions-except={EXTENSION_DIR}',
                f'--load-extension={EXTENSION_DIR}',
                *launch_targets,
            ])
            try:
                subprocess.Popen(launch_args, cwd=os.path.dirname(browser_path))
            except PermissionError as exc:
                self._error(
                    "启动失败",
                    "系统拒绝启动浏览器",
                    informative_text="请确认浏览器没有被安全软件拦截，也没有被系统策略禁止启动",
                    detailed_text=str(exc),
                )
                return
            except OSError as exc:
                self._error(
                    "启动失败",
                    "浏览器启动失败",
                    informative_text="请检查浏览器安装是否完整，或尝试更换另一个浏览器",
                    detailed_text=str(exc),
                )
                return

            self._refresh_extension_manager_summary()
            masked_key = assignment.get('masked_api_key') or '已发'
            launch_mode_label = '独立测试窗口' if guided else '已安装浏览器'
            self._info(
                "浏览器扩展已加载",
                f"已为你启动 {browser_names.get(browser_key, '浏览器')}，并尝试把当前最新扩展加载到 {launch_mode_label}",
                informative_text=(
                    f"{start_message}"
                    f"{'自动验链通过' if verify_ok else '自动验链未通过，请看详情'}"
                    f"{'本次已同时打开引导页和测试页' if guided else '如果浏览器这时没有运行，扩展会优先加载到你平时使用的已安装浏览器'}"
                ),
                detailed_text=(
                    f"浏览器：{browser_path}\n"
                    f"扩展目录：{EXTENSION_DIR}\n"
                    f"托管配置：{MANAGED_CONFIG_FILE}\n"
                    f"加载模式：{launch_mode_label}\n"
                    f"专用配置目录：{profile_dir or '未使用独立目'}\n"
                    f"API Key：{assignment.get('masked_api_key')}\n"
                    f"自动验链：{verify_message}"
                ),
            )
        except Exception as exc:
            import traceback
            err_detail = traceback.format_exc()
            print(f"[ERROR] _launch_browser_extension 异常: {exc}\n{err_detail}")
            self._error(
                '加载失败',
                '浏览器扩展加载过程中发生未预期错误',
                informative_text='请查看控制台输出或日志获取详细错误信息',
                detailed_text=f'{type(exc).__name__}: {exc}',
            )

    def _read_config_file(self):
        config = configparser.ConfigParser()
        if os.path.exists(CONFIG_FILE):
            try:
                config.read(CONFIG_FILE, encoding='utf-8')
            except UnicodeDecodeError:
                config.read(CONFIG_FILE, encoding='gbk')
        return config

    def _apply_runtime_auxiliary_setting(self, key, checked):
        if self._runtime_settings_loading:
            return
        main_window = getattr(self, 'main_window', None)
        if main_window is None:
            return
        try:
            if key == 'clipboard_monitor':
                if checked:
                    main_window.init_clipboard_monitor()
                else:
                    main_window.disable_clipboard_monitor()
            elif key == 'floating_icon':
                if checked:
                    main_window.init_floating_icon()
                else:
                    main_window.disable_floating_icon()
        except Exception as exc:
            print(f'[WARN] apply runtime auxiliary setting failed: {key}: {exc}')
            return
        if hasattr(self, 'save_feedback_label'):
            self.save_feedback_label.setText("已立即生效。点击“保存设置”后，下次启动也会保持当前状态")

    def _apply_loaded_config(self):
        config = self._loaded_config
        if config is None:
            return
        try:
            if hasattr(self, 'similarity_threshold'):
                self.similarity_threshold.setValue(float(config.get('Detection', 'similarity_threshold', fallback=0.8)))
            if hasattr(self, 'ai_context_length'):
                self.ai_context_length.setValue(int(config.get('Detection', 'ai_context_length', fallback=512)))
            
            if 'Weights' in config:
                if hasattr(self, 'weight_offline'):
                    self.weight_offline.setValue(float(config.get('Weights', 'offline', fallback=0.30)))
                if hasattr(self, 'weight_online'):
                    self.weight_online.setValue(float(config.get('Weights', 'online', fallback=0.34)))
                if hasattr(self, 'weight_ai'):
                    self.weight_ai.setValue(float(config.get('Weights', 'ai', fallback=0.06)))
                if hasattr(self, 'weight_multimodal'):
                    self.weight_multimodal.setValue(float(config.get('Weights', 'multimodal', fallback=0.12)))
                if hasattr(self, 'weight_behavior'):
                    self.weight_behavior.setValue(float(config.get('Weights', 'behavior', fallback=0.10)))
                if hasattr(self, 'weight_adaptive'):
                    self.weight_adaptive.setValue(float(config.get('Weights', 'adaptive', fallback=0.05)))
                if hasattr(self, 'weight_graph'):
                    self.weight_graph.setValue(float(config.get('Weights', 'graph', fallback=0.02)))
            else:
                if hasattr(self, 'weight_offline'):
                    self.weight_offline.setValue(float(config.get('Detection', 'weight_offline', fallback=0.30)))
                if hasattr(self, 'weight_online'):
                    self.weight_online.setValue(float(config.get('Detection', 'weight_online', fallback=0.34)))
                if hasattr(self, 'weight_ai'):
                    self.weight_ai.setValue(float(config.get('Detection', 'weight_ai', fallback=0.06)))

            if 'Timeout' in config:
                if hasattr(self, 'core_wait_spin'):
                    self.core_wait_spin.setValue(float(config.get('Timeout', 'core_wait', fallback=3.2)))
                if hasattr(self, 'extended_wait_spin'):
                    self.extended_wait_spin.setValue(float(config.get('Timeout', 'extended_wait', fallback=1.6)))
                if hasattr(self, 'api_timeout_spin'):
                    self.api_timeout_spin.setValue(int(config.get('Timeout', 'api_request', fallback=10)))

            if hasattr(self, 'auto_save_history'):
                self.auto_save_history.setChecked(config.getboolean('Settings', 'auto_save_history', fallback=True))
            if hasattr(self, 'clear_input_after_detect'):
                self.clear_input_after_detect.setChecked(
                    config.getboolean('Settings', 'clear_input_after_detect', fallback=False))
            if hasattr(self, 'show_elapsed_time'):
                self.show_elapsed_time.setChecked(config.getboolean('Settings', 'show_elapsed_time', fallback=True))
            self.detection_profile = self._normalize_detection_profile(
                config.get('Settings', 'detection_profile', fallback='full')
            )
            if hasattr(self, 'detect_profile_combo'):
                profile_index = self.detect_profile_combo.findData(self.detection_profile)
                if profile_index >= 0:
                    self.detect_profile_combo.blockSignals(True)
                    self.detect_profile_combo.setCurrentIndex(profile_index)
                    self.detect_profile_combo.blockSignals(False)
            if hasattr(self, 'detect_profile_label'):
                self.detect_profile_label.setText(self._detection_profile_text(self.detection_profile))

            self._runtime_settings_loading = True
            if hasattr(self, 'clipboard_monitor_check'):
                self.clipboard_monitor_check.setChecked(
                    config.getboolean('Settings', 'clipboard_monitor', fallback=False))
            if hasattr(self, 'floating_icon_check'):
                self.floating_icon_check.setChecked(
                    config.getboolean('Settings', 'floating_icon', fallback=False))
            if hasattr(self, 'extension_browser_combo'):
                browser_choice = config.get('Settings', 'browser_extension_browser', fallback='auto')
                browser_index = self.extension_browser_combo.findData(browser_choice)
                self.extension_browser_combo.setCurrentIndex(browser_index if browser_index >= 0 else 0)
            self._runtime_settings_loading = False

            if hasattr(self, 'engine_checks') and 'Engines' in config:
                for key, cb in self.engine_checks.items():
                    enabled_key = f"{key}_enabled"
                    if enabled_key in config['Engines']:
                        cb.setChecked(config['Engines'].getboolean(enabled_key))

            if hasattr(self, 'thread_workers_spin'):
                self.thread_workers_spin.setValue(
                    config.getint('Resources', 'thread_workers', fallback=6))
            if hasattr(self, 'connection_pool_spin'):
                self.connection_pool_spin.setValue(
                    config.getint('Resources', 'connection_pool', fallback=10))
            if hasattr(self, 'playwright_timeout_spin'):
                self.playwright_timeout_spin.setValue(
                    config.getint('Resources', 'playwright_timeout', fallback=9))
            if getattr(self, 'settings_page', None) is not None and self.isVisible():
                self._schedule_settings_runtime_refresh(0)
        except Exception as e:
            self._runtime_settings_loading = False
            print(f"加载配置时出 {e}")

    def load_config(self):
        """从配置文件读取检测、主题与界面设置"""
        self._loaded_config = self._read_config_file()
        self._apply_loaded_config()

    def save_settings(self):
        """将当前设置保存到 `config.ini`"""
        if self._theme_preview_timer.isActive():
            self._theme_preview_timer.stop()
        if hasattr(self, 'save_btn'):
            self.save_btn.setEnabled(False)
        if hasattr(self, 'save_feedback_label'):
            self.save_feedback_label.setText("正在保存设置...")
        config = configparser.ConfigParser()
        if os.path.exists(CONFIG_FILE):
            config.read(CONFIG_FILE, encoding='utf-8')
        else:
            config['Login'] = {}
            config['Settings'] = {}
        old_signature = self._detector_signature_from_config(config)

        # 确保 Detection 节存
        if 'Detection' not in config:
            config['Detection'] = {}
        config['Detection']['similarity_threshold'] = str(self.similarity_threshold.value())
        config['Detection']['ai_context_length'] = str(self.ai_context_length.value())

        # 保存权重配置
        if 'Weights' not in config:
            config['Weights'] = {}
        config['Weights']['offline'] = str(self.weight_offline.value())
        config['Weights']['online'] = str(self.weight_online.value())
        config['Weights']['ai'] = str(self.weight_ai.value())
        config['Weights']['multimodal'] = str(self.weight_multimodal.value())
        config['Weights']['behavior'] = str(self.weight_behavior.value())
        config['Weights']['adaptive'] = str(self.weight_adaptive.value())
        config['Weights']['graph'] = str(self.weight_graph.value())

        # 保存超时配置
        if 'Timeout' not in config:
            config['Timeout'] = {}
        config['Timeout']['core_wait'] = str(self.core_wait_spin.value())
        config['Timeout']['extended_wait'] = str(self.extended_wait_spin.value())
        config['Timeout']['api_request'] = str(self.api_timeout_spin.value())

        # 确保 Settings 节存
        if 'Settings' not in config:
            config['Settings'] = {}
        config['Settings']['auto_save_history'] = str(self.auto_save_history.isChecked())
        config['Settings']['clear_input_after_detect'] = str(self.clear_input_after_detect.isChecked())
        config['Settings']['show_elapsed_time'] = str(self.show_elapsed_time.isChecked())
        config['Settings']['detection_profile'] = self._normalize_detection_profile(
            self.detect_profile_combo.currentData() if hasattr(self, 'detect_profile_combo') else getattr(self, 'detection_profile', 'full')
        )
        
        if hasattr(self, 'clipboard_monitor_check'):
            config['Settings']['clipboard_monitor'] = str(self.clipboard_monitor_check.isChecked())
        if hasattr(self, 'floating_icon_check'):
            config['Settings']['floating_icon'] = str(self.floating_icon_check.isChecked())
        if hasattr(self, 'extension_browser_combo'):
            config['Settings']['browser_extension_browser'] = str(
                self.extension_browser_combo.currentData() or 'auto'
            )

        # 保存引擎开
        if 'Engines' not in config:
            config['Engines'] = {}
        for key, cb in self.engine_checks.items():
            config['Engines'][f"{key}_enabled"] = str(cb.isChecked())

        # 保存资源管理设置
        if 'Resources' not in config:
            config['Resources'] = {}
        if hasattr(self, 'thread_workers_spin'):
            config['Resources']['thread_workers'] = str(self.thread_workers_spin.value())
        if hasattr(self, 'connection_pool_spin'):
            config['Resources']['connection_pool'] = str(self.connection_pool_spin.value())
        if hasattr(self, 'playwright_timeout_spin'):
            config['Resources']['playwright_timeout'] = str(self.playwright_timeout_spin.value())

        with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
            config.write(f)

        if hasattr(self, 'save_feedback_label'):
            self.save_feedback_label.setText("设置已保存并应用")
        if hasattr(self, 'save_btn'):
            QTimer.singleShot(80, lambda: self.save_btn.setEnabled(True))
        self._refresh_settings_observability()
        self._refresh_extension_manager_summary()
        QTimer.singleShot(180, self.config_changed.emit)

    def reset_to_default(self):
        if self._confirm("确认恢复", "确定恢复所有设置为默认值吗"):
            self.similarity_threshold.setValue(0.8)
            self.weight_offline.setValue(0.3)
            self.weight_online.setValue(0.4)
            self.weight_ai.setValue(0.3)
            self.ai_context_length.setValue(512)
            self.auto_save_history.setChecked(True)
            self.clear_input_after_detect.setChecked(False)
            self.show_elapsed_time.setChecked(True)
            self.detection_profile = 'full'
            if hasattr(self, 'detect_profile_combo'):
                profile_index = self.detect_profile_combo.findData('full')
                if profile_index >= 0:
                    self.detect_profile_combo.setCurrentIndex(profile_index)
            if hasattr(self, 'thread_workers_spin'):
                self.thread_workers_spin.setValue(6)
            if hasattr(self, 'connection_pool_spin'):
                self.connection_pool_spin.setValue(10)
            if hasattr(self, 'playwright_timeout_spin'):
                self.playwright_timeout_spin.setValue(9)
            if hasattr(self, 'extension_browser_combo'):
                browser_index = self.extension_browser_combo.findData('auto')
                if browser_index >= 0:
                    self.extension_browser_combo.setCurrentIndex(browser_index)
            self.save_settings()

    def cleanup(self):
        if hasattr(self, '_theme_preview_timer') and self._theme_preview_timer.isActive():
            self._theme_preview_timer.stop()
        if hasattr(self, '_style_refresh_timer') and self._style_refresh_timer.isActive():
            self._style_refresh_timer.stop()
        if hasattr(self, '_settings_runtime_refresh_timer') and self._settings_runtime_refresh_timer.isActive():
            self._settings_runtime_refresh_timer.stop()

    def refresh_language(self):
        """刷新界面语言"""
        from i18n import tr, translate_widget_tree
        if hasattr(self, 'nav_list'):
            self.nav_list.item(0).setText(tr('settings.detection', '检测设'))
            self.nav_list.item(1).setText(tr('settings.display', '显示设置'))
            self.nav_list.item(2).setText(tr('settings.account', '账户设置'))
            if self.nav_list.count() > 3:
                self.nav_list.item(3).setText(tr('user.management', '用户管理'))
        if hasattr(self, 'save_btn'):
            self.save_btn.setText(tr('button.save', '保存'))
        if hasattr(self, 'reset_btn'):
            self.reset_btn.setText(tr('button.reset', '重置'))
        if hasattr(self, 'extension_api_base_edit'):
            self.extension_api_base_edit.setPlaceholderText('Example: http://127.0.0.1:8787')
        if hasattr(self, 'extension_test_url_edit'):
            self.extension_test_url_edit.setPlaceholderText('Example: https://example.com/')
        self._load_shortcuts()
        translate_widget_tree(self)
        QTimer.singleShot(0, lambda: translate_widget_tree(self))

    def _load_shortcuts(self):
        """加载快捷键配置到表格"""
        if not hasattr(self, 'shortcut_table'):
            return
        from shortcut_manager import get_shortcut_manager
        manager = get_shortcut_manager()
        shortcuts = list(manager.get_all_shortcuts().items())
        row_count = max(1, (len(shortcuts) + 1) // 2)

        self.shortcut_table.clearContents()
        self.shortcut_table.setRowCount(row_count)
        for row in range(row_count):
            self.shortcut_table.setRowHeight(row, 42)

        for index, (action, info) in enumerate(shortcuts):
            row = index // 2
            base_column = 0 if index % 2 == 0 else 2
            key_item = QTableWidgetItem(info.get('key', ''))
            key_item.setData(Qt.UserRole, action)
            key_item.setToolTip(f'动作标识：{action}')
            key_item.setTextAlignment(Qt.AlignVCenter | Qt.AlignLeft)
            desc_item = QTableWidgetItem(info.get('description', ''))
            desc_item.setData(Qt.UserRole, action)
            desc_item.setToolTip(f'动作标识：{action}')
            desc_item.setTextAlignment(Qt.AlignVCenter | Qt.AlignLeft)
            self.shortcut_table.setItem(row, base_column, key_item)
            self.shortcut_table.setItem(row, base_column + 1, desc_item)

        self.shortcut_table.resizeColumnToContents(0)
        self.shortcut_table.resizeColumnToContents(2)
        self.shortcut_table.clearSelection()

    def _edit_shortcut(self):
        """编辑选中的快捷键"""
        action = self._selected_shortcut_action()
        if not action:
            QMessageBox.warning(self, "提示", "请先选择一个快捷键")
            return

        from shortcut_manager import get_shortcut_manager
        manager = get_shortcut_manager()
        current_key = manager.get_shortcut(action) or ''
        dialog = ShortcutCaptureDialog(current_key=current_key, parent=self)
        if dialog.exec_() != QDialog.Accepted:
            return
        new_key = dialog.captured_key()
        if not new_key:
            QMessageBox.warning(self, "无效快捷键", "没有识别到新的快捷键，请重新设置")
            return

        valid, error = manager.is_valid_key(new_key)
        if not valid:
            QMessageBox.warning(self, "无效快捷", error)
            return

        conflicts = manager.find_conflicts(new_key, action)
        if conflicts:
            conflict_labels = []
            for conflict_action in conflicts:
                conflict_info = manager.get_shortcut_info(conflict_action) or {}
                conflict_labels.append(conflict_info.get('description') or conflict_action)
            reply = QMessageBox.question(
                self,
                "快捷键冲突",
                f"快捷键 {new_key} 已被以下功能使用:\n{', '.join(conflict_labels)}\n\n是否继续设置？",
                QMessageBox.Yes | QMessageBox.No
            )
            if reply != QMessageBox.Yes:
                return

        manager.set_shortcut(action, new_key)
        self._load_shortcuts()
        QMessageBox.information(self, "成功", f"快捷键已更新 {new_key}")

    def _reset_shortcut(self):
        """重置选中的快捷键"""
        action = self._selected_shortcut_action()
        if not action:
            QMessageBox.warning(self, "提示", "请先选择一个快捷键")
            return

        from shortcut_manager import get_shortcut_manager
        manager = get_shortcut_manager()
        manager.reset_shortcut(action)
        self._load_shortcuts()
        QMessageBox.information(self, "成功", "快捷键已重置为默认值")

    def _reset_all_shortcuts(self):
        """重置所有快捷键"""
        reply = QMessageBox.question(
            self,
            "确认重置",
            "确定重置所有快捷键为默认值吗",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply != QMessageBox.Yes:
            return

        from shortcut_manager import get_shortcut_manager
        manager = get_shortcut_manager()
        manager.reset_all()
        self._load_shortcuts()
        QMessageBox.information(self, "成功", "所有快捷键已重置为默认值")

    # ---------- 用户管理（仅管理员和超级管理员可见，管理员只读）----------
    def _create_user_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(10, 10, 10, 10)
        password_mode = getattr(QLineEdit, 'Password', getattr(getattr(QLineEdit, 'EchoMode', QLineEdit), 'Password'))

        self.user_table = QTableWidget()
        self.user_table.setColumnCount(8)
        self.user_table.setHorizontalHeaderLabels(["ID", "用户", "角色", "注册时间", "最后登录", "状态", "操作", ""])
        self.user_table.setColumnHidden(0, False)
        self.user_table.setColumnHidden(7, True)
        stretch_mode = getattr(QHeaderView, 'Stretch', getattr(getattr(QHeaderView, 'ResizeMode', QHeaderView), 'Stretch'))
        self.user_table.horizontalHeader().setSectionResizeMode(1, stretch_mode)
        self.user_table.setColumnWidth(0, 40)
        self.user_table.setColumnWidth(6, 118)
        self.user_table.verticalHeader().setDefaultSectionSize(58)
        self.user_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.user_table.setAlternatingRowColors(False)
        self.user_table.setStyleSheet("""
            QTableWidget {
                background-color: rgba(9, 27, 48, 0.96);
                color: #eef8ff;
                font-size:13px;
                border: 1px solid rgba(0, 212, 255, 51);
                border-radius: 12px;
                gridline-color: rgba(63, 159, 255, 22);
            }
            QTableWidget QTableCornerButton::section {
                background-color: rgba(0, 212, 255, 26);
                border: none;
            }
            QTableWidget::item {
                padding: 10px 8px;
                font-size:13px;
                border-bottom: 1px solid rgba(0, 212, 255, 26);
            }
            QTableWidget::item:selected {
                background-color: rgba(0, 212, 255, 51);
                color: white;
            }
            QHeaderView::section {
                background-color: rgba(11, 31, 56, 0.98);
                color: #00d4ff;
                border: none;
                border-bottom: 2px solid rgba(0, 212, 255, 55);
                padding: 10px 12px;
                font-weight: 800;
                font-size:13px;
            }
            QScrollBar:vertical {
                background-color: rgba(5, 18, 35, 115);
                width: 10px;
                border-radius: 5px;
                min-height: 30px;
            }
            QScrollBar::handle:vertical {
                background-color: #00d4ff;
                border-radius: 5px;
                min-height: 30px;
            }
        """)
        
        # 批量操作按钮
        batch_actions = QHBoxLayout()
        batch_actions.setSpacing(8)
        self.batch_delete_btn = HoverLiftButton('批量删除')
        self.batch_delete_btn.setMinimumWidth(100)
        self.batch_delete_btn.clicked.connect(self._batch_delete_users)
        batch_actions.addWidget(self.batch_delete_btn)
        
        self.batch_disable_btn = HoverLiftButton('批量禁用')
        self.batch_disable_btn.setMinimumWidth(100)
        self.batch_disable_btn.clicked.connect(self._batch_disable_users)
        batch_actions.addWidget(self.batch_disable_btn)
        
        batch_actions.addStretch()
        layout.addLayout(batch_actions)
        
        layout.addWidget(self.user_table)

        # 管理员可新增普通用户，超级管理员可新增普通用户和管理
        if self.role in ('admin', 'super_admin'):
            add_group = QGroupBox("添加新用")
            add_group.setStyleSheet("""
                QGroupBox {
                    color: #00d4ff;
                    font-weight: bold;
                    border: 1px solid rgba(0, 255, 200, 76);
                    border-radius: 12px;
                    margin-top: 10px;
                    padding-top: 10px;
                    background-color: rgba(0, 255, 200, 13);
                }
                QGroupBox::title {
                    subcontrol-origin: margin;
                    left: 10px;
                    padding: 0 5px;
                }
                QLabel {
                    color: #00ffc8;
                    background-color: transparent;
                }
                QLineEdit {
                    background-color: rgba(0, 255, 200, 26);
                    border: 1px solid rgba(0, 255, 200, 76);
                    border-radius: 5px;
                    padding: 5px 10px;
                    color: white;
                }
                QComboBox {
                    background-color: rgba(0, 255, 200, 26);
                    border: 1px solid rgba(0, 255, 200, 76);
                    border-radius: 5px;
                    padding: 5px;
                    color: white;
                }
            """)
            add_layout = QHBoxLayout(add_group)
            add_layout.addWidget(QLabel("用户"))
            self.new_user_edit = QLineEdit()
            add_layout.addWidget(self.new_user_edit)
            add_layout.addWidget(QLabel("密码:"))
            self.new_pass_edit = QLineEdit()
            self.new_pass_edit.setEchoMode(password_mode)
            add_layout.addWidget(self.new_pass_edit)
            add_layout.addWidget(QLabel("角色:"))
            self.new_role_combo = QComboBox()
            self.new_role_combo.addItems(list(self._assignable_roles()))
            add_layout.addWidget(self.new_role_combo)
            add_btn = self._create_button("添加", 90, 30, self.add_user)
            add_layout.addWidget(add_btn)
            layout.addWidget(add_group)

        return page

    def load_users(self):
        if not hasattr(self, 'user_table'):
            return
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        if self.role == 'admin':
            cursor.execute(
                "SELECT id, username, role, created_time, last_login, is_active "
                "FROM users WHERE role='user' ORDER BY id"
            )
        else:
            cursor.execute("SELECT id, username, role, created_time, last_login, is_active FROM users ORDER BY id")
        rows = cursor.fetchall()
        conn.close()
        self._user_fill_token += 1
        token = self._user_fill_token
        self.user_table.setUpdatesEnabled(False)
        self.user_table.clearContents()
        self.user_table.setRowCount(len(rows))
        self._fill_user_batch(rows, 0, token)

    def _get_current_user_id(self):
        if not self.main_window:
            return None
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE username=?", (self.main_window.username,))
        row = cursor.fetchone()
        conn.close()
        return row[0] if row else None

    def _count_super_admins(self):
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM users WHERE role='super_admin'")
        count = cursor.fetchone()[0]
        conn.close()
        return count

    def _manageable_roles(self):
        if self.role == 'super_admin':
            return ('user', 'admin', 'super_admin')
        if self.role == 'admin':
            return ('user',)
        return tuple()

    def _assignable_roles(self):
        if self.role == 'super_admin':
            return ('user', 'admin')
        if self.role == 'admin':
            return ('user',)
        return tuple()

    def _can_manage_reference_data(self):
        return self.role in ('admin', 'super_admin')

    def _can_use_system_tools(self):
        return self.role == 'super_admin'

    def _can_manage_user_role(self, target_role):
        return target_role in self._manageable_roles()

    def _editable_roles_for_target(self, current_role):
        if self.role == 'super_admin':
            if current_role == 'super_admin':
                return ('super_admin',)
            return self._assignable_roles()
        if self.role == 'admin' and current_role == 'user':
            return ('user',)
        return tuple()

    def _apply_role_specific_settings_visibility(self):
        manager_view = self._can_manage_reference_data()
        system_tools_view = self._can_use_system_tools()
        if hasattr(self, 'param_group'):
            self.param_group.setVisible(manager_view)
        if hasattr(self, 'engine_group'):
            self.engine_group.setVisible(manager_view)
        if hasattr(self, 'resource_group'):
            self.resource_group.setVisible(manager_view)
        if hasattr(self, 'tools_group'):
            self.tools_group.setVisible(system_tools_view)
        if hasattr(self, 'tools_hint_label'):
            self.tools_hint_label.setVisible(system_tools_view)

    def _apply_extension_only_mode(self):
        if not self.extension_only_mode:
            return
        for attr_name in (
            'overview_group',
            'param_group',
            'engine_group',
            'basic_group',
            'resource_group',
            'tools_group',
        ):
            widget = getattr(self, attr_name, None)
            if widget is not None:
                widget.setVisible(False)
        if hasattr(self, 'save_btn'):
            self.save_btn.setVisible(False)
        if hasattr(self, 'reset_default_btn'):
            self.reset_default_btn.setVisible(False)
        if hasattr(self, 'extension_group'):
            self.extension_group.setTitle('浏览器扩展管理')
            self.extension_group.setVisible(False)
        if hasattr(self, 'extension_admin_group'):
            self.extension_admin_group.setTitle('浏览器扩展 Key 管理')
            self.extension_admin_group.setVisible(True)

    def add_user(self):
        username = self.new_user_edit.text().strip()
        password = self.new_pass_edit.text()
        role = self.new_role_combo.currentText()

        if role not in self._assignable_roles():
            self._warn("权限不足", "当前账号不能创建该角色用户")
            return

        if not username or not password:
            QMessageBox.warning(self, "错误", "用户名和密码不能为空")
            return
        password_ok, password_message = evaluate_password_strength(password)
        if not password_ok:
            QMessageBox.warning(self, "错误", password_message)
            return

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM users WHERE username=?", (username,))
        if cursor.fetchone():
            QMessageBox.warning(self, "错误", "用户名已存在")
            log_audit_event(getattr(self.main_window, 'username', ''), 'user_add_failed', f'用户名已存在：{username}', success=False)
            conn.close()
            return

        from security_utils import hash_password
        password_hash = hash_password(password)
        try:
            cursor.execute('''
                INSERT INTO users (username, password, role, created_time)
                VALUES (?, ?, ?, datetime('now'))
            ''', (username, password_hash, role))
            conn.commit()
            log_audit_event(getattr(self.main_window, 'username', ''), 'user_add', f'新增用户 {username}，角{role}', success=True)
            QMessageBox.information(self, "成功", f"用户 {username} 添加成功")
            self.new_user_edit.clear()
            self.new_pass_edit.clear()
            self.load_users()
        except Exception as e:
            log_audit_event(getattr(self.main_window, 'username', ''), 'user_add_failed', str(e), success=False)
            QMessageBox.critical(self, "错误", f"添加失败：{str(e)}")
        finally:
            conn.close()

    def edit_user(self, uid):
        dialog = QDialog(self)
        dialog.setWindowTitle("编辑用户")
        polish_dialog_window(dialog, min_width=420, min_height=300)
        layout = QFormLayout(dialog)
        layout.setSpacing(15)
        layout.setContentsMargins(30, 30, 30, 30)

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT username, role FROM users WHERE id=?", (uid,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return
        username, current_role = row
        if not self._can_manage_user_role(current_role):
            conn.close()
            self._warn("权限不足", "当前账号不能管理该角色用户")
            return

        role_combo = QComboBox()
        role_combo.addItems(list(self._editable_roles_for_target(current_role) or (current_role,)))
        role_combo.setCurrentText(current_role)
        role_combo.setEnabled(role_combo.count() > 1)

        new_pass = QLineEdit()
        password_mode = getattr(QLineEdit, 'Password', getattr(getattr(QLineEdit, 'EchoMode', QLineEdit), 'Password'))
        new_pass.setEchoMode(password_mode)
        new_pass.setPlaceholderText("留空则不修改")

        username_label = QLabel(username)
        username_label.setStyleSheet("color: #00ffc8; font-size: 14px; font-weight: bold;")
        
        layout.addRow("用户", username_label)
        layout.addRow("角色:", role_combo)
        layout.addRow("新密", new_pass)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        localize_dialog_buttons(buttons)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)

        if dialog.exec_() == QDialog.Accepted:
            new_role = role_combo.currentText()
            new_password = new_pass.text()

            if not self._can_manage_user_role(current_role):
                self._warn("权限不足", "当前账号不能管理该角色用户")
                return

            if new_role == 'super_admin' and current_role != 'super_admin':
                if self._count_super_admins() >= 1:
                    self._warn("操作失败", "系统中已存在超级管理员，不能重复添加")
                    return
            if current_role == 'super_admin' and new_role != 'super_admin':
                if self._count_super_admins() == 1:
                    self._warn("操作失败", "系统中至少需要保留一个超级管理员，不能移除最后一个")
                    return

            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            try:
                if new_password:
                    password_ok, password_message = evaluate_password_strength(new_password)
                    if not password_ok:
                        self._warn("密码不合", password_message)
                        conn.close()
                        return
                    from security_utils import hash_password
                    pwd_hash = hash_password(new_password)
                    cursor.execute("UPDATE users SET role=?, password=? WHERE id=?", (new_role, pwd_hash, uid))
                else:
                    cursor.execute("UPDATE users SET role=? WHERE id=?", (new_role, uid))
                conn.commit()
                log_audit_event(getattr(self.main_window, 'username', ''), 'user_edit', f'更新用户 {username}，角{current_role}->{new_role}', success=True)
                self._info("更新成功", "用户信息已更新")
                self.load_users()
            except (sqlite3.Error, OSError) as e:
                log_audit_event(getattr(self.main_window, 'username', ''), 'user_edit_failed', str(e), success=False)
                self._error("更新失败", f"更新失败：{str(e)}")
            finally:
                conn.close()

    def toggle_user(self, uid):
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT is_active, role FROM users WHERE id=?", (uid,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return
        is_active, role = row
        if not self._can_manage_user_role(role):
            conn.close()
            self._warn("权限不足", "当前账号不能启用或禁用该角色用户")
            return

        if role == 'super_admin' and self._count_super_admins() == 1:
            self._warn("操作失败", "不能禁用最后一个超级管理员")
            conn.close()
            return

        new_status = 0 if is_active else 1
        cursor.execute("UPDATE users SET is_active=? WHERE id=?", (new_status, uid))
        conn.commit()
        conn.close()
        log_audit_event(getattr(self.main_window, 'username', ''), 'user_toggle', f'用户ID {uid} 状态改{new_status}', success=True)
        self.load_users()

    def delete_user(self, uid):
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT role FROM users WHERE id=?", (uid,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            return
        role = row[0]
        if not self._can_manage_user_role(role):
            conn.close()
            self._warn("权限不足", "当前账号不能删除该角色用户")
            return

        if role == 'super_admin' and self._count_super_admins() == 1:
            self._warn("操作失败", "不能删除最后一个超级管理员")
            conn.close()
            return

        if self._confirm("确认删除", "确定删除这个用户吗？该操作不可撤销"):
            cursor.execute("DELETE FROM users WHERE id=?", (uid,))
            conn.commit()
            log_audit_event(getattr(self.main_window, 'username', ''), 'user_delete', f'删除用户ID {uid}', success=True)
            self.load_users()
        conn.close()

    def _batch_delete_users(self):
        selected_ids = []
        for row in range(self.user_table.rowCount()):
            item = self.user_table.item(row, 0)
            if item and item.checkState() == Qt.Checked:
                id_item = self.user_table.item(row, 7)
                if id_item:
                    selected_ids.append(int(id_item.text()))
        
        if not selected_ids:
            self._warn("提示", "请先选择要删除的用户")
            return
            
        if self._confirm("批量删除确认", f"确定删除选中 {len(selected_ids)} 个用户吗？该操作不可撤销"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            for uid in selected_ids:
                cursor.execute("DELETE FROM users WHERE id=?", (uid,))
                log_audit_event(getattr(self.main_window, 'username', ''), 'user_delete', f'批量删除用户ID {uid}', success=True)
            conn.commit()
            conn.close()
            self.load_users()

    def _batch_disable_users(self):
        selected_ids = []
        for row in range(self.user_table.rowCount()):
            item = self.user_table.item(row, 0)
            if item and item.checkState() == Qt.Checked:
                id_item = self.user_table.item(row, 7)
                if id_item:
                    selected_ids.append(int(id_item.text()))
        
        if not selected_ids:
            self._warn("提示", "请先选择要禁用的用户")
            return
            
        if self._confirm("批量禁用确认", f"确定禁用选中 {len(selected_ids)} 个用户吗？"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            for uid in selected_ids:
                cursor.execute("UPDATE users SET is_active=0 WHERE id=?", (uid,))
                log_audit_event(getattr(self.main_window, 'username', ''), 'user_disable', f'批量禁用用户ID {uid}', success=True)
            conn.commit()
            conn.close()
            self.load_users()


    def _save_extension_policy_from_ui(self):
        if not hasattr(self, 'extension_auto_issue_check'):
            return
        username, _role = self._current_session_identity()
        try:
            policy = save_extension_policy(
                auto_issue_enabled=self.extension_auto_issue_check.isChecked(),
                validity_value=self.extension_validity_value_spin.value(),
                validity_unit=self.extension_validity_unit_combo.currentData() or 'days',
                api_base_url=self.extension_api_base_edit.text().strip(),
                test_url=self.extension_test_url_edit.text().strip(),
                updated_by=username or 'system',
            )
        except Exception as exc:
            self._error('保存失败', '浏览器扩展 Key 管理保存失败', detailed_text=str(exc))
            return
        self._refresh_extension_manager_summary()
        self.load_extension_api_requests()
        validity_display = policy.get('validity_display') or f"{policy['validity_value']} {policy['validity_unit']}"
        self._info(
            '保存成功',
            '浏览器扩展 Key 管理已保存',
            informative_text=(
                f"自动发放：{'开' if policy['auto_issue_enabled'] else '关闭'}\n"
                f"默认有效期：{validity_display}"
            ),
        )

    def load_extension_api_requests(self):
        if not hasattr(self, 'extension_request_table'):
            return
        username, role = self._current_session_identity()
        rows = list_extension_api_requests(role, username)
        self.extension_request_table.setRowCount(len(rows))
        for row_index, item in enumerate(rows):
            status_code = item.get('status') or ''
            values = [
                item.get('username') or '',
                item.get('role') or '',
                self._extension_status_text(status_code),
                item.get('masked_api_key') or '未发',
                item.get('expires_at_display') or item.get('expires_at') or '-',
                item.get('remaining_lifetime_text') or '-',
                item.get('requested_at') or '-',
                item.get('reviewed_by') or '-',
            ]
            for column, value in enumerate(values):
                table_item = QTableWidgetItem(str(value))
                if column == 2:
                    table_item.setData(Qt.UserRole, status_code)
                    if status_code == STATUS_PENDING:
                        table_item.setForeground(QBrush(QColor('#ffd45a')))
                    elif status_code == STATUS_APPROVED:
                        table_item.setForeground(QBrush(QColor('#31d17b')))
                    elif status_code in {'rejected', 'revoked', 'expired'}:
                        table_item.setForeground(QBrush(QColor('#ff6b8a')))
                self.extension_request_table.setItem(row_index, column, table_item)
        self._polish_extension_request_table_columns()
        self._populate_extension_request_validity_editor()

    def _polish_extension_request_table_columns(self):
        if not hasattr(self, 'extension_request_table'):
            return
        table = self.extension_request_table
        widths = {0: 170, 1: 96, 2: 90, 4: 150, 5: 130, 6: 170, 7: 130}
        header = table.horizontalHeader()
        for column, width in widths.items():
            header.setSectionResizeMode(column, QHeaderView.Fixed)
            table.setColumnWidth(column, width)
        header.setSectionResizeMode(3, QHeaderView.Stretch)

    def _refresh_extension_manager_summary(self):
        if not hasattr(self, 'extension_summary_label'):
            return
        missing = self._validate_extension_files()
        browser_key, browser_path, available = self._resolve_browser_choice()
        browser_running = self._is_browser_running(browser_path) if browser_path else False
        browser_names = {'edge': 'Microsoft Edge', 'chrome': 'Google Chrome'}
        available_desc = [
            f"{browser_names[key]}：{'已找到' if key in available else '未找到'}"
            for key in ('edge', 'chrome')
        ]
        launch_desc = browser_names.get(browser_key, '自动选择') if browser_path else '暂无可用浏览'
        extension_state = "扩展文件完整，可直接加载最新版" if not missing else f"扩展文件不完整，缺少：{', '.join(missing[:4])}"
        profile_hint = os.path.join(EXTENSION_PROFILE_ROOT, browser_key if browser_key in ('edge', 'chrome') else 'edge')
        policy = get_extension_policy()
        api_ok, api_message, _api_detail = self._check_local_api_health(policy.get('api_base_url'))
        username, role = self._current_session_identity()
        status_payload = get_extension_status_payload(username, role) if username else {
            'assignment': {
                'status': STATUS_NONE,
                'masked_api_key': '暂未申请 API Key',
                'api_key': '',
                'is_active': False,
                'expires_at': '',
                'expires_at_display': '未发',
                'is_permanent': False,
                'remaining_lifetime_text': '暂未申请',
            },
            'policy': policy,
        }
        assignment = status_payload.get('assignment') or {}
        policy = status_payload.get('policy') or policy
        self._sync_extension_managed_config_for_current_user(username, assignment, policy)

        summary_lines = [
            f"扩展目录：{EXTENSION_DIR}",
            extension_state,
            f"浏览器检测：{''.join(available_desc)}",
            f"当前加载目标：{launch_desc}",
            f"浏览器运行状态：{'正在运行' if browser_running else '未运'}",
            f"专用配置目录：{profile_hint}",
        ]
        self.extension_summary_label.setText("\n".join(summary_lines))

        if hasattr(self, 'extension_api_status_label'):
            status_lines = [
                f"本地 API：{'已启动' if api_ok else '未启动'}（{policy.get('api_base_url') or '未配置'}）",
                f"API Key 状态：{self._extension_status_text(assignment.get('status') or STATUS_NONE)}",
                f"当前 Key：{assignment.get('masked_api_key') or '暂未申请 API Key'}",
                f"有效期至：{assignment.get('expires_at_display') or '未发'}",
                f"剩余时间：{assignment.get('remaining_lifetime_text') or '暂未申请'}",
            ]
            if api_message:
                status_lines.append(api_message)
            guidance = self._extension_user_guidance(assignment.get('status') or STATUS_NONE, bool(policy.get('auto_issue_enabled')))
            if guidance:
                status_lines.append(guidance)
            if assignment.get('status') == STATUS_APPROVED and assignment.get('is_permanent'):
                status_lines.append("当前浏览器扩展 Key 为永久有效")
            self.extension_api_status_label.setText("\n".join(status_lines))

        if hasattr(self, 'extension_result_label'):
            if browser_path and not missing:
                if browser_running:
                    self.extension_result_label.setText("当前浏览器已经在运行。点击“加载到已安装浏览器”后，系统会提示是否自动关闭并重启当前浏览器，然后把扩展直接挂到已安装浏览器；“启动独立测试窗口”只用于单独排查")
                else:
                    self.extension_result_label.setText("当前浏览器未运行。点击“加载到已安装浏览器”后，系统会检查本地 API、同步当前账号的扩展 Key 配置，并优先尝试直接加载到本机已安装浏览器；“启动独立测试窗口”只用于单独排查")
            elif missing:
                self.extension_result_label.setText("当前扩展文件不完整，请先补齐缺失文件后再加载浏览器扩展")
            else:
                self.extension_result_label.setText("当前电脑没有检测到可用浏览器，请先安装 Microsoft Edge 或 Google Chrome")

        if hasattr(self, 'extension_request_key_btn'):
            status_code = assignment.get('status') or STATUS_NONE
            if role in ('admin', 'super_admin'):
                self.extension_request_key_btn.setText("重新同步当前API Key" if status_code == STATUS_APPROVED else "为当前账号发放Key")
                self.extension_request_key_btn.setEnabled(True)
            elif status_code in {STATUS_EXPIRED, STATUS_REVOKED, 'rejected'}:
                self.extension_request_key_btn.setText("重新申请API Key")
                self.extension_request_key_btn.setEnabled(True)
            elif status_code == STATUS_PENDING:
                self.extension_request_key_btn.setText("申请审核")
                self.extension_request_key_btn.setEnabled(False)
            elif policy.get('auto_issue_enabled'):
                self.extension_request_key_btn.setText("同步当前API Key")
                self.extension_request_key_btn.setEnabled(True)
            else:
                self.extension_request_key_btn.setText("一键申请API Key")
                self.extension_request_key_btn.setEnabled(True)
        if hasattr(self, 'extension_start_api_btn'):
            self.extension_start_api_btn.setText("本地API已启" if api_ok else "启动本地API")
        if hasattr(self, 'extension_auto_issue_check'):
            self.extension_auto_issue_check.blockSignals(True)
            self.extension_auto_issue_check.setChecked(bool(policy.get('auto_issue_enabled')))
            self.extension_auto_issue_check.blockSignals(False)
        if hasattr(self, 'extension_validity_value_spin'):
            self.extension_validity_value_spin.setValue(int(policy.get('validity_value') or 30))
        if hasattr(self, 'extension_validity_unit_combo'):
            unit_index = self.extension_validity_unit_combo.findData(policy.get('validity_unit') or 'days')
            self.extension_validity_unit_combo.setCurrentIndex(unit_index if unit_index >= 0 else 1)
            self._toggle_extension_policy_validity_mode()
        if hasattr(self, 'extension_api_base_edit'):
            self.extension_api_base_edit.setText(str(policy.get('api_base_url') or ''))
        if hasattr(self, 'extension_test_url_edit'):
            self.extension_test_url_edit.setText(str(policy.get('test_url') or ''))
        if hasattr(self, 'extension_request_table'):
            self.load_extension_api_requests()


class CustomRulesDialog(QDialog):
    """自定义规则编辑器对话框"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("自定义规则编辑器")
        self.setMinimumSize(800, 600)
        self._setup_ui()
        self._load_rules()
        polish_dialog_window(self)

    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        header = QLabel("自定义检测规")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #00d4ff;")
        layout.addWidget(header)

        self.rules_table = QTableWidget()
        self.rules_table.setColumnCount(5)
        self.rules_table.setHorizontalHeaderLabels(["名称", "类型", "模式", "权重", "状态"])
        self.rules_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.rules_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.rules_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.rules_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.rules_table.setAlternatingRowColors(True)
        self.rules_table.setStyleSheet("""
            QTableWidget {
                background-color: rgba(9, 27, 48, 0.96);
                color: #eef8ff;
                font-size:13px;
                border: 1px solid rgba(0, 212, 255, 51);
                border-radius: 12px;
            }
            QTableWidget::item {
                padding: 10px 8px;
                font-size:13px;
            }
            QTableWidget::item:selected {
                background-color: rgba(0, 212, 255, 51);
            }
            QHeaderView::section {
                background-color: rgba(11, 31, 56, 0.98);
                color: #00d4ff;
                border: none;
                padding: 10px 8px;
                font-size:13px;
                font-weight: bold;
            }
        """)
        layout.addWidget(self.rules_table)

        add_group = QGroupBox("添加新规")
        add_group.setStyleSheet("""
            QGroupBox {
                color: #00d4ff;
                font-weight: bold;
                border: 1px solid rgba(0, 212, 255, 76);
                border-radius: 12px;
                margin-top: 10px;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
        """)
        add_layout = QGridLayout(add_group)
        add_layout.setSpacing(10)

        add_layout.addWidget(QLabel("名称:"), 0, 0)
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("规则名称")
        add_layout.addWidget(self.name_edit, 0, 1)

        add_layout.addWidget(QLabel("类型:"), 0, 2)
        self.type_combo = QComboBox()
        self.type_combo.addItems(["关键词匹配", "正则表达式", "URL模式", "域名匹配"])
        self.type_combo.setItemData(0, "keyword")
        self.type_combo.setItemData(1, "regex")
        self.type_combo.setItemData(2, "url_pattern")
        self.type_combo.setItemData(3, "domain")
        add_layout.addWidget(self.type_combo, 0, 3)

        add_layout.addWidget(QLabel("模式:"), 1, 0)
        self.pattern_edit = QLineEdit()
        self.pattern_edit.setPlaceholderText("匹配模式（关键词或正则表达式）")
        add_layout.addWidget(self.pattern_edit, 1, 1, 1, 2)

        add_layout.addWidget(QLabel("权重:"), 1, 3)
        self.weight_spin = QDoubleSpinBox()
        self.weight_spin.setRange(0.0, 1.0)
        self.weight_spin.setSingleStep(0.1)
        self.weight_spin.setValue(0.5)
        add_layout.addWidget(self.weight_spin, 1, 4)

        add_layout.addWidget(QLabel("描述:"), 2, 0)
        self.desc_edit = QLineEdit()
        self.desc_edit.setPlaceholderText("规则描述（可选）")
        add_layout.addWidget(self.desc_edit, 2, 1, 1, 3)

        add_btn = QPushButton("添加规则")
        add_btn.setStyleSheet("""
            QPushButton {
                background-color: rgba(0, 212, 255, 76);
                color: white;
                border: none;
                border-radius: 5px;
                padding: 8px 16px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: rgba(0, 212, 255, 102);
            }
        """)
        add_btn.clicked.connect(self._add_rule)
        add_layout.addWidget(add_btn, 2, 4)

        layout.addWidget(add_group)

        btn_layout = QHBoxLayout()
        btn_layout.setSpacing(10)

        self.toggle_btn = QPushButton("启用/禁用")
        self.toggle_btn.clicked.connect(self._toggle_rule)
        btn_layout.addWidget(self.toggle_btn)

        self.delete_btn = QPushButton("删除规则")
        self.delete_btn.clicked.connect(self._delete_rule)
        btn_layout.addWidget(self.delete_btn)

        self.test_btn = QPushButton("测试规则")
        self.test_btn.clicked.connect(self._test_rule)
        btn_layout.addWidget(self.test_btn)

        btn_layout.addStretch()

        close_btn = QPushButton("关闭")
        close_btn.clicked.connect(self.accept)
        btn_layout.addWidget(close_btn)

        layout.addLayout(btn_layout)

    def _load_rules(self):
        from custom_rules import get_rule_manager
        manager = get_rule_manager()
        rules = manager.get_rules()

        self.rules_table.setRowCount(len(rules))
        for row, rule in enumerate(rules):
            self.rules_table.setItem(row, 0, QTableWidgetItem(rule.name))
            type_names = {
                'keyword': '关键词匹',
                'regex': '正则表达',
                'url_pattern': 'URL模式',
                'domain': '域名匹配',
            }
            self.rules_table.setItem(row, 1, QTableWidgetItem(type_names.get(rule.rule_type, rule.rule_type)))
            self.rules_table.setItem(row, 2, QTableWidgetItem(rule.pattern))
            self.rules_table.setItem(row, 3, QTableWidgetItem(f"{rule.risk_weight:.2f}"))
            status = "启用" if rule.enabled else "禁用"
            status_item = QTableWidgetItem(status)
            status_item.setForeground(QBrush(QColor("#2ed573" if rule.enabled else "#ff4757")))
            self.rules_table.setItem(row, 4, status_item)

    def _add_rule(self):
        from custom_rules import get_rule_manager, CustomRule

        name = self.name_edit.text().strip()
        rule_type = self.type_combo.currentData()
        pattern = self.pattern_edit.text().strip()
        weight = self.weight_spin.value()
        description = self.desc_edit.text().strip()

        if not name or not pattern:
            QMessageBox.warning(self, "输入错误", "请填写规则名称和模式")
            return

        rule = CustomRule(
            name=name,
            rule_type=rule_type,
            pattern=pattern,
            risk_weight=weight,
            description=description,
        )

        manager = get_rule_manager()
        success, error = manager.add_rule(rule)

        if success:
            QMessageBox.information(self, "成功", "规则添加成功")
            self.name_edit.clear()
            self.pattern_edit.clear()
            self.desc_edit.clear()
            self._load_rules()
        else:
            QMessageBox.warning(self, "添加失败", error or "无法添加规则")

    def _toggle_rule(self):
        row = self.rules_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "提示", "请先选择一条规则")
            return

        from custom_rules import get_rule_manager
        manager = get_rule_manager()
        rules = manager.get_rules()

        if row < len(rules):
            rule = rules[row]
            if rule.rule_id:
                manager.toggle_rule(rule.rule_id, not rule.enabled)
                self._load_rules()

    def _delete_rule(self):
        row = self.rules_table.currentRow()
        if row < 0:
            QMessageBox.warning(self, "提示", "请先选择一条规则")
            return

        reply = QMessageBox.question(self, "确认删除", "确定删除选中的规则吗", QMessageBox.Yes | QMessageBox.No)
        if reply != QMessageBox.Yes:
            return

        from custom_rules import get_rule_manager
        manager = get_rule_manager()
        rules = manager.get_rules()

        if row < len(rules):
            rule = rules[row]
            if rule.rule_id:
                manager.delete_rule(rule.rule_id)
                self._load_rules()

    def _test_rule(self):
        from custom_rules import get_rule_manager

        text, ok = QInputDialog.getText(self, "测试规则", "输入测试URL或文")
        if not ok or not text:
            return

        manager = get_rule_manager()
        matches = manager.match_url(text)

        if matches:
            result_text = "匹配到以下规\n\n"
            for rule, weight in matches:
                result_text += f"{rule.name} (权重: {weight:.2f})\n"
            QMessageBox.information(self, "匹配结果", result_text)
        else:
            QMessageBox.information(self, "匹配结果", "未匹配到任何规则")
