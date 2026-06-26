"""
基础设置对话框

包含界面主题、界面语言、数据清理、配置导入导出、系统自检等功能
"""

from __future__ import annotations

import configparser
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from collections import deque
from datetime import datetime

from qt_compat import (
    QApplication, QDialog, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QComboBox, QCheckBox, QSpinBox, QDoubleSpinBox,
    QPushButton, QGroupBox, QFileDialog, QMessageBox, QProgressBar,
    QTableWidget, QHeaderView, QAbstractItemView, QTableWidgetItem,
    QInputDialog, QWidget, QFrame, QColor, QScrollArea, Qt, QLineEdit,
    QTextEdit, QThread, pyqtSignal
)

from theme import theme_palette, apply_theme, normalize_stylesheet, set_theme_state
from visual_effects import HoverLiftButton
from i18n import tr, translate_widget_tree

CONFIG_FILE = os.path.join(os.path.dirname(__file__), 'config.ini')
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')



class BasicSettingsDialog(QDialog):
    """基础设置对话框"""

    FIXED_THEME_ACCENT = 'teal'

    def __init__(self, parent=None, defer_load=False):
        super().__init__(parent, Qt.WindowType.Dialog | Qt.WindowType.FramelessWindowHint)
        self._theme_loading = False
        self._cloud_sync_feature_visible = False
        self._cloud_recent_entries = deque(maxlen=10)
        self._cloud_last_summary = {}
        self._cloud_operation_running = False
        self._regression_runner = None
        self._settings_prepared = False
        self.setAttribute(Qt.WA_TranslucentBackground)
        self._init_ui()
        if not defer_load:
            self.prepare_for_show(force_reload=True)

    def _is_cloud_sync_visible(self):
        return bool(getattr(self, '_cloud_sync_feature_visible', False))

    def _has_cloud_sync_widgets(self):
        return self._is_cloud_sync_visible() and hasattr(self, 'cloud_status_label')

    def _init_ui(self):
        self.setWindowTitle(tr('settings.basic', '基础设置'))
        self.setMinimumSize(680, 580)
        self.resize(720, 620)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        title_bar = QWidget()
        title_bar.setFixedHeight(48)
        title_bar.setStyleSheet('background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #0c1e34,stop:1 #132844);border-top-left-radius:18px;border-top-right-radius:18px;')
        title_layout = QHBoxLayout(title_bar)
        title_layout.setContentsMargins(18, 0, 10, 0)

        title_icon = QLabel('\U0001f4a1')
        title_icon.setStyleSheet('font-size:16px;background:transparent;color:#28c9ff;')
        title_label = QLabel(tr('settings.basic', '基础设置'))
        title_label.setStyleSheet('color:#eaf4ff;font-size:14px;font-weight:800;background:transparent;')
        title_layout.addWidget(title_icon)
        title_layout.addWidget(title_label)
        title_layout.addStretch()

        close_btn = QLabel('\u2715')
        close_btn.setFixedSize(28, 28)
        close_btn.setAlignment(Qt.AlignCenter)
        close_btn.setStyleSheet(
            'color:#7aa8cc;font-size:13px;background:transparent;border-radius:14px;'
            'padding:0px;'
        )
        close_btn.setCursor(Qt.PointingHandCursor)
        title_layout.addWidget(close_btn)
        outer.addWidget(title_bar)

        body = QWidget()
        body.setStyleSheet('background:#0b1a30;border-bottom-left-radius:18px;border-bottom-right-radius:18px;')

        layout = QVBoxLayout(body)
        layout.setContentsMargins(22, 16, 22, 16)
        layout.setSpacing(16)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet('QScrollArea{background:transparent;border:none;}')
        layout.addWidget(scroll)

        content = QWidget()
        scroll.setWidget(content)

        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 10, 0)
        content_layout.setSpacing(16)

        self._create_appearance_group(content_layout)
        self._create_cleanup_group(content_layout)
        if self._is_cloud_sync_visible():
            self._create_cloud_sync_group(content_layout)
        
        # 根据用户角色决定是否显示系统工具和质量回归模
        _parent = self.parent()
        user_role = None
        while _parent:
            if hasattr(_parent, 'role'):
                user_role = _parent.role
                break
            _parent = _parent.parent()
        
        # 只有管理员和超级管理员才能看到系统工具和质量回归与诊
        if user_role in ('admin', 'super_admin'):
            self._create_tools_group(content_layout)

        content_layout.addStretch()

        button_row = QHBoxLayout()
        self.logout_btn = HoverLiftButton('退出登')
        self.logout_btn.setMinimumWidth(100)
        self.logout_btn.clicked.connect(self._request_logout)
        button_row.addWidget(self.logout_btn)

        self.change_password_btn = HoverLiftButton('修改密码')
        self.change_password_btn.setMinimumWidth(100)
        self.change_password_btn.clicked.connect(self._request_change_password)
        button_row.addWidget(self.change_password_btn)

        button_row.addStretch()
        self.save_btn = HoverLiftButton(tr('button.save', '保存'))
        self.save_btn.setMinimumWidth(100)
        self.save_btn.clicked.connect(self._save_and_close)
        button_row.addWidget(self.save_btn)

        self.cancel_btn = HoverLiftButton(tr('button.cancel', '取消'))
        self.cancel_btn.setMinimumWidth(100)
        self.cancel_btn.clicked.connect(self.reject)
        button_row.addWidget(self.cancel_btn)

        layout.addLayout(button_row)

        outer.addWidget(body, 1)
        close_btn.mousePressEvent = lambda e: self.close()
        self._title_bar = title_bar
        self._drag_pos = None

        self._apply_styles()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton and (self._title_bar.underMouse() or event.position().y() < 48):
            self._drag_pos = event.globalPosition().toPoint()
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if self._drag_pos and event.buttons() & Qt.LeftButton:
            delta = event.globalPosition().toPoint() - self._drag_pos
            self.move(self.x() + delta.x(), self.y() + delta.y)
            self._drag_pos = event.globalPosition().toPoint()
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        self._drag_pos = None
        super().mouseReleaseEvent(event)

    def _apply_styles(self):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        bg = tokens.get('panel_bg', 'rgba(8, 20, 38, 199)')
        text = tokens.get('text_main', '#eaf4ff')
        accent = tokens.get('accent', '#28c9ff')
        input_bg = tokens.get('input_bg', 'rgba(9, 22, 40, 235)')

        if mode == 'light':
            groupbox_bg = 'rgba(245,248,252,242)'
            combo_hover = 'rgba(235,242,250,242)'
            groupbox_border = self._rgba(accent, 0.30)
            combo_border_hover = self._rgba(accent, 0.60)
            border_color = self._rgba(accent, 0.40)
        else:
            groupbox_bg = 'rgba(6,19,36,168)'
            groupbox_border = 'rgba(40,201,255,36)'
            combo_hover = 'rgba(12,30,55,0.95)'
            combo_border_hover = 'rgba(94,228,255,87)'
            border_color = 'rgba(63,159,255,56)'

        self.setStyleSheet(normalize_stylesheet(f'''
            QDialog {{
                background:transparent;
                color: {text};
                border:none;
            }}
            QGroupBox {{
                font-weight:800;
                font-size:14px;
                color:{accent};
                border:1px solid {groupbox_border};
                border-radius:16px;
                margin-top:14px;
                padding-top:12px;
                background:{groupbox_bg};
            }}
            QGroupBox::title {{
                subcontrol-origin:margin;
                left:18px;
                padding:0 10px;
            }}
            QLabel {{
                color:{text};
                background:transparent;
                font-size:13px;
            }}
            QComboBox {{
                background:{input_bg};
                color:{text};
                border:1px solid {border_color};
                border-radius:12px;
                padding:8px 14px;
                min-height:36px;
                font-size:13px;
                font-weight:700;
            }}
            QComboBox:hover {{
                background:{combo_hover};
                border-color:{combo_border_hover};
            }}
            QComboBox::drop-down {{
                border:none;
                width:24px;
            }}
            QComboBox QAbstractItemView {{
                background:{input_bg};
                color:{text};
                border:1px solid {border_color};
                border-radius:8px;
                selection-background-color:{accent};
                selection-color:#fff;
                outline:none;
            }}
            QComboBox::item {{
                padding:8px 14px;
                min-height:32px;
            }}
            QComboBox::item:hover {{
                background:rgba(40,201,255,40);
                color:#fff;
            }}
            QComboBox::item:selected {{
                background:{accent};
                color:#fff;
            }}
            QSpinBox, QDoubleSpinBox {{
                background:{input_bg};
                color:{text};
                border:1px solid {border_color};
                border-radius:10px;
                padding:6px 10px;
                min-height:34px;
                font-size:13px;
            }}
            QCheckBox {{
                color:{text};
                spacing:10px;
                font-size:13px;
                font-weight:600;
            }}
            QCheckBox::indicator {{
                width:20px;
                height:20px;
                border-radius:6px;
                border:2px solid {accent};
                background:{input_bg};
            }}
            QCheckBox::indicator:checked {{
                background:{accent};
            }}
            QCheckBox:checked {{
                color:#fff;
            }}
            QPushButton {{
                background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #1de1ff,stop:1 #2f7dff);
                color:#fff;
                border:none;
                border-radius:12px;
                padding:10px 28px;
                font-size:14px;
                font-weight:800;
            }}
            QPushButton:hover {{
                background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #35e0ff,stop:1 #4a92ff);
            }}
            QPushButton:pressed {{
                background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #18c4e0,stop:1 #2568dd);
            }}
            QScrollArea {{
                background:transparent;
            }}
            QLineEdit {{
                background:{input_bg};
                color:{text};
                border:1px solid {border_color};
                border-radius:12px;
                padding:8px 14px;
                min-height:36px;
                font-size:13px;
                font-weight:600;
            }}
            QTextEdit {{
                background:{input_bg};
                color:{text};
                border:1px solid {border_color};
                border-radius:12px;
                padding:10px;
                font-size:13px;
            }}
        '''))
        secondary_text = '#4c647c' if mode == 'light' else '#b8d7ea'
        hint_text = '#2e4d69' if mode == 'light' else '#d7f1ff'
        if hasattr(self, 'tools_hint_label'):
            self.tools_hint_label.setStyleSheet(f'color:{secondary_text};font-size:12px;background:transparent;font-weight:700;')
        if hasattr(self, 'quality_hint_label'):
            self.quality_hint_label.setStyleSheet(f'color:{hint_text};font-size:13px;background:transparent;font-weight:700;')
        if hasattr(self, 'regression_status_label'):
            self.regression_status_label.setStyleSheet(f'color:{secondary_text};font-size:12px;background:transparent;font-weight:700;')

    @staticmethod
    def _rgba(color_value, alpha, fallback='#28c9ff'):
        color = QColor(str(color_value or fallback))
        if not color.isValid():
            color = QColor(fallback)
        alpha_value = int(round(max(0.0, min(1.0, float(alpha))) * 255))
        return f'rgba({color.red()},{color.green()},{color.blue()},{alpha_value})'

    def _create_appearance_group(self, layout):
        group = QGroupBox(tr('settings.appearance', '界面外观'))
        group_layout = QGridLayout(group)
        group_layout.setContentsMargins(20, 24, 20, 18)
        group_layout.setHorizontalSpacing(18)
        group_layout.setVerticalSpacing(12)

        theme_label = QLabel(tr('settings.theme', '界面主题') + '')
        self.theme_mode_combo = QComboBox()
        self.theme_mode_combo.addItems([
            tr('settings.theme_dark', '深色'),
            tr('settings.theme_light', '浅色'),
            tr('settings.theme_auto', '跟随系统')
        ])
        self.theme_mode_combo.setCurrentIndex(0)
        self.theme_mode_combo.currentIndexChanged.connect(self._on_theme_mode_changed)
        group_layout.addWidget(theme_label, 0, 0)
        group_layout.addWidget(self.theme_mode_combo, 0, 1)

        group_layout.setColumnStretch(1, 1)
        layout.addWidget(group)

    def _create_language_group(self, layout):
        return

    def _create_cleanup_group(self, layout):
        group = QGroupBox(tr('cleanup.title', '数据清理'))
        group_layout = QVBoxLayout(group)
        group_layout.setContentsMargins(20, 24, 20, 18)
        group_layout.setSpacing(12)

        self.auto_cleanup_check = QCheckBox(tr('cleanup.auto', '启用自动清理'))
        self.auto_cleanup_check.setToolTip(tr('cleanup.auto_tooltip', '自动清理过期的检测历史记'))
        group_layout.addWidget(self.auto_cleanup_check)

        interval_row = QHBoxLayout()
        interval_label = QLabel(tr('cleanup.schedule', '清理周期') + '')
        self.cleanup_interval_combo = QComboBox()
        self.cleanup_interval_combo.addItems([
            tr('cleanup.daily', '每日'),
            tr('cleanup.weekly', '每周'),
            tr('cleanup.biweekly', '每半'),
            tr('cleanup.monthly', '每月')
        ])
        self.cleanup_interval_combo.setCurrentIndex(3)
        interval_row.addWidget(interval_label)
        interval_row.addWidget(self.cleanup_interval_combo)
        interval_row.addStretch()
        group_layout.addLayout(interval_row)

        days_row = QHBoxLayout()
        days_label = QLabel(tr('cleanup.keep_days', '保留天数') + '')
        self.cleanup_days_spin = QSpinBox()
        self.cleanup_days_spin.setRange(7, 365)
        self.cleanup_days_spin.setValue(90)
        days_row.addWidget(days_label)
        days_row.addWidget(self.cleanup_days_spin)
        days_row.addStretch()
        group_layout.addLayout(days_row)

        self.keep_favorites_check = QCheckBox(tr('cleanup.keep_favorites', '清理时保留收藏记'))
        self.keep_favorites_check.setChecked(True)
        group_layout.addWidget(self.keep_favorites_check)

        manual_row = QHBoxLayout()
        self.manual_cleanup_btn = HoverLiftButton(tr('cleanup.run_now', '立即清理过期数据'))
        self.manual_cleanup_btn.clicked.connect(self._manual_cleanup)
        manual_row.addStretch()
        manual_row.addWidget(self.manual_cleanup_btn)
        group_layout.addLayout(manual_row)

        layout.addWidget(group)

    def _create_cloud_sync_group(self, layout):
        group = QGroupBox(tr('cloud.title', '云端同步'))
        group_layout = QVBoxLayout(group)
        group_layout.setContentsMargins(20, 24, 20, 18)
        group_layout.setSpacing(12)

        self.cloud_sync_check = QCheckBox(tr('cloud.enable', '启用云端同步'))
        self.cloud_sync_check.setToolTip(tr('cloud.enable_tooltip', '将检测历史、设置等数据同步到云'))
        group_layout.addWidget(self.cloud_sync_check)

        status_row = QHBoxLayout()
        self.cloud_status_label = QLabel(tr('cloud.status_not_configured', '未配'))
        self.cloud_status_label.setStyleSheet('color:#9dbddd;font-size:12px;background:transparent;')
        status_row.addWidget(self.cloud_status_label)
        status_row.addStretch()
        group_layout.addLayout(status_row)

        btn_row = QHBoxLayout()
        self.cloud_login_btn = HoverLiftButton(tr('cloud.login', '登录'))
        self.cloud_login_btn.clicked.connect(self._cloud_login)
        btn_row.addWidget(self.cloud_login_btn)

        self.cloud_register_btn = HoverLiftButton(tr('cloud.register', '注册'))
        self.cloud_register_btn.clicked.connect(self._cloud_register)
        btn_row.addWidget(self.cloud_register_btn)

        self.cloud_sync_now_btn = HoverLiftButton(tr('cloud.sync_now', '立即同步'))
        self.cloud_sync_now_btn.clicked.connect(self._cloud_sync_now)
        self.cloud_sync_now_btn.setEnabled(False)
        btn_row.addWidget(self.cloud_sync_now_btn)

        self.cloud_restore_btn = HoverLiftButton(tr('cloud.restore', '恢复数据'))
        self.cloud_restore_btn.clicked.connect(self._cloud_restore)
        self.cloud_restore_btn.setEnabled(False)
        btn_row.addWidget(self.cloud_restore_btn)

        btn_row.addStretch()
        group_layout.addLayout(btn_row)

        hint_label = QLabel(tr('cloud.hint', 'Firebase cloud sync can use firebase_config.json or an external service account JSON path.'))
        hint_label.setStyleSheet('color:#9dbddd;font-size:12px;background:transparent;')
        hint_label.setWordWrap(True)
        group_layout.addWidget(hint_label)

        self.cloud_progress_label = QLabel('等待执行云同步操作')
        self.cloud_progress_label.setStyleSheet('color:#dff5ff;font-size:12px;background:transparent;')
        self.cloud_progress_label.setWordWrap(True)
        group_layout.addWidget(self.cloud_progress_label)

        self.cloud_progress_bar = QProgressBar()
        self.cloud_progress_bar.setRange(0, 100)
        self.cloud_progress_bar.setValue(0)
        self.cloud_progress_bar.setTextVisible(True)
        self.cloud_progress_bar.setFormat('%p%')
        self.cloud_progress_bar.setVisible(False)
        group_layout.addWidget(self.cloud_progress_bar)

        summary_grid = QGridLayout()
        summary_grid.setHorizontalSpacing(12)
        summary_grid.setVerticalSpacing(10)

        self.cloud_last_time_title = QLabel('最近同步时')
        self.cloud_last_time_title.setStyleSheet('color:#9dbddd;font-size:12px;background:transparent;')
        summary_grid.addWidget(self.cloud_last_time_title, 0, 0)
        self.cloud_last_user_title = QLabel('最近同步账')
        self.cloud_last_user_title.setStyleSheet('color:#9dbddd;font-size:12px;background:transparent;')
        summary_grid.addWidget(self.cloud_last_user_title, 0, 1)
        self.cloud_last_count_title = QLabel('最近同步条')
        self.cloud_last_count_title.setStyleSheet('color:#9dbddd;font-size:12px;background:transparent;')
        summary_grid.addWidget(self.cloud_last_count_title, 0, 2)

        self.cloud_last_time_value = QLabel('未执')
        self.cloud_last_time_value.setStyleSheet('color:#dff5ff;font-size:13px;font-weight:700;background:transparent;')
        self.cloud_last_time_value.setWordWrap(True)
        summary_grid.addWidget(self.cloud_last_time_value, 1, 0)

        self.cloud_last_user_value = QLabel('未执')
        self.cloud_last_user_value.setStyleSheet('color:#dff5ff;font-size:13px;font-weight:700;background:transparent;')
        self.cloud_last_user_value.setWordWrap(True)
        summary_grid.addWidget(self.cloud_last_user_value, 1, 1)

        self.cloud_last_count_value = QLabel('0 ')
        self.cloud_last_count_value.setStyleSheet('color:#dff5ff;font-size:13px;font-weight:700;background:transparent;')
        self.cloud_last_count_value.setWordWrap(True)
        summary_grid.addWidget(self.cloud_last_count_value, 1, 2)

        self.cloud_extension_title = QLabel('扩展同步状')
        self.cloud_extension_title.setStyleSheet('color:#9dbddd;font-size:12px;background:transparent;')
        summary_grid.addWidget(self.cloud_extension_title, 2, 0)

        self.cloud_extension_value = QLabel('本次未包')
        self.cloud_extension_value.setStyleSheet('color:#dff5ff;font-size:13px;font-weight:700;background:transparent;')
        self.cloud_extension_value.setWordWrap(True)
        summary_grid.addWidget(self.cloud_extension_value, 3, 0, 1, 3)

        self.cloud_last_action_value = QLabel('最近操作：未执')
        self.cloud_last_action_value.setStyleSheet('color:#9dbddd;font-size:12px;background:transparent;')
        self.cloud_last_action_value.setWordWrap(True)
        summary_grid.addWidget(self.cloud_last_action_value, 4, 0, 1, 3)

        group_layout.addLayout(summary_grid)

        recent_label = QLabel('最近同步记')
        recent_label.setStyleSheet('color:#dff5ff;font-size:13px;font-weight:700;background:transparent;')
        group_layout.addWidget(recent_label)

        self.cloud_recent_text = QTextEdit()
        self.cloud_recent_text.setReadOnly(True)
        self.cloud_recent_text.setMinimumHeight(120)
        self.cloud_recent_text.setPlaceholderText('这里会显示最近的登录、同步、恢复记录')
        group_layout.addWidget(self.cloud_recent_text)
        self._refresh_cloud_recent_text()

        layout.addWidget(group)

    def _create_tools_group(self, layout):
        group = QGroupBox(tr('settings.tools', '系统工具'))
        group_layout = QGridLayout(group)
        group_layout.setContentsMargins(20, 24, 20, 18)
        group_layout.setHorizontalSpacing(14)
        group_layout.setVerticalSpacing(12)

        self.config_export_btn = HoverLiftButton(tr('settings.export', '导出配置'))
        self.config_export_btn.clicked.connect(self._export_config_bundle)
        group_layout.addWidget(self.config_export_btn, 0, 0)

        self.config_import_btn = HoverLiftButton(tr('settings.import', '导入配置'))
        self.config_import_btn.clicked.connect(self._import_config_bundle)
        group_layout.addWidget(self.config_import_btn, 0, 1)

        self.health_check_btn = HoverLiftButton(tr('settings.health_check', '系统自检'))
        self.health_check_btn.clicked.connect(self._run_health_check)
        group_layout.addWidget(self.health_check_btn, 1, 0)

        self.export_bundle_btn = HoverLiftButton(tr('settings.export_diagnostics', '导出诊断'))
        self.export_bundle_btn.clicked.connect(self._export_operation_bundle)
        group_layout.addWidget(self.export_bundle_btn, 1, 1)

        self.export_audit_btn = HoverLiftButton(tr('settings.export_audit', '导出审计日志'))
        self.export_audit_btn.clicked.connect(self._export_audit_log)
        group_layout.addWidget(self.export_audit_btn, 2, 0)

        self.db_backup_btn = HoverLiftButton(tr('settings.backup_db', '备份数据'))
        self.db_backup_btn.clicked.connect(self._backup_database)
        group_layout.addWidget(self.db_backup_btn, 2, 1)

        hint_label = QLabel(tr('settings.tools_hint', '支持配置导入导出、系统健康检查、审计日志导出等'))
        hint_label.setStyleSheet('color:#9dbddd;font-size:12px;background:transparent;')
        hint_label.setWordWrap(True)
        group_layout.addWidget(hint_label, 3, 0, 1, 2)
        self.tools_hint_label = hint_label

        layout.addWidget(group)

    def _populate_language_options(self):
        return

    def _load_settings(self):
        self._theme_loading = True
        config = configparser.ConfigParser()
        if os.path.exists(CONFIG_FILE):
            try:
                config.read(CONFIG_FILE, encoding='utf-8')
            except Exception:
                pass

        settings = config['Settings'] if 'Settings' in config else {}

        theme_mode = settings.get('theme_mode', 'dark')
        mode_index = {'dark': 0, 'light': 1, 'auto': 2}.get(theme_mode, 0)
        self.theme_mode_combo.setCurrentIndex(mode_index)

        auto_cleanup = settings.get('auto_cleanup', 'false').lower() == 'true'
        self.auto_cleanup_check.setChecked(auto_cleanup)

        interval_map = {'daily': 0, 'weekly': 1, 'biweekly': 2, 'monthly': 3}
        interval = settings.get('cleanup_interval', 'monthly')
        self.cleanup_interval_combo.setCurrentIndex(interval_map.get(interval, 3))

        days = int(settings.get('cleanup_days', '90'))
        self.cleanup_days_spin.setValue(days)

        keep_fav = settings.get('keep_favorites', 'true').lower() == 'true'
        self.keep_favorites_check.setChecked(keep_fav)

        show_diag = settings.get('show_screenshot_diagnostics', 'false').lower() == 'true'
        self.show_screenshot_diagnostics.setChecked(show_diag)

        if self._has_cloud_sync_widgets():
            cloud_sync = settings.get('cloud_sync', 'false').lower() == 'true'
            self.cloud_sync_check.setChecked(cloud_sync)
            self._update_cloud_status()
        self._theme_loading = False

    def _on_theme_mode_changed(self, index):
        if self._theme_loading:
            return
        mode_map = {0: 'dark', 1: 'light', 2: 'auto'}
        mode = mode_map.get(index, 'dark')
        window = self.parent()
        if window is not None and hasattr(window, 'preview_runtime_theme'):
            window.preview_runtime_theme(mode, self.FIXED_THEME_ACCENT)
        else:
            set_theme_state(mode, self.FIXED_THEME_ACCENT)
            self._apply_styles()

    def _on_accent_changed(self, index):
        if self._theme_loading:
            return
        mode_map = {0: 'dark', 1: 'light', 2: 'auto'}
        mode = mode_map.get(self.theme_mode_combo.currentIndex(), 'dark')
        window = self.parent()
        if window is not None and hasattr(window, 'preview_runtime_theme'):
            window.preview_runtime_theme(mode, self.FIXED_THEME_ACCENT)
        else:
            set_theme_state(mode, self.FIXED_THEME_ACCENT)
            self._apply_styles()

    def _on_language_changed(self, index):
        return

    def refresh_language(self):
        self.setWindowTitle(tr('settings.basic', '基础设置'))
        if hasattr(self, 'save_btn'):
            self.save_btn.setText(tr('button.save', '保存'))
        if hasattr(self, 'cancel_btn'):
            self.cancel_btn.setText(tr('button.cancel', '取消'))
        translate_widget_tree(self)
        self._apply_styles()

    def _request_logout(self):
        window = self.parent()
        self.reject()
        if window is not None and hasattr(window, 'switch_account'):
            window.switch_account()

    def _request_change_password(self):
        window = self.parent()
        if window is not None and hasattr(window, 'change_password'):
            window.change_password()

    def refresh_theme_styles(self):
        try:
            self._apply_styles()
        except Exception as exc:
            print(f'[WARN] BasicSettingsDialog refresh_theme_styles failed: {exc}')

    def prepare_for_show(self, force_reload=False):
        if self._settings_prepared and not force_reload:
            self._apply_styles()
            self.update()
            return
        self._load_settings()
        self._apply_styles()
        self._settings_prepared = True
        self.update()

    def _save_and_close(self):
        self._save_settings()
        
        mode_map = {0: 'dark', 1: 'light', 2: 'auto'}
        mode = mode_map.get(self.theme_mode_combo.currentIndex(), 'dark')
        window = self.parent()
        if window is not None and hasattr(window, 'apply_runtime_theme'):
            window.apply_runtime_theme(mode, self.FIXED_THEME_ACCENT)
        else:
            apply_theme(QApplication.instance(), mode, self.FIXED_THEME_ACCENT)
        if window and hasattr(window, 'refresh_language'):
            window.refresh_language()
        
        self.accept()

    def _save_settings(self):
        config = configparser.ConfigParser()
        if os.path.exists(CONFIG_FILE):
            try:
                config.read(CONFIG_FILE, encoding='utf-8')
            except Exception:
                pass

        if 'Settings' not in config:
            config['Settings'] = {}

        mode_map = {0: 'dark', 1: 'light', 2: 'auto'}
        current_mode = mode_map.get(self.theme_mode_combo.currentIndex(), 'dark')
        config['Settings']['theme_mode'] = current_mode
        config['Settings']['theme'] = current_mode
        config['Settings']['theme_accent'] = self.FIXED_THEME_ACCENT
        config['Settings']['language'] = 'zh_CN'
        config['Settings']['auto_cleanup'] = str(self.auto_cleanup_check.isChecked()).lower()
        interval_map = {0: 'daily', 1: 'weekly', 2: 'biweekly', 3: 'monthly'}
        config['Settings']['cleanup_interval'] = interval_map.get(self.cleanup_interval_combo.currentIndex(), 'monthly')
        config['Settings']['cleanup_days'] = str(self.cleanup_days_spin.value())
        config['Settings']['keep_favorites'] = str(self.keep_favorites_check.isChecked()).lower()
        config['Settings']['show_screenshot_diagnostics'] = str(self.show_screenshot_diagnostics.isChecked()).lower()
        if self._has_cloud_sync_widgets():
            config['Settings']['cloud_sync'] = str(self.cloud_sync_check.isChecked()).lower()

        try:
            with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
                config.write(f)
        except Exception as e:
            QMessageBox.warning(self, tr('error.generic', '保存失败'), str(e))

    def _manual_cleanup(self):
        from cleanup_scheduler import run_scheduled_cleanup
        days = self.cleanup_days_spin.value()
        keep_fav = self.keep_favorites_check.isChecked()
        
        # 获取当前用户名（如果parent是MainWindow
        username = None
        parent = self.parent()
        while parent:
            if hasattr(parent, 'username'):
                username = parent.username
                break
            parent = parent.parent()
        
        try:
            deleted = run_scheduled_cleanup(days_to_keep=days, keep_favorites=keep_fav, username=username)
            if deleted > 0:
                QMessageBox.information(
                    self,
                    tr('cleanup.title', '清理完成'),
                    tr('cleanup.records_deleted', '已删除 {count} 条过期记录').format(count=deleted)
                )
            else:
                QMessageBox.information(
                    self,
                    tr('cleanup.title', '清理完成'),
                    tr('cleanup.no_records', '没有找到需要清理的过期记录')
                )
        except Exception as e:
            QMessageBox.warning(self, tr('error.generic', '清理失败'), str(e))

    def _export_config_bundle(self):
        export_dir = os.path.join(os.path.dirname(__file__), 'backups')
        os.makedirs(export_dir, exist_ok=True)
        default_name = f'config-backup-{datetime.now().strftime("%Y%m%d-%H%M%S")}.json'
        path, _ = QFileDialog.getSaveFileName(
            self,
            tr('settings.export', '导出配置'),
            os.path.join(export_dir, default_name),
            'JSON (*.json)'
        )
        if not path:
            return

        config = configparser.ConfigParser()
        if os.path.exists(CONFIG_FILE):
            config.read(CONFIG_FILE, encoding='utf-8')

        bundle = {
            'version': '1.0',
            'exported_at': datetime.now().isoformat(),
            'settings': {k: dict(v) for k, v in config.items() if k != 'DEFAULT'}
        }

        try:
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(bundle, f, ensure_ascii=False, indent=2)
            QMessageBox.information(
                self,
                tr('message.export_complete', '导出完成'),
                tr('message.saved', '已保存到：{path}').format(path=path)
            )
        except Exception as e:
            QMessageBox.warning(self, tr('error.generic', '导出失败'), str(e))

    def _import_config_bundle(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            tr('settings.import', '导入配置'),
            os.path.join(os.path.dirname(__file__), 'backups'),
            'JSON (*.json)'
        )
        if not path:
            return

        reply = QMessageBox.question(
            self,
            tr('dialog.confirm', '确认导入'),
            tr('settings.import_confirm', '导入配置会覆盖当前设置，确定继续吗？'),
            QMessageBox.Yes | QMessageBox.No
        )
        if reply != QMessageBox.Yes:
            return

        try:
            with open(path, 'r', encoding='utf-8') as f:
                bundle = json.load(f)

            config = configparser.ConfigParser()
            for section, options in bundle.get('settings', {}).items():
                config[section] = options

            with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
                config.write(f)

            self._load_settings()
            QMessageBox.information(
                self,
                tr('message.import_complete', '导入完成'),
                tr('message.settings_restored', '配置已恢复，部分设置将在重启后生效')
            )
        except Exception as e:
            QMessageBox.warning(self, tr('error.generic', '导入失败'), str(e))

    def _run_health_check(self):
        results = []
        results.append(f"=== {tr('settings.health_check', '系统自检')} ===")
        results.append(f"时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

        if os.path.exists(DB_PATH):
            size_mb = os.path.getsize(DB_PATH) / (1024 * 1024)
            results.append(f"[OK] 数据库存在 ({size_mb:.2f} MB)")
            try:
                with sqlite3.connect(DB_PATH) as conn:
                    cursor = conn.cursor()
                    cursor.execute("SELECT COUNT(*) FROM detection_history")
                    count = cursor.fetchone()[0]
                    results.append(f"[OK] 检测历史记录数: {count}")
            except Exception as e:
                results.append(f"[ERROR] 数据库访问失败: {e}")
        else:
            results.append("[ERROR] 数据库文件不存在")

        if os.path.exists(CONFIG_FILE):
            results.append("[OK] 配置文件存在")
        else:
            results.append("[WARN] 配置文件不存在，将使用默认配置")

        cache_dir = os.path.join(os.path.dirname(__file__), 'cache')
        if os.path.exists(cache_dir):
            cache_size = sum(
                os.path.getsize(os.path.join(cache_dir, f))
                for f in os.listdir(cache_dir)
                if os.path.isfile(os.path.join(cache_dir, f))
            ) / (1024 * 1024)
            results.append(f"[OK] 缓存目录存在 ({cache_size:.2f} MB)")
        else:
            results.append("[OK] 缓存目录未创建")

        ext_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'browser_extension', 'phishing_detector_extension')
        if os.path.isdir(ext_dir):
            results.append(f"[OK] 浏览器扩展目录存在")
            manifest = os.path.join(ext_dir, 'manifest.json')
            if os.path.exists(manifest):
                results.append("[OK] 扩展清单文件正常")
            else:
                results.append("[WARN] 扩展清单文件缺失")
        else:
            results.append("[WARN] 浏览器扩展目录不存在")

        dlg = QMessageBox(self)
        dlg.setWindowTitle(tr('settings.health_check', '系统健康检查'))
        dlg.setText('\n'.join(results))
        dlg.setIcon(QMessageBox.Information)
        dlg.setStyleSheet(
            'QMessageBox{background:rgba(6,19,36,248);color:#eef8ff;}'
            'QMessageBox QLabel{color:#eef8ff;font-size:13px;line-height:1.6;}'
            'QPushButton{background:rgba(12,48,90,245);color:#fff;border-radius:10px;'
            'padding:8px 32px;font-weight:700;font-size:13px;border:none;min-width:80px;}'
            'QPushButton:hover{background:rgba(18,68,125,245);}'
        )
        dlg.exec_()

    def _export_operation_bundle(self):
        export_dir = os.path.join(os.path.dirname(__file__), 'reports')
        os.makedirs(export_dir, exist_ok=True)
        default_name = f'diagnostic-bundle-{datetime.now().strftime("%Y%m%d-%H%M%S")}.txt'
        path, _ = QFileDialog.getSaveFileName(
            self,
            tr('settings.export_diagnostics', '导出诊断'),
            os.path.join(export_dir, default_name),
            '文本文件 (*.txt)'
        )
        if not path:
            return

        lines = [
            f"=== {tr('settings.diagnostic_bundle', '诊断')} ===",
            f"导出时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"系统: {sys.platform}",
            f"Python: {sys.version}",
            "",
            "=== 配置 ===",
        ]

        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                lines.append(f.read())
        else:
            lines.append("配置文件不存")

        lines.extend(["", "=== 数据库状==="])
        if os.path.exists(DB_PATH):
            size_mb = os.path.getsize(DB_PATH) / (1024 * 1024)
            lines.append(f"大小: {size_mb:.2f} MB")
            try:
                with sqlite3.connect(DB_PATH) as conn:
                    cursor = conn.cursor()
                    cursor.execute("SELECT COUNT(*) FROM detection_history")
                    lines.append(f"检测记 {cursor.fetchone()[0]}")
            except Exception as e:
                lines.append(f"访问错误: {e}")
        else:
            lines.append("数据库不存在")

        try:
            with open(path, 'w', encoding='utf-8') as f:
                f.write('\n'.join(lines))
            QMessageBox.information(
                self,
                tr('message.export_complete', '导出完成'),
                tr('message.saved', '已保存到：{path}').format(path=path)
            )
        except Exception as e:
            QMessageBox.warning(self, tr('error.generic', '导出失败'), str(e))

    def _export_audit_log(self):
        from auth_utils import export_audit_logs
        report_dir = os.path.join(os.path.dirname(__file__), 'reports')
        os.makedirs(report_dir, exist_ok=True)
        default_name = f'audit-log-{datetime.now().strftime("%Y%m%d-%H%M%S")}.txt'
        path, _ = QFileDialog.getSaveFileName(
            self,
            tr('settings.export_audit', '导出审计日志'),
            os.path.join(report_dir, default_name),
            '文本文件 (*.txt)'
        )
        if not path:
            return

        try:
            export_audit_logs(path)
            QMessageBox.information(
                self,
                tr('message.export_complete', '导出完成'),
                tr('message.saved', '已保存到：{path}').format(path=path)
            )
        except Exception as e:
            QMessageBox.warning(self, tr('error.generic', '导出失败'), str(e))

    def _backup_database(self):
        backup_dir = os.path.join(os.path.dirname(__file__), 'backups')
        os.makedirs(backup_dir, exist_ok=True)
        default_name = f'phishing-backup-{datetime.now().strftime("%Y%m%d-%H%M%S")}.db'
        path, _ = QFileDialog.getSaveFileName(
            self,
            tr('settings.backup_db', '备份数据'),
            os.path.join(backup_dir, default_name),
            'SQLite数据(*.db)'
        )
        if not path:
            return

        try:
            shutil.copy2(DB_PATH, path)
            QMessageBox.information(
                self,
                tr('message.saved', '备份完成'),
                tr('message.saved', '已保存到：{path}').format(path=path)
            )
        except Exception as e:
            QMessageBox.warning(self, tr('error.generic', '备份失败'), str(e))

    def _append_cloud_recent_entry(self, title: str, detail: str, level: str = 'info'):
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        prefix_map = {
            'info': '信息',
            'success': '成功',
            'warning': '警告',
            'error': '失败',
        }
        self._cloud_recent_entries.appendleft({
            'time': timestamp,
            'prefix': prefix_map.get(level, '信息'),
            'title': title,
            'detail': detail,
        })
        self._refresh_cloud_recent_text()

    def _refresh_cloud_recent_text(self):
        if not self._has_cloud_sync_widgets() or not hasattr(self, 'cloud_recent_text'):
            return
        if not self._cloud_recent_entries:
            summary = self._cloud_last_summary or {}
            if summary:
                raw_time = summary.get('time')
                display_time = '未知时间'
                if raw_time:
                    try:
                        display_time = datetime.fromisoformat(raw_time).strftime('%Y-%m-%d %H:%M:%S')
                    except Exception:
                        display_time = str(raw_time)

                action_label = summary.get('action_label') or '最近云端操'
                success_steps = summary.get('success_steps', 0)
                total_steps = summary.get('total_steps', 0)
                item_count = summary.get('item_count', 0)
                user_email = summary.get('user_email') or '未知账号'
                database_id = summary.get('database_id') or '(default)'
                self.cloud_recent_text.setPlainText(
                    '\n'.join([
                        f'[{display_time}] 最近一次记- {action_label}',
                        f'  账号：{user_email}',
                        f'  结果：{success_steps}/{total_steps} 成功，累{item_count} 条，数据库：{database_id}',
                        f'  {self._cloud_extension_summary_text(summary)}',
                    ])
                )
            else:
                self.cloud_recent_text.setPlainText('暂时还没有云同步记录')
            return
        rows = []
        for item in self._cloud_recent_entries:
            rows.append(f"[{item['time']}] {item['prefix']} - {item['title']}")
            if item['detail']:
                rows.append(f"  {item['detail']}")
            rows.append('')
        self.cloud_recent_text.setPlainText('\n'.join(rows).strip())

    def _current_session_identity(self):
        window = self.parent()
        username = str(getattr(window, 'username', '') or '').strip()
        role = str(getattr(window, 'role', 'user') or 'user').strip() or 'user'
        return username, role

    def _cloud_extension_summary_text(self, summary: dict):
        details = dict(summary.get('details') or {})
        extension_result = dict(details.get('browser_extension') or {})
        if not extension_result:
            for key, value in details.items():
                key_text = str(key or '').strip().lower()
                if key_text == 'browser_extension' or ('浏览' in str(key) and '扩展' in str(key)):
                    extension_result = dict(value or {})
                    break
        if not extension_result:
            return '浏览器扩展：本次未包'
        if extension_result.get('success'):
            action = str(summary.get('action') or '').strip().lower()
            return '浏览器扩展：已恢复成功' if action == 'restore' else '浏览器扩展：已同步成功'
        message = str(extension_result.get('message') or '').strip()
        return f'浏览器扩展：同步失败{f"（{message}）" if message else ""}'

    def _cloud_extension_value_text(self, summary: dict):
        text = self._cloud_extension_summary_text(summary)
        return text.split('：', 1)[-1].strip() if '：' in text else text

    def _update_cloud_summary_cards(self, status: dict):
        if not self._has_cloud_sync_widgets():
            return
        summary = status.get('last_operation_summary') or {}
        self._cloud_last_summary = dict(summary) if summary else {}
        raw_time = summary.get('time')
        display_time = '未执'
        if raw_time:
            try:
                display_time = datetime.fromisoformat(raw_time).strftime('%Y-%m-%d %H:%M:%S')
            except Exception:
                display_time = str(raw_time)

        action_label = summary.get('action_label') or '最近操作：未执'
        if summary:
            success_steps = summary.get('success_steps', 0)
            total_steps = summary.get('total_steps', 0)
            item_count = summary.get('item_count', 0)
            user_email = summary.get('user_email') or '未知账号'
            database_id = summary.get('database_id') or status.get('firestore_database_id') or '(default)'
            self.cloud_last_time_value.setText(display_time)
            self.cloud_last_user_value.setText(user_email)
            self.cloud_last_count_value.setText(f'{item_count} ')
            self.cloud_extension_value.setText(self._cloud_extension_value_text(summary))
            self.cloud_last_action_value.setText(
                f'最近操作：{action_label}（{success_steps}/{total_steps} 成功），数据库：{database_id}；{self._cloud_extension_summary_text(summary)}'
            )
        else:
            self.cloud_last_time_value.setText(display_time)
            self.cloud_last_user_value.setText('未执')
            self.cloud_last_count_value.setText('0 ')
            self.cloud_extension_value.setText('本次未包')
            self.cloud_last_action_value.setText('最近操作：未执')
        self._refresh_cloud_recent_text()

    def _set_cloud_operation_state(self, running: bool, message: str = '', progress: int = 0):
        if not self._has_cloud_sync_widgets():
            return
        self._cloud_operation_running = running
        self.cloud_progress_bar.setVisible(running)
        self.cloud_progress_bar.setValue(max(0, min(100, int(progress))))
        if message:
            self.cloud_progress_label.setText(message)
        elif running:
            self.cloud_progress_label.setText('正在执行云同步操..')
        else:
            self.cloud_progress_label.setText('等待执行云同步操作')

        for button in (
            self.cloud_login_btn,
            self.cloud_register_btn,
            self.cloud_sync_now_btn,
            self.cloud_restore_btn,
        ):
            button.setEnabled(False if running else button.isEnabled())

        QApplication.processEvents()

    def _run_cloud_steps(self, action_title: str, steps, success_title: str, failure_title: str):
        if not self._has_cloud_sync_widgets():
            return {'success': False, 'message': 'cloud_sync_hidden', 'details': {}}
        if self._cloud_operation_running:
            QMessageBox.warning(self, '请稍候', '当前已有云同步任务正在执行，请等待它完成后再试')
            return

        total = max(1, len(steps))
        details = {}
        self._set_cloud_operation_state(True, f'{action_title}准备..', 0)
        try:
            for index, (step_name, step_callable) in enumerate(steps, start=1):
                self.cloud_progress_label.setText(f'{action_title}：正在处理“{step_name}”（{index}/{total}..')
                self.cloud_progress_bar.setValue(int((index - 1) * 100 / total))
                QApplication.processEvents()

                result = step_callable()
                details[step_name] = result
                message = result.get('message', '')
                level = 'success' if result.get('success') else 'error'
                self._append_cloud_recent_entry(f'{action_title} - {step_name}', message, level=level)
                if not result.get('success'):
                    self.cloud_progress_bar.setValue(int(index * 100 / total))
                    self.cloud_progress_label.setText(f'{action_title}失败：{message}')
                    QMessageBox.warning(self, failure_title, f'{action_title}失败，停在“{step_name}”。\n\n{message}')
                    return {'success': False, 'message': message, 'details': details}

            self.cloud_progress_bar.setValue(100)
            success_message = f'{action_title}完成，共执行 {total} 项'
            self.cloud_progress_label.setText(success_message)
            self._append_cloud_recent_entry(action_title, success_message, level='success')
            QMessageBox.information(self, success_title, success_message)
            return {'success': True, 'message': success_message, 'details': details}
        finally:
            self._cloud_operation_running = False
            self.cloud_progress_bar.setVisible(False)
            self._update_cloud_status()
            QApplication.processEvents()

    def _update_cloud_status(self):
        """更新云同步状态显示"""
        if not self._has_cloud_sync_widgets():
            return
        try:
            from cloud_sync import get_cloud_sync_manager
            manager = get_cloud_sync_manager()
            status = manager.get_sync_status()
            self._update_cloud_summary_cards(status)

            if not status['firebase_available']:
                self.cloud_status_label.setText('Firebase 依赖未安装，当前无法使用云同步')
                self.cloud_login_btn.setEnabled(False)
                self.cloud_register_btn.setEnabled(False)
                self.cloud_sync_now_btn.setEnabled(False)
                self.cloud_restore_btn.setEnabled(False)
                return

            if not status['firebase_configured']:
                self.cloud_status_label.setText('未找到 Firebase 服务账号私钥，请先配置 service_account_path')
                self.cloud_login_btn.setEnabled(False)
                self.cloud_register_btn.setEnabled(False)
                self.cloud_sync_now_btn.setEnabled(False)
                self.cloud_restore_btn.setEnabled(False)
                return

            try:
                if manager.initialize():
                    manager._check_firestore_ready()
                    status = manager.get_sync_status()
                    self._update_cloud_summary_cards(status)
            except Exception:
                pass

            if status.get('authenticated'):
                email = status.get('user_email') or ''
                mode_label = '邮箱密码登录' if status.get('web_api_key_configured') else '服务账号模式'
                database_id = status.get('firestore_database_id') or '(default)'
                cloud_store_ready = status.get('cloud_store_ready')
                if cloud_store_ready is False:
                    self.cloud_status_label.setText(
                        f'已登录云端账号：{email}（{mode_label}），'
                        f'当前数据库：{database_id}，但云端存储暂不可用。{status.get("cloud_store_message") or ""}'
                    )
                    self.cloud_login_btn.setEnabled(False)
                    self.cloud_register_btn.setEnabled(False)
                    self.cloud_sync_now_btn.setEnabled(False)
                    self.cloud_restore_btn.setEnabled(False)
                    return
                self.cloud_status_label.setText(
                    f'已登录云端账号：{email}（{mode_label}），'
                    f'当前数据库：{database_id}，云端存储可用'
                )
                self.cloud_login_btn.setEnabled(False)
                self.cloud_register_btn.setEnabled(False)
                self.cloud_sync_now_btn.setEnabled(True)
                self.cloud_restore_btn.setEnabled(True)
                return

            if not status.get('web_api_key_configured'):
                self.cloud_status_label.setText(
                    '已识别 Firebase 私钥，但还没有配置 Web API Key。'
                    '当前只能做后台云同步初始化，不能校验邮箱密码登录'
                )
                self.cloud_login_btn.setEnabled(False)
                self.cloud_register_btn.setEnabled(False)
                self.cloud_sync_now_btn.setEnabled(False)
                self.cloud_restore_btn.setEnabled(False)
                return

            database_id = status.get('firestore_database_id') or '(default)'
            self.cloud_status_label.setText(
                f'云同步已就绪，可以注册或登录云端账号。当前数据库：{database_id}'
            )
            self.cloud_login_btn.setEnabled(True)
            self.cloud_register_btn.setEnabled(True)
            self.cloud_sync_now_btn.setEnabled(False)
            self.cloud_restore_btn.setEnabled(False)
        except ImportError:
            self.cloud_status_label.setText('云同步模块不可用')
            self.cloud_login_btn.setEnabled(False)
            self.cloud_register_btn.setEnabled(False)
            self.cloud_sync_now_btn.setEnabled(False)
            self.cloud_restore_btn.setEnabled(False)

    def _cloud_login(self):
        """云同步登录"""
        if not self._has_cloud_sync_widgets():
            return
        email, ok = QInputDialog.getText(self, '云端登录', '请输入邮箱：')
        if not ok or not email:
            return

        password, ok = QInputDialog.getText(
            self,
            '云端登录',
            '请输入密码：',
            QLineEdit.Password
        )
        if not ok or not password:
            return

        try:
            from cloud_sync import get_cloud_sync_manager
            manager = get_cloud_sync_manager()

            if not manager.initialize():
                QMessageBox.warning(self, '初始化失败', 'Firebase 初始化失败，请先检查私钥路径、网络和项目配置')
                return

            result = manager.sign_in(email, password)
            if result['success']:
                self._append_cloud_recent_entry('云端登录', result['message'], level='success')
                QMessageBox.information(self, '登录成功', result['message'])
                self._update_cloud_status()
            else:
                self._append_cloud_recent_entry('云端登录', result['message'], level='error')
                QMessageBox.warning(self, '登录失败', result['message'])
        except ImportError:
            QMessageBox.warning(self, '错误', '云同步模块不可用')

    def _cloud_register(self):
        """云同步注册"""
        if not self._has_cloud_sync_widgets():
            return
        email, ok = QInputDialog.getText(self, '云端注册', '请输入邮箱：')
        if not ok or not email:
            return

        password, ok = QInputDialog.getText(
            self,
            '云端注册',
            '请输入密码：',
            QLineEdit.Password
        )
        if not ok or not password:
            return

        try:
            from cloud_sync import get_cloud_sync_manager
            manager = get_cloud_sync_manager()

            if not manager.initialize():
                QMessageBox.warning(self, '初始化失败', 'Firebase 初始化失败，请先检查私钥路径、网络和项目配置')
                return

            result = manager.register_user(email, password)
            if result['success']:
                self._append_cloud_recent_entry('云端注册', result['message'], level='success')
                QMessageBox.information(self, '注册成功', result['message'])
                self._update_cloud_status()
            else:
                self._append_cloud_recent_entry('云端注册', result['message'], level='error')
                QMessageBox.warning(self, '注册失败', result['message'])
        except ImportError:
            QMessageBox.warning(self, '错误', '云同步模块不可用')

    def _cloud_sync_now(self):
        """立即同步到云端"""
        if not self._has_cloud_sync_widgets():
            return
        try:
            from cloud_sync import get_cloud_sync_manager
            manager = get_cloud_sync_manager()
            username, role = self._current_session_identity()

            if not manager.is_authenticated:
                QMessageBox.warning(self, '未登录', '请先登录云端账号，再执行同步')
                return

            steps = [
                ('检测历史', lambda: manager.upload_detection_history()),
                ('设置', lambda: manager.upload_settings()),
                ('用户白名单', lambda: manager.upload_whitelist()),
            ]
            if username:
                steps.append(('浏览器扩展', lambda: manager.upload_browser_extension_state(username, role)))

            result = self._run_cloud_steps(
                '云端同步',
                steps,
                '同步完成',
                '同步失败',
            )
            if result and result.get('details'):
                try:
                    manager._record_operation_summary('sync', result['details'])
                except Exception:
                    pass
                self._update_cloud_status()
        except ImportError:
            QMessageBox.warning(self, '错误', '云同步模块不可用')

    def _cloud_restore(self):
        """从云端恢复数据"""
        if not self._has_cloud_sync_widgets():
            return
        reply = QMessageBox.question(
            self,
            '恢复数据',
            '从云端恢复数据会覆盖本地对应内容，确定继续吗',
            QMessageBox.Yes | QMessageBox.No
        )
        if reply != QMessageBox.Yes:
            return

        try:
            from cloud_sync import get_cloud_sync_manager
            manager = get_cloud_sync_manager()
            username, role = self._current_session_identity()

            if not manager.is_authenticated:
                QMessageBox.warning(self, '未登录', '请先登录云端账号，再执行恢复')
                return

            steps = [
                ('检测历史', lambda: manager.download_detection_history()),
                ('设置', lambda: manager.download_settings()),
                ('用户白名单', lambda: manager.download_whitelist()),
            ]
            if username:
                steps.append(('浏览器扩展', lambda: manager.download_browser_extension_state(username, role)))

            result = self._run_cloud_steps(
                '云端恢复',
                steps,
                '恢复完成',
                '恢复失败',
            )
            if result and result.get('details'):
                try:
                    manager._record_operation_summary('restore', result['details'])
                except Exception:
                    pass
                self._update_cloud_status()
        except ImportError:
            QMessageBox.warning(self, '错误', '云同步模块不可用')
