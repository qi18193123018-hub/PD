"""
后台管理页面。

包含训练管理、Key 管理、用户管理、API 密钥和操作审计等功能。
"""

import os
import threading

from qt_compat import QLabel, QTabWidget, QTimer, Qt, QVBoxLayout, QWidget

from i18n import tr, translate_widget_tree
from theme import apply_glass_shadow, normalize_stylesheet, theme_palette
from visual_effects import polish_glass_page


class AdminPage(QWidget):
    _TAB_NAMES = ('training', 'key_management', 'user_management', 'api_keys', 'system_tools', 'audit', 'feedback')
    _LOAD_RETRY_LIMIT = 8

    def __init__(self, username, role, parent=None):
        super().__init__(parent)
        self.username = username
        self.role = role
        self.main_window = parent

        self.training_console = None
        self.user_console = None
        self.config_console = None
        self.api_console = None
        self.audit_console = None
        self.system_tools_console = None
        self.feedback_console = None

        self._user_load_retry_count = 0
        self._api_load_retry_count = 0
        self._tab_init_flags = {name: False for name in self._TAB_NAMES}

        self._build_ui()
        polish_glass_page(self)
        self.refresh_theme_styles()
        QTimer.singleShot(100, self._lazy_init_first_tab)

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(12)

        role_text = '超级管理员' if self.role == 'super_admin' else '管理员'
        self.summary_label = QLabel(
            f'当前身份：{role_text}\n'
            '这里集中放置训练、主动学习、浏览器扩展 Key、用户管理、API 密钥和操作审计，'
            '便于后续维护与巡检。'
        )
        self.summary_label.setWordWrap(True)
        self.summary_label.setStyleSheet(
            'color:#a9d9f7;font-size:13px;line-height:1.6;'
            'background:rgba(8, 22, 43, 188);border:1px solid rgba(66, 195, 255, 58);'
            'border-radius:18px;padding:14px 16px;'
        )
        layout.addWidget(self.summary_label)

        self.tabs = QTabWidget()
        self.tabs.currentChanged.connect(self._on_tab_changed)
        layout.addWidget(self.tabs, 1)

        self.tabs.addTab(self._create_placeholder_widget('正在加载训练模块...'), '训练与主动学习')
        self.tabs.addTab(self._create_placeholder_widget('正在加载 Key 管理...'), 'Key管理')
        self.tabs.addTab(self._create_placeholder_widget('正在加载用户管理...'), '用户管理')
        if self.role == 'super_admin':
            self.tabs.addTab(self._create_placeholder_widget('正在加载 API 密钥...'), 'API密钥')
            self.tabs.addTab(self._create_placeholder_widget('正在加载系统工具...'), '系统工具')
        self.tabs.addTab(self._create_placeholder_widget('正在加载操作审计...'), '操作审计')
        self.tabs.addTab(self._create_placeholder_widget('正在加载反馈管理...'), '反馈处理')

        apply_glass_shadow(self.tabs, blur_radius=24, alpha=34, y_offset=6)

    def _create_placeholder_widget(self, text):
        placeholder = QWidget()
        layout = QVBoxLayout(placeholder)
        layout.setAlignment(Qt.AlignCenter)
        label = QLabel(text)
        label.setAlignment(Qt.AlignCenter)
        label.setStyleSheet(
            'color:#6a9cc8;font-size:16px;font-weight:600;background:transparent;'
        )
        layout.addWidget(label)
        return placeholder

    def _lazy_init_first_tab(self):
        self._ensure_tab_initialized(0)
        QTimer.singleShot(200, lambda: self._ensure_tab_initialized(1))

    def _on_tab_changed(self, index):
        if 0 <= index < len(self._TAB_NAMES):
            tab_name = self._TAB_NAMES[index]
            if not self._tab_init_flags.get(tab_name, False):
                QTimer.singleShot(30, lambda idx=index: self._ensure_tab_initialized(idx))

    def _ensure_tab_initialized(self, index):
        if index < 0 or index >= self.tabs.count():
            return

        try:
            tab_name = self._TAB_NAMES[index]
        except IndexError:
            return
        if self._tab_init_flags.get(tab_name, False):
            return

        if tab_name == 'api_keys' and self.role != 'super_admin':
            return

        self._tab_init_flags[tab_name] = True
        try:
            if tab_name == 'training':
                self._init_training_tab()
            elif tab_name == 'key_management':
                self._init_key_management_tab()
            elif tab_name == 'user_management':
                self._init_user_management_tab()
            elif tab_name == 'api_keys':
                self._init_api_keys_tab()
            elif tab_name == 'system_tools':
                self._init_system_tools_tab()
            elif tab_name == 'audit':
                self._init_audit_tab()
            elif tab_name == 'feedback':
                self._init_feedback_tab()
        except Exception as exc:
            print(f'[ERROR] AdminPage init tab {index} ({tab_name}) failed: {exc}')
            import traceback
            traceback.print_exc()
            self._replace_tab(index, self._create_placeholder_widget(f'加载失败: {str(exc)[:60]}'))
            return

        from i18n import get_locale, translate_widget_tree
        current_widget = self.tabs.widget(index)
        refresh = getattr(current_widget, 'refresh_language', None)
        if callable(refresh):
            try:
                refresh()
            except Exception:
                pass
        if get_locale() != 'zh_CN' and current_widget is not None:
            QTimer.singleShot(0, lambda widget=current_widget: translate_widget_tree(widget))

    def _init_training_tab(self):
        from intelligence_page import IntelligencePage

        self.training_console = IntelligencePage(
            self.username,
            self.role,
            self,
            visible_sections=('training', 'queue'),
            default_section='training',
        )
        self._replace_tab(0, self.training_console)

    def _init_key_management_tab(self):
        from config_page import ConfigPage

        self.config_console = ConfigPage(
            self.role,
            self,
            include_user_management_tab=False,
            include_api_tab=False,
            extension_only_mode=True,
        )
        self.config_console.main_window = self.main_window
        self._restrict_console_to_tab(self.config_console, '检测设置')
        self._ensure_console_lazy_page(self.config_console, 'settings')
        self._replace_tab(1, self.config_console)

    def _init_user_management_tab(self):
        from config_page import ConfigPage

        self.user_console = ConfigPage(
            self.role,
            self,
            include_user_management_tab=True,
            include_api_tab=False,
        )
        self.user_console.main_window = self.main_window
        self._restrict_console_to_tab(self.user_console, '用户管理')
        self._ensure_console_lazy_page(self.user_console, 'user')
        self._replace_tab(2, self.user_console)
        self._user_load_retry_count = 0
        QTimer.singleShot(180, self._async_load_users)

    def _init_api_keys_tab(self):
        from config_page import ConfigPage

        self.api_console = ConfigPage(
            self.role,
            self,
            include_user_management_tab=False,
            include_api_tab=True,
        )
        self.api_console.main_window = self.main_window
        self._restrict_console_to_tab(self.api_console, 'API密钥')
        self._ensure_console_lazy_page(self.api_console, 'api')
        self._replace_tab(3, self.api_console)
        self._api_load_retry_count = 0
        QTimer.singleShot(180, self._async_load_api_keys)

    def _init_system_tools_tab(self):
        from system_settings import BasicSettingsDialog
        from qt_compat import QVBoxLayout, QLabel, QWidget, QPushButton, QGroupBox, QHBoxLayout
        from theme import theme_palette
        
        tokens = theme_palette()
        text_main = tokens.get('text_main', '#eef8ff')
        text_muted = tokens.get('text_muted', '#9fd7ff')
        accent = tokens.get('accent', '#28c9ff')
        panel_bg = tokens.get('panel_bg', 'rgba(6, 19, 36, 0.92)')
        surface = tokens.get('surface', 'rgba(8, 28, 53, 0.92)')
        
        btn_style = (
            f'QPushButton{{'
            f'background:{surface};color:{text_main};border:1px solid rgba(90,208,255,0.3);'
            f'border-radius:10px;padding:8px 18px;font-size:13px;font-weight:600;'
            f'}}'
            f'QPushButton:hover{{background:rgba(40,201,255,0.15);border-color:{accent};}}'
            f'QPushButton:pressed{{background:rgba(40,201,255,0.25);}}'
            f'QPushButton:disabled{{color:#4a6a82;background:rgba(8,20,38,0.5);}}'
        )
        group_style = (
            f'QGroupBox{{'
            f'color:{text_main};font-size:14px;font-weight:700;border:1px solid rgba(90,208,255,0.22);'
            f'border-radius:14px;margin-top:12px;padding-top:24px;'
            f'background:{surface};'
            f'}}'
            f'QGroupBox::title{{subcontrol-origin;margin:4px 16px;padding:0 8px;color:{accent};}}'
        )
        
        tools_widget = QWidget()
        tools_widget.setStyleSheet(f'background:transparent;')
        layout = QVBoxLayout(tools_widget)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)
        
        title = QLabel('系统工具')
        title.setStyleSheet(f'color:{text_main};font-size:17px;font-weight:800;')
        layout.addWidget(title)
        
        desc = QLabel('支持配置导入导出、系统健康检查、审计日志导出等。')
        desc.setStyleSheet(f'color:{text_muted};font-size:13px;')
        desc.setWordWrap(True)
        layout.addWidget(desc)
        
        tools_group = QGroupBox('常用工具')
        tools_group.setStyleSheet(group_style)
        tools_layout = QVBoxLayout(tools_group)
        tools_layout.setSpacing(10)
        
        def _make_btn(text, handler=None):
            btn = QPushButton(text)
            btn.setStyleSheet(btn_style)
            btn.setMinimumHeight(36)
            if handler:
                btn.clicked.connect(handler)
            return btn
        
        import shutil
        import sqlite3
        from datetime import datetime
        
        db_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
        
        def on_backup_db():
            try:
                ts = datetime.now().strftime('%Y%m%d_%H%M%S')
                dest = os.path.join(os.path.dirname(db_path), f'phishing_backup_{ts}.db')
                shutil.copy2(db_path, dest)
                from qt_compat import QMessageBox
                QMessageBox.information(tools_widget, '备份成功', f'数据库已备份到:\n{dest}')
            except Exception as e:
                from qt_compat import QMessageBox
                QMessageBox.warning(tools_widget, '备份失败', str(e))
        
        def on_restore_db():
            from qt_compat import QMessageBox, QFileDialog
            path, _ = QFileDialog.getOpenFileName(tools_widget, '选择数据库备份文件', '', 'SQLite (*.db);;All Files (*)')
            if path:
                reply = QMessageBox.question(tools_widget, '确认恢复',
                    f'确定用以下文件替换当前数据库?\n{path}\n\n警告: 此操作不可撤销!',
                    QMessageBox.Yes | QMessageBox.No)
                if reply == QMessageBox.Yes:
                    try:
                        shutil.copy2(path, db_path)
                        QMessageBox.information(tools_widget, '恢复成功', '数据库已恢复，请重启应用。')
                    except Exception as e:
                        QMessageBox.warning(tools_widget, '恢复失败', str(e))
        
        def on_export_config():
            from qt_compat import QMessageBox, QFileDialog
            config_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'config.ini')
            dest, _ = QFileDialog.getSaveFileName(tools_widget, '导出配置文件', 'config_export.ini', 'INI (*.ini);;All Files (*)')
            if dest:
                try:
                    shutil.copy2(config_path, dest) if os.path.exists(config_path) else open(dest, 'w').close()
                    QMessageBox.information(tools_widget, '导出成功', f'配置已导出到:\n{dest}')
                except Exception as e:
                    QMessageBox.warning(tools_widget, '导出失败', str(e))
        
        def on_import_config():
            from qt_compat import QMessageBox, QFileDialog
            path, _ = QFileDialog.getOpenFileName(tools_widget, '选择配置文件', '', 'INI (*.ini);;All Files (*)')
            if path:
                config_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'config.ini')
                try:
                    shutil.copy2(path, config_path)
                    QMessageBox.information(tools_widget, '导入成功', '配置已导入，请重启应用生效。')
                except Exception as e:
                    QMessageBox.warning(tools_widget, '导入失败', str(e))
        
        def on_health_check():
            from qt_compat import QMessageBox
            checks = []
            checks.append(('数据库文件', os.path.exists(db_path), db_path))
            checks.append(('配置文件', os.path.exists(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'config.ini')), 'config.ini'))
            ext_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'browser_extension', 'phishing_detector_extension')
            checks.append(('浏览器扩展目录', os.path.isdir(ext_dir), ext_dir))
            manifest = os.path.join(ext_dir, 'manifest.json') if os.path.isdir(ext_dir) else ''
            checks.append(('扩展清单文件', bool(manifest and os.path.exists(manifest)), manifest or 'N/A'))
            
            lines = []
            all_ok = True
            for name, ok, detail in checks:
                status = 'OK' if ok else '缺失'
                if not ok:
                    all_ok = False
                lines.append(f'  [{status}] {name}: {detail}')
            
            msg = '系统健康检查结果:\n\n' + '\n'.join(lines)
            icon = QMessageBox.Information if all_ok else QMessageBox.Warning
            dlg = QMessageBox(tools_widget, '健康检查', msg, icon)
            dlg.setStyleSheet(
                'QMessageBox{background:rgba(6,19,36,248);color:#eef8ff;}'
                'QMessageBox QLabel{color:#eef8ff;font-size:13px;line-height:1.6;}'
                'QPushButton{background:rgba(12,48,90,245);color:#fff;border-radius:10px;'
                'padding:8px 24px;font-weight:700;font-size:13px;border:none;}'
                'QPushButton:hover{background:rgba(18,68,125,245);}'
            )
            dlg.exec_()
        
        def on_diagnostics():
            from qt_compat import QMessageBox, QFileDialog
            import zipfile
            
            ts = datetime.now().strftime('%Y%m%d_%H%M%S')
            base = os.path.dirname(os.path.dirname(__file__))
            default_name = f'diagnostics_{ts}.zip'
            dest, _ = QFileDialog.getSaveFileName(tools_widget, '保存诊断包', default_name, 'ZIP (*.zip);;All Files (*)')
            if not dest:
                return
            try:
                with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as zf:
                    for root, dirs, files in os.walk(base):
                        for fn in files:
                            fp = os.path.join(root, fn)
                            arcname = os.path.relpath(fp, base)
                            if any(skip in arcname.lower() for skip in ('.pyc', '__pycache__', '.git/', 'node_modules/', '.env')):
                                continue
                            if os.path.getsize(fp) < 50 * 1024 * 1024:
                                zf.write(fp, arcname)
                QMessageBox.information(tools_widget, '诊断包已生成', f'诊断包已保存到:\n{dest}')
            except Exception as e:
                QMessageBox.warning(tools_widget, '生成失败', str(e))
        
        btn_row1 = QHBoxLayout()
        backup_btn = _make_btn('备份数据库', on_backup_db)
        restore_btn = _make_btn('恢复数据库', on_restore_db)
        btn_row1.addWidget(backup_btn)
        btn_row1.addWidget(restore_btn)
        tools_layout.addLayout(btn_row1)
        
        btn_row2 = QHBoxLayout()
        export_config_btn = _make_btn('导出配置', on_export_config)
        import_config_btn = _make_btn('导入配置', on_import_config)
        btn_row2.addWidget(export_config_btn)
        btn_row2.addWidget(import_config_btn)
        tools_layout.addLayout(btn_row2)
        
        btn_row3 = QHBoxLayout()
        health_btn = _make_btn('系统健康检查', on_health_check)
        diagnostics_btn = _make_btn('导出诊断包', on_diagnostics)
        btn_row3.addWidget(health_btn)
        btn_row3.addWidget(diagnostics_btn)
        tools_layout.addLayout(btn_row3)
        
        layout.addWidget(tools_group)
        layout.addStretch()
        
        self.system_tools_console = tools_widget
        self._replace_tab(4, self.system_tools_console)

    def _init_audit_tab(self):
        from audit_page import AuditPage

        self.audit_console = AuditPage(self.username, self.role, self)
        self._replace_tab(5, self.audit_console)

    def _init_feedback_tab(self):
        from feedback_system import FeedbackManagementPage

        self.feedback_console = FeedbackManagementPage(
            username=self.username,
            role=self.role,
            parent=self
        )
        self._replace_tab(6, self.feedback_console)

    def _replace_tab(self, index, widget):
        if index < 0 or index >= self.tabs.count():
            return
        current_widget = self.tabs.widget(index)
        tab_text = self.tabs.tabText(index)
        icon = self.tabs.tabIcon(index)
        tool_tip = self.tabs.tabToolTip(index)

        self.tabs.removeTab(index)
        new_index = self.tabs.insertTab(index, widget, tab_text)
        if not icon.isNull():
            self.tabs.setTabIcon(new_index, icon)
        if tool_tip:
            self.tabs.setTabToolTip(new_index, tool_tip)
        self.tabs.setCurrentIndex(new_index)

        if current_widget is not None:
            current_widget.deleteLater()

    def _async_load_users(self):
        try:
            if self.user_console and hasattr(self.user_console, 'load_users'):
                self._ensure_console_lazy_page(self.user_console, 'user')
                QTimer.singleShot(80, self._do_load_users)
        except Exception as exc:
            print(f'[WARN] async load users failed: {exc}')

    def _do_load_users(self):
        try:
            if not (self.user_console and hasattr(self.user_console, 'load_users')):
                print('[WARN] AdminPage: user_console 或 load_users 方法不存在。')
                return

            self._ensure_console_lazy_page(self.user_console, 'user')
            if hasattr(self.user_console, 'user_table') and self.user_console.user_table is not None:
                self.user_console.load_users()
                self._user_load_retry_count = 0
                return

            if self._user_load_retry_count < self._LOAD_RETRY_LIMIT:
                self._user_load_retry_count += 1
                QTimer.singleShot(300, self._do_load_users)
                return

            print('[WARN] AdminPage: 用户管理页面初始化超时，已停止重复重试。')
        except Exception as exc:
            print(f'[ERROR] load users failed: {exc}')
            import traceback
            traceback.print_exc()

    def _async_load_api_keys(self):
        try:
            if self.api_console and hasattr(self.api_console, 'load_api_keys'):
                self._ensure_console_lazy_page(self.api_console, 'api')
                QTimer.singleShot(80, self._do_load_api_keys)
        except Exception as exc:
            print(f'[WARN] async load api keys failed: {exc}')

    def _do_load_api_keys(self):
        try:
            if not (self.api_console and hasattr(self.api_console, 'load_api_keys')):
                print('[WARN] AdminPage: api_console 或 load_api_keys 方法不存在。')
                return

            self._ensure_console_lazy_page(self.api_console, 'api')
            has_api_components = (
                hasattr(self.api_console, 'vt_key_edit') and self.api_console.vt_key_edit is not None
            ) or (
                hasattr(self.api_console, 'gsb_key_edit') and self.api_console.gsb_key_edit is not None
            )
            if has_api_components:
                self.api_console.load_api_keys()
                self._api_load_retry_count = 0
                return

            if self._api_load_retry_count < self._LOAD_RETRY_LIMIT:
                self._api_load_retry_count += 1
                QTimer.singleShot(300, self._do_load_api_keys)
                return

            print('[WARN] AdminPage: API 密钥页面初始化超时，已停止重复重试。')
        except Exception as exc:
            print(f'[ERROR] load api keys failed: {exc}')
            import traceback
            traceback.print_exc()

    def _ensure_console_lazy_page(self, console, key):
        if console is None:
            return None
        ensure_lazy_tab = getattr(console, '_ensure_lazy_tab', None)
        if callable(ensure_lazy_tab):
            try:
                return ensure_lazy_tab(key)
            except Exception:
                return None
        return None

    def _restrict_console_to_tab(self, console, target_title):
        if console is None or not hasattr(console, 'tab_widget'):
            return

        tab_widget = console.tab_widget
        tab_bar = tab_widget.tabBar()
        target_index = next(
            (index for index in range(tab_widget.count()) if tab_widget.tabText(index) == target_title),
            -1,
        )
        if target_index < 0:
            return

        if tab_bar is not None and hasattr(tab_bar, 'setTabVisible'):
            for index in range(tab_widget.count()):
                tab_bar.setTabVisible(index, index == target_index)
            visible_count = sum(1 for i in range(tab_widget.count()) if tab_bar.isTabVisible(i))
            tab_bar.setVisible(visible_count > 1)
        tab_widget.setCurrentIndex(target_index)

        if hasattr(console, 'reset_default_btn'):
            console.reset_default_btn.hide()

    def warm_up(self):
        if self.training_console is not None:
            warm_up = getattr(self.training_console, 'warm_up', None)
            if callable(warm_up):
                warm_up()
        if self.config_console is not None and hasattr(self.config_console, '_refresh_extension_manager_summary'):
            threading.Thread(target=self._async_refresh_config, daemon=True).start()
        if self.audit_console is not None and hasattr(self.audit_console, 'load_audit_logs'):
            threading.Thread(target=self._async_load_audit, daemon=True).start()

    def _async_refresh_config(self):
        try:
            if self.config_console and hasattr(self.config_console, '_refresh_extension_manager_summary'):
                QTimer.singleShot(100, lambda: self.config_console._refresh_extension_manager_summary())
        except Exception as exc:
            print(f'[WARN] async refresh config failed: {exc}')

    def _async_load_audit(self):
        try:
            if self.audit_console and hasattr(self.audit_console, 'load_audit_logs'):
                QTimer.singleShot(100, lambda: self.audit_console.load_audit_logs())
        except Exception as exc:
            print(f'[WARN] async load audit failed: {exc}')

    def refresh_language(self):
        from i18n import get_locale, translate_literal_text
        if hasattr(self, 'title_label'):
            self.title_label.setText(tr('menu.admin', '后台管理'))
        locale = get_locale()
        if locale == 'en_US':
            role_text = 'Super Administrator' if self.role == 'super_admin' else 'Administrator'
            self.summary_label.setText(
                f'Current Role: {role_text}\n'
                'Training, active learning, browser extension keys, user management, API keys, '
                'and audit logs are centralized here for maintenance and inspection.'
            )
        else:
            role_text = tr('role.super_admin', '超级管理员') if self.role == 'super_admin' else tr('role.admin', '管理员')
            self.summary_label.setText(translate_literal_text(
                f"{tr('admin.role_summary', '当前身份：')}{role_text}\n"
                f"{tr('admin.summary', '这里集中放置训练、主动学习、浏览器扩展 Key、用户管理、API 密钥和操作审计，便于后续维护与巡检。')}"
            ))

        if locale == 'en_US':
            tab_titles = ('Training & Learning', 'Key Management', 'User Management', 'API Keys', 'Audit Log', 'Feedback')
        else:
            tab_titles = (
                tr('admin.tabs.training', '训练与主动学习'),
                tr('admin.tabs.key', 'Key管理'),
                tr('admin.tabs.user', '用户管理'),
                tr('admin.tabs.api', 'API密钥'),
                tr('admin.tabs.audit', '操作审计'),
                tr('admin.tabs.feedback', '反馈处理'),
            )
        for index, title in enumerate(tab_titles):
            if index < self.tabs.count():
                self.tabs.setTabText(index, title if locale == 'en_US' else translate_literal_text(title))

        for child in (
            self.training_console,
            self.config_console,
            self.user_console,
            self.api_console,
            self.system_tools_console,
            self.audit_console,
            self.feedback_console,
        ):
            refresh = getattr(child, 'refresh_language', None)
            if callable(refresh):
                refresh()
        translate_widget_tree(self)
        QTimer.singleShot(0, lambda: translate_widget_tree(self))

    def refresh_theme_styles(self):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        accent = tokens.get('accent', '#28c9ff')
        text_main = tokens.get('text_main', '#eef8ff')
        text_muted = tokens.get('text_muted', '#9fd7ff')
        secondary_text = '#48627b' if mode == 'light' else '#c0dced'
        panel_bg = tokens.get('panel_bg', 'rgba(6, 19, 36, 0.92)')
        surface = tokens.get('surface', 'rgba(8, 28, 53, 0.92)')
        window_bg = tokens.get('window_bg', '#f3f7fb')

        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setStyleSheet(f'background:{window_bg};')

        self.summary_label.setStyleSheet(
            f'color:{secondary_text};font-size:13px;font-weight:700;line-height:1.6;'
            f'background:{panel_bg};border:1px solid rgba(66, 195, 255, 0.32);'
            'border-radius:18px;padding:14px 16px;'
        )
        self.tabs.setStyleSheet(normalize_stylesheet(
            f'''
            QTabWidget::pane {{
                background-color:{panel_bg};
                border:1px solid rgba(90, 208, 255, 0.22);
                border-radius:18px;
            }}
            QTabBar::tab {{
                background-color:{surface};
                color:{text_main};
                border:1px solid rgba(63, 159, 255, 0.24);
                border-top-left-radius:14px;
                border-top-right-radius:14px;
                padding:10px 18px;
                margin-right:6px;
            }}
            QTabBar::tab:selected {{
                background-color:{panel_bg};
                border:1px solid {accent};
                color:{text_main};
                font-weight:800;
            }}
            QTabBar::tab:hover {{
                background-color:{surface};
            }}
            '''
        ))
        for child in (
            self.training_console,
            self.config_console,
            self.user_console,
            self.api_console,
            self.system_tools_console,
            self.audit_console,
        ):
            refresh = getattr(child, 'refresh_theme_styles', None)
            if callable(refresh):
                refresh()

    def cleanup(self):
        for child in (
            self.training_console,
            self.config_console,
            self.user_console,
            self.api_console,
            self.system_tools_console,
            self.audit_console,
        ):
            cleanup = getattr(child, 'cleanup', None)
            if callable(cleanup):
                try:
                    cleanup()
                except Exception:
                    pass
