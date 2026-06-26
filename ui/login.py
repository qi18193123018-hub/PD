"""
用户登录模块

本模块实现用户登录功能，包括
- 用户名密码验证（使用bcrypt安全哈希
- 记住密码功能（使用加密存储）
- 登录成功后跳转主窗口
"""

import configparser
import os
import sqlite3

from security_utils import verify_password, save_secure_config, load_secure_config, hash_password
from auth_utils import (
    MAX_FAILED_ATTEMPTS,
    clear_login_failures,
    ensure_auth_schema,
    get_login_state,
    is_account_locked,
    record_failed_login,
    record_successful_login,
)

from qt_compat import Qt, pyqtSignal
from qt_compat import QColor, QFont, QLinearGradient, QPainter, QPen
from qt_compat import (
    QApplication,
    QCheckBox,
    QDialog,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QScrollArea,
    QVBoxLayout,
)

from theme import apply_theme, theme_palette
from visual_effects import HoverLiftButton, VispyAmbientBackground

CONFIG_FILE = 'config.ini'
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


class LoginCard(QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._palette = theme_palette()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        gradient = QLinearGradient(0, 0, 0, self.height())
        gradient.setColorAt(0, QColor(self._palette['panel_bg']))
        gradient.setColorAt(1, QColor(self._palette['input_bg']))
        painter.setBrush(gradient)
        painter.setPen(QPen(QColor(self._palette['border_soft']), 1))
        painter.drawRoundedRect(self.rect().adjusted(1, 1, -1, -1), 28, 28)
        super().paintEvent(event)


class LoginDialog(QDialog):
    login_success = pyqtSignal(str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        app = QApplication.instance()
        if app is not None:
            apply_theme(app)
        self._palette = theme_palette()
        self.setWindowTitle('用户登录')
        self._preferred_width = 680
        self._preferred_height = 820
        self.resize(self._preferred_width, self._preferred_height)
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.Window)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.config = configparser.ConfigParser()
        self.load_config()
        self.role = None
        self.drag_pos = None
        self._should_exit = False
        self.init_ui()
        self.load_saved_credentials()

    def showEvent(self, event):
        super().showEvent(event)
        self._fit_to_screen()
        self.raise_()
        self.activateWindow()

    def init_ui(self):
        self.background = VispyAmbientBackground(self, density=5)
        self.background.lower()

        card = LoginCard()
        self.card = card
        shadow = QGraphicsDropShadowEffect()
        shadow.setBlurRadius(60)
        glow = QColor(self._palette['accent'])
        glow.setAlpha(72)
        shadow.setColor(glow)
        shadow.setOffset(0, 14)
        card.setGraphicsEffect(shadow)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        self.scroll_area = QScrollArea(self)
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.NoFrame)
        self.scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.scroll_area.setStyleSheet(
            'QScrollArea{background:transparent;border:none;}'
            'QScrollBar:vertical{background:rgba(6, 22, 42, 235);width:10px;border-radius:5px;}'
            'QScrollBar::handle:vertical{background:rgba(86, 223, 255, 115);border-radius:5px;min-height:24px;}'
        )
        root.addWidget(self.scroll_area)

        host = QFrame()
        host.setStyleSheet('background:transparent;border:none;')
        host_layout = QVBoxLayout(host)
        host_layout.setContentsMargins(0, 0, 0, 0)
        host_layout.addWidget(card)
        self.scroll_area.setWidget(host)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(28, 22, 28, 28)
        layout.setSpacing(14)

        traffic = QHBoxLayout()
        for color in ('#ff5f57', '#ffbd2f', '#28c840'):
            dot = QLabel()
            dot.setFixedSize(12, 12)
            dot.setStyleSheet(f'background:{color};border-radius:6px;')
            traffic.addWidget(dot)
        traffic.addStretch()
        self.min_btn = HoverLiftButton('-')
        self.min_btn.setFixedSize(38, 28)
        self.min_btn.clicked.connect(self.showMinimized)
        self.close_btn = HoverLiftButton('x')
        self.close_btn.setFixedSize(38, 28)
        self.close_btn.clicked.connect(self.close_app)
        traffic.addWidget(self.min_btn)
        traffic.addWidget(self.close_btn)
        layout.addLayout(traffic)

        badge = QLabel('PD')
        self.badge_label = badge
        badge.setAlignment(Qt.AlignCenter)
        badge.setFixedSize(92, 92)
        badge.setStyleSheet(
            f"background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 {self._palette['accent']},stop:1 {self._palette['accent_soft']});"
            "border-radius:46px;color:#ffffff;font-size:32px;font-weight:800;"
        )
        layout.addWidget(badge, alignment=Qt.AlignHCenter)

        self.title_label = QLabel('钓鱼链接检测系统')
        title = self.title_label
        title.setAlignment(Qt.AlignCenter)
        title.setFont(QFont('Microsoft YaHei', 22, QFont.Bold))
        title.setStyleSheet(f"color:{self._palette['text_main']};")
        layout.addWidget(title)
        layout.addSpacing(8)

        self.username_edit = self._build_input(layout, '用户', '请输入用户名')
        self.password_edit = self._build_input(layout, '密码', '请输入密码', password=True)
        self.remember_cb = QCheckBox('记住密码')
        self.remember_cb.setStyleSheet(f"color:{self._palette['text_muted']};font-size:12px;")
        layout.addWidget(self.remember_cb)
        layout.addSpacing(6)

        self.login_btn = HoverLiftButton('登录')
        self.login_btn.setMinimumHeight(54)
        self.login_btn.clicked.connect(self.handle_login)
        layout.addWidget(self.login_btn)

        links = QHBoxLayout()
        self.forgot_link = QLabel("<a href='#' style='color:#6a9fd4;text-decoration:none;font-size:13px;'>忘记密码</a>")
        self.forgot_link.linkActivated.connect(self.forgot_password)
        self.forgot_link.setCursor(Qt.PointingHandCursor)
        links.addWidget(self.forgot_link)
        links.addStretch()
        self.register_link = QLabel("<a href='#' style='color:#28c9ff;text-decoration:none;font-size:13px;font-weight:700;'>注册账号</a>")
        self.register_link.linkActivated.connect(self.handle_register)
        self.register_link.setCursor(Qt.PointingHandCursor)
        links.addWidget(self.register_link)
        layout.addLayout(links)
        layout.addStretch()
        self.refresh_theme_styles()

    def _build_input(self, parent_layout, label_text, placeholder, password=False):
        label = QLabel(label_text)
        label.setStyleSheet(f"color:{self._palette['text_main']};font-size:12px;font-weight:700;")
        parent_layout.addWidget(label)
        edit = QLineEdit()
        edit.setPlaceholderText(placeholder)
        edit.setMinimumHeight(46)
        if password:
            edit.setEchoMode(QLineEdit.Password)
        edit.setStyleSheet(
            f"QLineEdit{{background:{self._palette['input_bg']};border:1px solid {self._palette['border_mid']};"
            f"border-radius:16px;padding:10px 14px;color:{self._palette['text_main']};font-size:14px;}}"
            f"QLineEdit:focus{{border:1px solid {self._palette['accent_soft']};background:{self._palette['input_bg_focus']};}}"
        )
        parent_layout.addWidget(edit)
        return edit

    def resizeEvent(self, event):
        self.background.setGeometry(self.rect())
        super().resizeEvent(event)

    def sizeHint(self):
        return self.minimumSizeHint()

    def minimumSizeHint(self):
        hint = self.scroll_area.sizeHint() if hasattr(self, 'scroll_area') else super().minimumSizeHint()
        hint.setWidth(self._preferred_width)
        hint.setHeight(self._preferred_height)
        return hint

    def refresh_theme_styles(self):
        self._palette = theme_palette()
        palette = self._palette
        if hasattr(self, 'card'):
            self.card._palette = dict(palette)
            self.card.update()
        if hasattr(self, 'scroll_area'):
            self.scroll_area.setStyleSheet(
                'QScrollArea{background:transparent;border:none;}'
                f"QScrollBar:vertical{{background:{palette['panel_bg']};width:10px;border-radius:5px;}}"
                f"QScrollBar::handle:vertical{{background:{palette['accent_soft']};border-radius:5px;min-height:24px;}}"
            )
        if hasattr(self, 'title_label'):
            self.title_label.setStyleSheet(f"color:{palette['text_main']};")
        if hasattr(self, 'badge_label'):
            self.badge_label.setStyleSheet(
                f"background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 {palette['accent']},stop:1 {palette['accent_soft']});"
                "border-radius:46px;color:#ffffff;font-size:32px;font-weight:800;"
            )
        for edit in (getattr(self, 'username_edit', None), getattr(self, 'password_edit', None)):
            if edit is None:
                continue
            edit.setStyleSheet(
                f"QLineEdit{{background:{palette['input_bg']};border:1px solid {palette['border_mid']};"
                f"border-radius:16px;padding:10px 14px;color:{palette['text_main']};font-size:14px;}}"
                f"QLineEdit:focus{{border:1px solid {palette['accent_soft']};background:{palette['input_bg_focus']};}}"
            )
        if hasattr(self, 'remember_cb'):
            self.remember_cb.setStyleSheet(f"color:{palette['text_muted']};font-size:12px;")
        for button in self.findChildren(HoverLiftButton):
            button.update()

    def _fit_to_screen(self):
        screen = self.screen() or QApplication.primaryScreen()
        geometry = screen.availableGeometry() if screen is not None else QApplication.primaryScreen().geometry()
        margin = 48
        target_width = min(self._preferred_width, max(560, geometry.width() - margin))
        target_height = min(self._preferred_height, max(680, geometry.height() - margin))
        self.setFixedSize(target_width, target_height)
        self.move(
            geometry.x() + (geometry.width() - self.width()) // 2,
            geometry.y() + (geometry.height() - self.height()) // 2,
        )

    def close_app(self):
        self._should_exit = True
        self.reject()

    def should_exit(self):
        return self._should_exit

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.drag_pos = event.globalPos() - self.frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event):
        if event.buttons() == Qt.LeftButton and self.drag_pos:
            self.move(event.globalPos() - self.drag_pos)
            event.accept()

    def load_config(self):
        if not os.path.exists(CONFIG_FILE):
            self.config['Login'] = {'username': 'admin', 'password': '', 'remember': 'false'}
            self.config['Settings'] = {
                'theme': 'dark',
                'theme_accent': 'cyan',
                'auto_save_history': 'true',
            }
            with open(CONFIG_FILE, 'w', encoding='utf-8') as file:
                self.config.write(file)
        else:
            self.config.read(CONFIG_FILE, encoding='utf-8')

    def load_saved_credentials(self):
        try:
            remember = self.config.getboolean('Login', 'remember', fallback=False)
            if remember:
                self.username_edit.setText(self.config.get('Login', 'username', fallback=''))
                saved_password = load_secure_config('saved_password')
                if saved_password:
                    self.password_edit.setText(saved_password)
                self.remember_cb.setChecked(True)
        except (configparser.Error, ValueError):
            pass

    def save_credentials(self, username, password, remember):
        self.config.set('Login', 'username', username)
        self.config.set('Login', 'password', '')
        self.config.set('Login', 'remember', str(remember).lower())
        with open(CONFIG_FILE, 'w', encoding='utf-8') as file:
            self.config.write(file)
        if remember:
            save_secure_config('saved_password', password)
        else:
            save_secure_config('saved_password', '')

    def handle_login(self):
        username = self.username_edit.text().strip()
        password = self.password_edit.text().strip()
        if not username:
            QMessageBox.warning(self, '输入错误', '用户名不能为空'); return
        if not password:
            QMessageBox.warning(self, '输入错误', '密码不能为空'); return
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        ensure_auth_schema(conn)
        locked, remaining_minutes = is_account_locked(username)
        if locked:
            conn.close()
            QMessageBox.critical(self, 'Account locked', f'This account is temporarily locked. Try again in {remaining_minutes} minutes.')
            return
        cursor.execute('SELECT password, role FROM users WHERE username=? AND is_active=1', (username,))
        row = cursor.fetchone()
        conn.close()
        if row:
            stored_hash, role = row
            if verify_password(password, stored_hash):
                if not stored_hash.startswith(('$2b$', 'sha256$')):
                    conn = sqlite3.connect(DB_PATH)
                    try:
                        ensure_auth_schema(conn)
                        cursor = conn.cursor()
                        cursor.execute('UPDATE users SET password=? WHERE username=?', (hash_password(password), username))
                        conn.commit()
                    finally:
                        conn.close()
                clear_login_failures(username)
                record_successful_login(username)
                self.save_credentials(username, password, self.remember_cb.isChecked())
                self.role = role
                self.login_success.emit(username, role)
                self.accept()
                return
        state = get_login_state(username)
        attempts_used = min(MAX_FAILED_ATTEMPTS, int(state.get('failed_attempts') or 0) + 1)
        remaining_attempts = max(0, MAX_FAILED_ATTEMPTS - attempts_used)
        record_failed_login(username)
        if state.get('exists'):
            if remaining_attempts > 0:
                QMessageBox.critical(self, '登录失败', f'用户名或密码错误。再失败 {remaining_attempts} 次后将临时锁定账号')
                return
            QMessageBox.critical(self, '账号已锁定', '用户名或密码连续错误过多，账号已临时锁定 10 分钟')
            return
        QMessageBox.critical(self, '登录失败', '用户名或密码错误')

    def forgot_password(self):
        QMessageBox.information(self, '提示', '请联系管理员重置密码')

    def handle_register(self):
        try:
            from register import RegisterDialog
            dialog = RegisterDialog(self)
            result = dialog.exec_()
            if result == QDialog.Accepted:
                username = str(getattr(dialog, 'registered_username', '') or '').strip()
                if username:
                    self.username_edit.setText(username)
                self.password_edit.clear()
                self.password_edit.setFocus()
        except ImportError as exc:
            QMessageBox.critical(self, '错误', f'打开注册窗口失败：{exc}')
        finally:
            self.show(); self.raise_(); self.activateWindow()

    def closeEvent(self, event):
        if hasattr(self, 'background') and self.background is not None:
            cleanup = getattr(self.background, 'cleanup', None)
            if callable(cleanup):
                try:
                    cleanup()
                except (RuntimeError, AttributeError):
                    pass
        super().closeEvent(event)
