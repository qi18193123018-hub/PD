"""注册账号对话框"""

import os
import sqlite3

from security_utils import hash_password
from auth_utils import describe_password_strength, ensure_auth_schema, evaluate_password_strength, log_audit_event

from qt_compat import Qt, QAction
from qt_compat import QColor, QFont, QLinearGradient, QPainter, QPen, QBrush, QIcon, QPainterPath, QPixmap
from qt_compat import (
    QApplication,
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

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
class RegisterCard(QFrame):
    def __init__(self, palette_tokens, parent=None):
        super().__init__(parent)
        self._palette = dict(palette_tokens)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        gradient = QLinearGradient(0, 0, 0, self.height())
        gradient.setColorAt(0.0, QColor(self._palette['panel_bg']))
        gradient.setColorAt(1.0, QColor(self._palette['input_bg']))
        painter.setBrush(gradient)
        painter.setPen(QPen(QColor(self._palette['border_soft']), 1))
        painter.drawRoundedRect(self.rect().adjusted(1, 1, -1, -1), 28, 28)
        super().paintEvent(event)


class RegisterDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        app = QApplication.instance()
        if app is not None:
            apply_theme(app)
        self._palette = theme_palette()
        self._preferred_width = 620
        self._preferred_height = 760
        self.registered_username = ''
        self.setWindowTitle('注册新账号')
        self.resize(self._preferred_width, self._preferred_height)
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.Window)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.drag_pos = None
        self.init_ui()

    def init_ui(self):
        self.background = VispyAmbientBackground(self, density=5)
        self.background.lower()

        card = RegisterCard(self._palette)
        self.card = card
        shadow = QGraphicsDropShadowEffect()
        shadow.setBlurRadius(54)
        glow = QColor(self._palette['accent'])
        glow.setAlpha(62)
        shadow.setColor(glow)
        shadow.setOffset(0, 14)
        card.setGraphicsEffect(shadow)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)

        self.scroll_area = QScrollArea(self)
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.NoFrame)
        self.scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.scroll_area.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.scroll_area.setStyleSheet(
            'QScrollArea{background:transparent;border:none;}'
            'QScrollBar:vertical{background:transparent;width:0px;border:none;margin:0px;}'
            'QScrollBar::handle:vertical{background:transparent;width:0px;min-height:0px;}'
        )
        root.addWidget(self.scroll_area)

        host = QFrame()
        host.setStyleSheet('background:transparent;border:none;')
        host_layout = QVBoxLayout(host)
        host_layout.setContentsMargins(0, 0, 0, 0)
        host_layout.addWidget(card)
        self.scroll_area.setWidget(host)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(28, 20, 28, 22)
        layout.setSpacing(12)

        traffic = QHBoxLayout()
        for color in ('#ff5f57', '#ffbd2f', '#28c840'):
            dot = QLabel()
            dot.setFixedSize(12, 12)
            dot.setStyleSheet(f'background:{color};border-radius:6px;')
            traffic.addWidget(dot)
        traffic.addStretch()
        self.close_btn = HoverLiftButton('x')
        self.close_btn.setFixedSize(38, 28)
        self.close_btn.clicked.connect(self.reject)
        traffic.addWidget(self.close_btn)
        layout.addLayout(traffic)

        self.badge_label = QLabel('注册')
        badge = self.badge_label
        badge.setAlignment(Qt.AlignCenter)
        badge.setFixedSize(96, 96)
        badge.setStyleSheet(
            f"background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 {self._palette['accent']},stop:1 {self._palette['accent_soft']});"
            "border-radius:48px;color:#ffffff;font-size:24px;font-weight:800;"
        )
        layout.addWidget(badge, alignment=Qt.AlignHCenter)

        self.title_label = QLabel('创建新账号')
        title = self.title_label
        title.setAlignment(Qt.AlignCenter)
        title.setFont(QFont('Microsoft YaHei', 22, QFont.Bold))
        title.setStyleSheet(f"color:{self._palette['text_main']};")
        layout.addWidget(title)

        self.username_edit = self._build_input(layout, '用户', '请输入用户名')
        self.password_edit = self._build_input(layout, '密码', '请输入密码（至少 8 位，含大小写、数字和符号）', password=True)
        self.confirm_edit = self._build_input(layout, '确认密码', '请再次输入密码', password=True)
        register_hint = QLabel('公开注册默认创建普通用户；管理员和超级管理员账号仅能由后台用户管理创建')
        register_hint.setWordWrap(True)
        register_hint.setStyleSheet(f"color:{self._palette['text_muted']};font-size:12px;line-height:1.5;")
        layout.addWidget(register_hint)
        self.password_strength_label = QLabel('密码强度：弱')
        self.password_strength_label.setStyleSheet(f"color:{self._palette['text_muted']};font-size:12px;")
        layout.addWidget(self.password_strength_label)
        self.password_edit.textChanged.connect(self._update_password_strength)

        actions = QHBoxLayout()
        self.register_btn = HoverLiftButton('注册')
        self.register_btn.setMinimumHeight(52)
        self.register_btn.clicked.connect(self.handle_register)
        actions.addWidget(self.register_btn)
        self.cancel_btn = HoverLiftButton('取消')
        self.cancel_btn.setMinimumHeight(52)
        self.cancel_btn.clicked.connect(self.reject)
        actions.addWidget(self.cancel_btn)
        layout.addLayout(actions)
        layout.addStretch()
        self.refresh_theme_styles()

    def refresh_theme_styles(self):
        self._palette = theme_palette()
        palette = self._palette
        if hasattr(self, 'card'):
            self.card._palette = dict(palette)
            self.card.update()
        if hasattr(self, 'scroll_area'):
            self.scroll_area.setStyleSheet(
                'QScrollArea{background:transparent;border:none;}'
                'QScrollBar:vertical{background:transparent;width:0px;border:none;margin:0px;}'
                'QScrollBar::handle:vertical{background:transparent;width:0px;min-height:0px;}'
            )
        if hasattr(self, 'title_label'):
            self.title_label.setStyleSheet(f"color:{palette['text_main']};")
        if hasattr(self, 'badge_label'):
            self.badge_label.setStyleSheet(
                f"background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 {palette['accent']},stop:1 {palette['accent_soft']});"
                "border-radius:48px;color:#ffffff;font-size:24px;font-weight:800;"
            )
        for edit in (getattr(self, 'username_edit', None), getattr(self, 'password_edit', None), getattr(self, 'confirm_edit', None)):
            if edit is None:
                continue
            edit.setStyleSheet(
                f"QLineEdit{{background:{palette['input_bg']};border:1px solid transparent;"
                f"border-radius:16px;padding:10px 44px 10px 14px;color:{palette['text_main']};font-size:14px;}}"
                f"QLineEdit:focus{{border:1px solid {palette['border_mid']};background:{palette['input_bg_focus']};}}"
            )
        if hasattr(self, 'password_strength_label'):
            self.password_strength_label.setStyleSheet(f"color:{palette['text_muted']};font-size:12px;")
        for button in self.findChildren(HoverLiftButton):
            button.update()

    def _build_input(self, parent_layout, label_text, placeholder, password=False):
        label = QLabel(label_text)
        label.setStyleSheet(f"color:{self._palette['text_main']};font-size:12px;font-weight:700;")
        parent_layout.addWidget(label)
        edit = QLineEdit()
        edit.setPlaceholderText(placeholder)
        edit.setMinimumHeight(46)
        if password:
            edit.setEchoMode(QLineEdit.Password)
        padding_right = 44 if password else 14
        edit.setStyleSheet(
            f"QLineEdit{{background:{self._palette['input_bg']};border:1px solid transparent;"
            f"border-radius:16px;padding:10px {padding_right}px 10px 14px;color:{self._palette['text_main']};font-size:14px;}}"
            f"QLineEdit:focus{{border:1px solid {self._palette['border_mid']};background:{self._palette['input_bg_focus']};}}"
        )
        if password:
            self._attach_password_toggle(edit)
        parent_layout.addWidget(edit)
        return edit

    def _create_password_icon(self, visible):
        pixmap = QPixmap(18, 18)
        pixmap.fill(Qt.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)
        pen = QPen(QColor('#7fdcff'), 1.7)
        painter.setPen(pen)
        path = QPainterPath()
        path.moveTo(2.0, 9.0)
        path.cubicTo(4.5, 4.0, 7.0, 2.5, 9.0, 2.5)
        path.cubicTo(11.0, 2.5, 13.5, 4.0, 16.0, 9.0)
        path.cubicTo(13.5, 14.0, 11.0, 15.5, 9.0, 15.5)
        path.cubicTo(7.0, 15.5, 4.5, 14.0, 2.0, 9.0)
        painter.drawPath(path)
        painter.setBrush(QBrush(QColor('#7fdcff')))
        painter.drawEllipse(7, 7, 4, 4)
        if not visible:
            slash_pen = QPen(QColor('#73ffc8'), 1.9)
            painter.setPen(slash_pen)
            painter.drawLine(4, 14, 14, 4)
        painter.end()
        return QIcon(pixmap)

    def _attach_password_toggle(self, edit):
        trailing_position = getattr(
            QLineEdit,
            'TrailingPosition',
            getattr(getattr(QLineEdit, 'ActionPosition', QLineEdit), 'TrailingPosition'),
        )
        password_mode = getattr(QLineEdit, 'Password', getattr(getattr(QLineEdit, 'EchoMode', QLineEdit), 'Password'))
        normal_mode = getattr(QLineEdit, 'Normal', getattr(getattr(QLineEdit, 'EchoMode', QLineEdit), 'Normal'))
        action = QAction(self)
        action.setCheckable(True)
        action.setIcon(self._create_password_icon(False))
        action.setToolTip('显示密码')

        def _toggle(checked):
            edit.setEchoMode(normal_mode if checked else password_mode)
            action.setIcon(self._create_password_icon(bool(checked)))
            action.setToolTip('隐藏密码' if checked else '显示密码')

        action.toggled.connect(_toggle)
        edit.addAction(action, trailing_position)

    def _update_password_strength(self, value):
        strength = describe_password_strength(value)
        color = {'weak': '#ff8a80', 'medium': '#ffcc80', 'strong': '#73ffc8'}.get(strength, self._palette['text_muted'])
        self.password_strength_label.setText(f'密码强度：{strength}')
        self.password_strength_label.setStyleSheet(f'color:{color};font-size:12px;')

    def resizeEvent(self, event):
        self.background.setGeometry(self.rect())
        super().resizeEvent(event)

    def sizeHint(self):
        return self.minimumSizeHint()

    def minimumSizeHint(self):
        hint = self.scroll_area.sizeHint()
        hint.setWidth(self._preferred_width)
        hint.setHeight(self._preferred_height)
        return hint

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

    def showEvent(self, event):
        super().showEvent(event)
        self._fit_to_screen()
        self.raise_()
        self.activateWindow()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.drag_pos = event.globalPos() - self.frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event):
        if event.buttons() == Qt.LeftButton and self.drag_pos:
            self.move(event.globalPos() - self.drag_pos)
            event.accept()

    def handle_register(self):
        username = self.username_edit.text().strip()
        password = self.password_edit.text().strip()
        confirm = self.confirm_edit.text().strip()
        if not username or not password:
            QMessageBox.warning(self, '错误', '用户名和密码不能为空')
            return
        if password != confirm:
            QMessageBox.warning(self, '错误', '两次密码输入不一致！')
            return
        valid_password, password_message = evaluate_password_strength(password)
        if not valid_password:
            QMessageBox.warning(self, '错误', password_message)
            return

        role = 'user'
        password_hash = hash_password(password)

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        ensure_auth_schema(conn)
        cursor.execute('SELECT id FROM users WHERE username=?', (username,))
        if cursor.fetchone():
            conn.close()
            log_audit_event(username, 'register_failed', '用户名已存在', success=False)
            QMessageBox.warning(self, '错误', '用户名已存在')
            return

        try:
            cursor.execute(
                'INSERT INTO users (username, password, role, register_key) VALUES (?, ?, ?, ?)',
                (username, password_hash, role, None),
            )
            conn.commit()
            self.registered_username = username
            log_audit_event(username, 'register_success', f'注册角色：{role}', success=True)
            QMessageBox.information(self, '成功', '注册成功，已返回登录界面，请直接登录')
            self.accept()
        except Exception as exc:
            log_audit_event(username, 'register_failed', str(exc), success=False)
            QMessageBox.critical(self, '错误', f'注册失败：{exc}')
        finally:
            conn.close()

    def closeEvent(self, event):
        if hasattr(self, 'background') and self.background is not None:
            cleanup = getattr(self.background, 'cleanup', None)
            if callable(cleanup):
                try:
                    cleanup()
                except (RuntimeError, AttributeError):
                    pass
        super().closeEvent(event)
