"""修改密码对话框"""

import os
import sqlite3

from qt_compat import Qt
from qt_compat import QColor, QFont, QLinearGradient, QPainter, QPen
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
from security_utils import hash_password, verify_password
from auth_utils import describe_password_strength, ensure_auth_schema, evaluate_password_strength, log_audit_event

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


class PasswordCard(QFrame):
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


class ChangePasswordDialog(QDialog):
    def __init__(self, username, parent=None):
        super().__init__(parent)
        app = QApplication.instance()
        if app is not None:
            apply_theme(app)
        self._palette = theme_palette()
        self.username = username
        self._preferred_width = 600
        self._preferred_height = 700
        self.setWindowTitle('修改密码')
        self.resize(self._preferred_width, self._preferred_height)
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.Window)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.drag_pos = None
        self.init_ui()

    def init_ui(self):
        self.background = VispyAmbientBackground(self, density=5)
        self.background.lower()

        card = PasswordCard(self._palette)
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
        self.close_btn = HoverLiftButton('x')
        self.close_btn.setFixedSize(38, 28)
        self.close_btn.clicked.connect(self.reject)
        traffic.addWidget(self.close_btn)
        layout.addLayout(traffic)

        self.badge_label = QLabel('密码')
        self.badge_label.setAlignment(Qt.AlignCenter)
        self.badge_label.setFixedSize(96, 96)
        self.badge_label.setStyleSheet(
            f"background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 {self._palette['accent']},stop:1 {self._palette['accent_soft']});"
            "border-radius:48px;color:#ffffff;font-size:24px;font-weight:800;"
        )
        layout.addWidget(self.badge_label, alignment=Qt.AlignHCenter)

        self.title_label = QLabel('修改密码')
        self.title_label.setAlignment(Qt.AlignCenter)
        self.title_label.setFont(QFont('Microsoft YaHei', 22, QFont.Bold))
        self.title_label.setStyleSheet(f"color:{self._palette['text_main']};")
        layout.addWidget(self.title_label)

        subtitle = QLabel('请定期更新登录凭据，保持账号访问安全')
        subtitle.setAlignment(Qt.AlignCenter)
        subtitle.setWordWrap(True)
        subtitle.setStyleSheet(f"color:{self._palette['text_muted']};font-size:12px;")
        layout.addWidget(subtitle)
        layout.addSpacing(8)

        self.old_pass_edit = self._build_input(layout, '当前密码', '请输入当前密码', password=True)
        self.new_pass_edit = self._build_input(layout, '新密码', '请输入新密码', password=True)
        self.confirm_edit = self._build_input(layout, '确认新密码', '请再次输入新密码', password=True)
        self.password_strength_label = QLabel('密码强度：弱')
        self.password_strength_label.setStyleSheet(f"color:{self._palette['text_muted']};font-size:12px;")
        layout.addWidget(self.password_strength_label)
        self.new_pass_edit.textChanged.connect(self._update_password_strength)

        info = QLabel(f'当前登录用户：{self.username}')
        info.setStyleSheet(f"color:{self._palette['text_muted']};font-size:12px;")
        layout.addWidget(info)

        actions = QHBoxLayout()
        self.save_btn = HoverLiftButton('保存')
        self.save_btn.setMinimumHeight(52)
        self.save_btn.clicked.connect(self.handle_change_password)
        actions.addWidget(self.save_btn)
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
                f"QScrollBar:vertical{{background:{palette['panel_bg']};width:10px;border-radius:5px;}}"
                f"QScrollBar::handle:vertical{{background:{palette['accent_soft']};border-radius:5px;min-height:24px;}}"
            )
        if hasattr(self, 'title_label'):
            self.title_label.setStyleSheet(f"color:{palette['text_main']};")
        if hasattr(self, 'badge_label'):
            self.badge_label.setStyleSheet(
                f"background:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 {palette['accent']},stop:1 {palette['accent_soft']});"
                "border-radius:48px;color:#ffffff;font-size:24px;font-weight:800;"
            )
        for edit in (getattr(self, 'old_pass_edit', None), getattr(self, 'new_pass_edit', None), getattr(self, 'confirm_edit', None)):
            if edit is None:
                continue
            edit.setStyleSheet(
                f"QLineEdit{{background:{palette['input_bg']};border:1px solid transparent;"
                f"border-radius:16px;padding:10px 14px;color:{palette['text_main']};font-size:14px;}}"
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
        edit.setStyleSheet(
            f"QLineEdit{{background:{self._palette['input_bg']};border:1px solid transparent;"
            f"border-radius:16px;padding:10px 14px;color:{self._palette['text_main']};font-size:14px;}}"
            f"QLineEdit:focus{{border:1px solid {self._palette['border_mid']};background:{self._palette['input_bg_focus']};}}"
        )
        parent_layout.addWidget(edit)
        return edit

    def _update_password_strength(self, value):
        strength = describe_password_strength(value)
        color = {'弱': '#ff8a80', '中': '#ffcc80', '强': '#73ffc8'}.get(strength, self._palette['text_muted'])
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
        target_width = min(self._preferred_width, max(540, geometry.width() - margin))
        target_height = min(self._preferred_height, max(620, geometry.height() - margin))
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

    def handle_change_password(self):
        old_password = self.old_pass_edit.text().strip()
        new_password = self.new_pass_edit.text().strip()
        confirm_password = self.confirm_edit.text().strip()

        if not old_password:
            QMessageBox.warning(self, '错误', '请输入当前密码')
            return
        if not new_password:
            QMessageBox.warning(self, '错误', '请输入新密码')
            return
        valid_password, password_message = evaluate_password_strength(new_password)
        if not valid_password:
            QMessageBox.warning(self, '错误', password_message)
            return
        if new_password != confirm_password:
            QMessageBox.warning(self, '错误', '两次输入的新密码不一致')
            return
        if new_password == old_password:
            QMessageBox.warning(self, '错误', '新密码不能与当前密码相同')
            return

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        ensure_auth_schema(conn)
        cursor.execute('SELECT password FROM users WHERE username=?', (self.username,))
        row = cursor.fetchone()
        if not row:
            QMessageBox.critical(self, '错误', '用户不存在')
            conn.close()
            return

        stored_hash = row[0]
        if not verify_password(old_password, stored_hash):
            log_audit_event(self.username, 'change_password_failed', '当前密码错误', success=False)
            QMessageBox.critical(self, '错误', '当前密码错误')
            conn.close()
            return

        new_hash = hash_password(new_password)
        try:
            cursor.execute('UPDATE users SET password=? WHERE username=?', (new_hash, self.username))
            conn.commit()
            log_audit_event(self.username, 'change_password_success', '密码修改成功', success=True)
            QMessageBox.information(self, '成功', '密码修改成功')
            self.accept()
        except (sqlite3.Error, OSError) as exc:
            log_audit_event(self.username, 'change_password_failed', str(exc), success=False)
            QMessageBox.critical(self, '错误', f'修改失败：{exc}')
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
