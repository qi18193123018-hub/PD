"""通用视觉效果组件。

这里集中放置多个页面都会复用的按钮、卡片、背景动画和样式辅助函数。
这一轮主要改成更偏高科技、粒子感、深色霓虹的视觉方向。
"""

from __future__ import annotations

import math
import os

from theme import _color_from_token, theme_palette
from qt_compat import QEasingCurve, QEvent, QPropertyAnimation, Qt, QTimer, pyqtProperty
from qt_compat import QColor, QLinearGradient, QPainter, QPen, QRadialGradient
from qt_compat import (
    QDialogButtonBox,
    QFrame,
    QGraphicsDropShadowEffect,
    QGroupBox,
    QLabel,
    QLineEdit,
    QListWidget,
    QMenu,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QComboBox,
    QTableWidget,
    QTabWidget,
    QTextBrowser,
    QTextEdit,
    QTreeWidget,
    QVBoxLayout,
    QWidget,
)

_VISPY_MODULES = None
_VISPY_IMPORT_ATTEMPTED = False


def _token_color(value, fallback):
    try:
        return _color_from_token(value, fallback)
    except Exception:
        color = QColor(str(value or fallback))
        if not color.isValid():
            color = QColor(fallback)
        return color


def _load_vispy_modules():
    global _VISPY_MODULES, _VISPY_IMPORT_ATTEMPTED
    if _VISPY_MODULES is not None:
        return _VISPY_MODULES
    if _VISPY_IMPORT_ATTEMPTED:
        return None
    _VISPY_IMPORT_ATTEMPTED = True
    try:
        import numpy as np
        from vispy import app, scene
    except ImportError:
        return None
    _VISPY_MODULES = {'np': np, 'app': app, 'scene': scene}
    return _VISPY_MODULES


def vispy_allowed() -> bool:
    if _load_vispy_modules() is None:
        return False
    platform = os.environ.get('QT_QPA_PLATFORM', '').lower()
    return platform not in {'offscreen', 'minimal'}


def _headless_runtime() -> bool:
    return os.environ.get('QT_QPA_PLATFORM', '').lower() in {'offscreen', 'minimal'}


class HoverLiftButton(QPushButton):
    """带悬浮抬升和霓虹光晕的高科技风按钮。"""
    def __init__(self, text='', parent=None):
        super().__init__(text, parent)
        self._hover = 0.0
        self._press = 0.0
        self._hover_anim = QPropertyAnimation(self, b'hoverProgress', self)
        self._hover_anim.setDuration(180)
        self._hover_anim.setEasingCurve(QEasingCurve.OutCubic)
        self._press_anim = QPropertyAnimation(self, b'pressProgress', self)
        self._press_anim.setDuration(120)
        self._press_anim.setEasingCurve(QEasingCurve.OutCubic)
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(42)
        self.setStyleSheet('background: transparent; border: none; color: transparent;')

    def getHoverProgress(self):
        return self._hover

    def setHoverProgress(self, value):
        self._hover = float(value)
        self.update()

    hoverProgress = pyqtProperty(float, getHoverProgress, setHoverProgress)

    def getPressProgress(self):
        return self._press

    def setPressProgress(self, value):
        self._press = float(value)
        self.update()

    pressProgress = pyqtProperty(float, getPressProgress, setPressProgress)

    def enterEvent(self, event):
        self._animate(self._hover_anim, self._hover, 1.0)
        super().enterEvent(event)

    def leaveEvent(self, event):
        self._animate(self._hover_anim, self._hover, 0.0)
        super().leaveEvent(event)

    def mousePressEvent(self, event):
        self._animate(self._press_anim, self._press, 1.0)
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event):
        self._animate(self._press_anim, self._press, 0.0)
        super().mouseReleaseEvent(event)

    def _animate(self, anim, start, end):
        anim.stop()
        anim.setStartValue(start)
        anim.setEndValue(end)
        anim.start()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)

        hover = self._hover
        press = self._press
        rect = self.rect().adjusted(1, 1 + int(press * 2), -1, -1 + int(press * 2))
        tokens = theme_palette()
        accent = _token_color(tokens.get('accent', '#20d6b5'), '#20d6b5')
        accent_soft = _token_color(tokens.get('accent_soft', '#20d6b5'), '#20d6b5')
        text_main = _token_color(tokens.get('text_main', '#ecf8ff'), '#ecf8ff')

        base = QLinearGradient(0, rect.top(), 0, rect.bottom())
        top = QColor(accent)
        mid = QColor(accent)
        bottom = QColor(accent)
        top.setAlpha(235)
        mid.setAlpha(240)
        bottom.setAlpha(246)
        mid = mid.darker(122)
        bottom = bottom.darker(180)
        base.setColorAt(0, top)
        base.setColorAt(0.55, mid)
        base.setColorAt(1, bottom)
        painter.setBrush(base)
        border = QColor(accent_soft)
        border.setAlpha(80 + int(30 * hover))
        painter.setPen(QPen(border, 1))
        painter.drawRoundedRect(rect, 16, 16)

        gloss = QLinearGradient(0, rect.top(), 0, rect.center().y())
        gloss.setColorAt(0, QColor(255, 255, 255, 105 + int(50 * hover)))
        gloss.setColorAt(1, QColor(255, 255, 255, 0))
        painter.setBrush(gloss)
        painter.setPen(Qt.NoPen)
        painter.drawRoundedRect(rect.adjusted(2, 2, -2, -rect.height() // 2), 14, 14)

        if hover > 0:
            hover_fill = QColor(accent)
            hover_fill.setAlpha(int(30 * hover))
            painter.setBrush(hover_fill)
            painter.drawRoundedRect(rect.adjusted(3, 3, -3, -3), 14, 14)

        painter.setPen(text_main)
        painter.drawText(rect, Qt.AlignCenter, self.text())


class GlossyHoverPanel(QFrame):
    """带高光扫过效果的科技卡片。"""
    def __init__(self, parent=None):
        super().__init__(parent)
        self._hover = 0.0
        self._sheen = 0.0
        self._anim = QPropertyAnimation(self, b'hoverProgress', self)
        self._anim.setDuration(220)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._sheen_anim = QPropertyAnimation(self, b'sheenProgress', self)
        self._sheen_anim.setDuration(520)
        self._sheen_anim.setEasingCurve(QEasingCurve.OutCubic)
        self.setMouseTracking(True)
        self.setStyleSheet('background: transparent; border: none;')

    def getHoverProgress(self):
        return self._hover

    def setHoverProgress(self, value):
        self._hover = float(value)
        self.update()

    hoverProgress = pyqtProperty(float, getHoverProgress, setHoverProgress)

    def getSheenProgress(self):
        return self._sheen

    def setSheenProgress(self, value):
        self._sheen = float(value)
        self.update()

    sheenProgress = pyqtProperty(float, getSheenProgress, setSheenProgress)

    def enterEvent(self, event):
        self._anim.stop()
        self._anim.setStartValue(self._hover)
        self._anim.setEndValue(1.0)
        self._anim.start()
        super().enterEvent(event)

    def leaveEvent(self, event):
        self._anim.stop()
        self._anim.setStartValue(self._hover)
        self._anim.setEndValue(0.0)
        self._anim.start()
        super().leaveEvent(event)

    def trigger_sheen(self):
        self._sheen_anim.stop()
        self._sheen_anim.setStartValue(0.0)
        self._sheen_anim.setEndValue(1.0)
        self._sheen_anim.start()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        boost = self._hover
        rect = self.rect().adjusted(1, 1, -1, -1)
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        panel = _token_color(tokens.get('panel_bg', 'rgba(7,22,42,0.95)'), '#0b213a')
        surface = _token_color(tokens.get('surface', tokens.get('panel_bg', 'rgba(9,29,54,0.95)')), '#13314f')
        accent = _token_color(tokens.get('accent', '#20d6b5'), '#20d6b5')
        accent_soft = _token_color(tokens.get('accent_soft', 'rgba(32, 214, 181, 0.72)'), '#20d6b5')

        grad = QLinearGradient(0, rect.top(), 0, rect.bottom())
        top = QColor(surface)
        bottom = QColor(panel)
        if mode == 'light':
            top = top.lighter(105)
            bottom = bottom.lighter(102)
            top.setAlpha(252)
            bottom.setAlpha(246)
        else:
            top.setAlpha(244)
            bottom.setAlpha(240)
        grad.setColorAt(0, top)
        grad.setColorAt(1, bottom)
        painter.setBrush(grad)
        border = QColor(accent_soft)
        border.setAlpha((42 if mode == 'light' else 36) + int(42 * boost))
        painter.setPen(QPen(border, 1))
        painter.drawRoundedRect(rect, 22, 22)

        gloss = QRadialGradient(rect.width() * 0.35, rect.height() * 0.18, rect.width() * 0.8)
        glow = QColor(accent)
        glow.setAlpha((36 if mode == 'light' else 70) + int(30 * boost))
        gloss.setColorAt(0, glow)
        gloss.setColorAt(1, QColor(255, 255, 255, 0))
        painter.setBrush(gloss)
        painter.setPen(Qt.NoPen)
        painter.drawRoundedRect(rect.adjusted(4, 4, -4, -4), 18, 18)

        if boost > 0:
            hover_fill = QColor(accent)
            hover_fill.setAlpha(int(30 * boost))
            painter.setBrush(hover_fill)
            painter.drawRoundedRect(rect.adjusted(5, 5, -5, -5), 18, 18)

        if self._sheen > 0:
            sweep_center = rect.left() + (rect.width() + rect.width() * 0.55) * self._sheen - rect.width() * 0.25
            sheen = QLinearGradient(sweep_center - 80, rect.top(), sweep_center + 100, rect.bottom())
            sheen.setColorAt(0.0, QColor(255, 255, 255, 0))
            highlight = QColor(accent)
            highlight.setAlpha(92)
            sheen.setColorAt(0.5, highlight)
            sheen.setColorAt(1.0, QColor(255, 255, 255, 0))
            painter.setBrush(sheen)
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(rect.adjusted(4, 4, -4, -4), 18, 18)


class HudOverlay(QWidget):
    """覆盖在页面上的 HUD 装饰层。

    这个控件只负责画轻量的扫描线、角落坐标和数据流动点，
    不参与业务逻辑，也不会拦截鼠标事件。
    """

    def __init__(self, target, accent='#35dfff'):
        super().__init__(target)
        self._target = target
        self._accent = QColor(accent)
        self._tick = 0
        self.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.setAttribute(Qt.WA_StyledBackground, False)
        self.setAutoFillBackground(False)
        if _headless_runtime():
            self.hide()
            self._timer = None
            return
        target.installEventFilter(self)
        self.setGeometry(target.rect())
        self.raise_()
        self._timer = QTimer(self)
        self._timer.setInterval(220)
        self._timer.timeout.connect(self._advance)
        self._timer.start()

    def _advance(self):
        self._tick = (self._tick + 1) % 10000
        self.update()

    def eventFilter(self, watched, event):
        if watched is self._target and event.type() in (QEvent.Resize, QEvent.Show):
            self.setGeometry(self._target.rect())
            self.raise_()
        return super().eventFilter(watched, event)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect().adjusted(8, 8, -8, -8)
        if rect.width() <= 0 or rect.height() <= 0:
            return
        painter.setPen(Qt.NoPen)
        for idx in range(5):
            x = rect.left() + ((idx * 137 + self._tick * (2 + idx % 3)) % max(rect.width(), 1))
            y = rect.top() + ((idx * 71 + self._tick * (1 + idx % 2)) % max(rect.height(), 1))
            radius = 2 + (idx % 2)
            painter.setBrush(QColor(67, 216, 255, 38 if idx % 3 else 72))
            painter.drawEllipse(int(x), int(y), radius * 2, radius * 2)

    def cleanup(self):
        if getattr(self, '_timer', None) is not None and self._timer.isActive():
            self._timer.stop()


def _apply_shadow(widget, blur=28, alpha=42, y_offset=8):
    effect = QGraphicsDropShadowEffect(widget)
    effect.setBlurRadius(blur)
    effect.setOffset(0, y_offset)
    effect.setColor(QColor(92, 69, 46, alpha))
    widget.setGraphicsEffect(effect)
    return effect


def polish_glass_page(widget):
    if widget is None:
        return []
    shadows = []
    widget.setAttribute(Qt.WA_StyledBackground, True)
    seen = set()
    for child_type in (QGroupBox, QTableWidget, QTextEdit, QTextBrowser, QListWidget, QTabWidget):
        for child in widget.findChildren(child_type, options=Qt.FindDirectChildrenOnly):
            if id(child) in seen:
                continue
            seen.add(id(child))
            child.setProperty('glass', True)
            try:
                child.style().unpolish(child)
                child.style().polish(child)
            except (RuntimeError, AttributeError):
                pass
            shadows.append(_apply_shadow(child, blur=24, alpha=28, y_offset=6))
    for panel in widget.findChildren(QFrame, options=Qt.FindDirectChildrenOnly):
        name = panel.objectName().lower()
        if 'panel' in name or 'card' in name:
            panel.setProperty('glass', True)
            shadows.append(_apply_shadow(panel, blur=26, alpha=26, y_offset=6))
    return shadows


def polish_menu(menu):
    if menu is None:
        return None
    tokens = theme_palette()
    panel_bg = tokens.get('panel_bg', 'rgba(5,18,35,0.97)')
    accent = tokens.get('accent', '#28c9ff')
    text_main = tokens.get('text_main', '#dff0ff')
    surface = tokens.get('surface', 'rgba(9,29,54,0.92)')
    menu.setStyleSheet(
        f"QMenu{{background:{panel_bg};color:{text_main};border:1px solid rgba(63,159,255,0.22);"
        "border-radius:14px;padding:8px;}}"
        "QMenu::item{padding:9px 18px;border-radius:10px;font-size:13px;}"
        f"QMenu::item:selected{{background:{surface};color:#ffffff;}}"
        f"QMenu::separator{{height:1px;background:{accent};margin:5px 8px;}}"
    )
    return menu


def create_menu_button(text, parent=None, width=96, height=34):
    btn = HoverLiftButton(text, parent)
    btn.setFixedSize(width, height)
    return btn


def polish_message_box(msg_box):
    if msg_box is None:
        return None
    applier = getattr(msg_box, 'apply_message_box_chrome', None)
    if callable(applier):
        applier()
    return msg_box


def localize_dialog_buttons(button_box):
    if button_box is None:
        return None
    mapping = {
        QDialogButtonBox.Ok: '确定',
        QDialogButtonBox.Cancel: '取消',
        QDialogButtonBox.Yes: '继续',
        QDialogButtonBox.No: '取消',
        QDialogButtonBox.Close: '关闭',
        QDialogButtonBox.Save: '保存',
        QDialogButtonBox.Apply: '应用',
    }
    for standard, text in mapping.items():
        button = button_box.button(standard)
        if button is not None:
            button.setText(text)
            button.setCursor(Qt.PointingHandCursor)
            button.setMinimumHeight(38)
    return button_box


def polish_dialog_window(dialog, min_width=None, min_height=None):
    if dialog is None:
        return None
    tokens = theme_palette()
    panel_bg = tokens.get('panel_bg', 'rgba(5,18,35,0.98)')
    input_bg = tokens.get('input_bg', 'rgba(7,24,44,0.92)')
    text_main = tokens.get('text_main', '#eaf6ff')
    text_muted = tokens.get('text_muted', '#dff0ff')
    accent = tokens.get('accent', '#28c9ff')
    surface = tokens.get('surface', 'rgba(8,29,54,0.96)')
    if min_width is not None:
        dialog.setMinimumWidth(int(min_width))
    if min_height is not None:
        dialog.setMinimumHeight(int(min_height))
    dialog.setAttribute(Qt.WA_StyledBackground, True)
    dialog.setStyleSheet(
        f"QDialog{{background:{panel_bg};color:{text_main};border:1px solid rgba(78,178,255,0.22);border-radius:18px;}}"
        f"QLabel{{color:{text_main};background:transparent;font-size:13px;}}"
        f"QLineEdit,QTextEdit,QComboBox,QTreeWidget{{background:{input_bg};color:{text_main};"
        "border:1px solid rgba(78,178,255,0.18);border-radius:12px;padding:8px 10px;font-size:13px;}"
        f"QLineEdit:focus,QTextEdit:focus,QComboBox:focus{{border:1px solid {accent};}}"
        f"QRadioButton{{color:{text_muted};font-size:13px;padding:4px 0;background:transparent;}}"
        f"QHeaderView::section{{background:{surface};color:{accent};border:none;padding:8px;font-weight:700;}}"
        "QDialogButtonBox QPushButton{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 rgba(24,170,255,0.94),"
        "stop:0.55 rgba(15,103,237,0.96),stop:1 rgba(7,47,124,0.98));color:#eff8ff;border:1px solid rgba(100,215,255,0.34);"
        "border-radius:12px;padding:9px 20px;font-weight:700;min-width:98px;min-height:38px;}"
        "QDialogButtonBox QPushButton:hover{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 rgba(51,186,255,0.96),"
        "stop:0.55 rgba(24,122,255,0.98),stop:1 rgba(10,62,150,1.0));}"
    )
    for button_box in dialog.findChildren(QDialogButtonBox):
        localize_dialog_buttons(button_box)
    return dialog


class _FallbackAmbient(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._tick = 0
        self._timer_id = None
        self._cleaned_up = False
        if not _headless_runtime():
            self._start_timer()

    def _start_timer(self):
        if self._timer_id is None:
            self._timer_id = self.startTimer(20)

    def cleanup(self):
        if self._cleaned_up:
            return
        self._cleaned_up = True
        if self._timer_id is not None:
            try:
                self.killTimer(self._timer_id)
            except RuntimeError:
                pass
            self._timer_id = None

    def closeEvent(self, event):
        self.cleanup()
        super().closeEvent(event)

    def timerEvent(self, event):
        self._tick += 1
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        grad = QLinearGradient(0, 0, self.width(), self.height())
        grad.setColorAt(0, QColor(3, 10, 20))
        grad.setColorAt(0.45, QColor(5, 18, 36))
        grad.setColorAt(1, QColor(2, 7, 15))
        painter.fillRect(self.rect(), grad)
        for idx in range(5):
            radius = 120 + idx * 32 + 12 * math.sin(self._tick / 20 + idx)
            cx = self.width() * (0.14 + idx * 0.18)
            cy = self.height() * (0.18 + (idx % 3) * 0.19)
            glow = QRadialGradient(cx, cy, radius)
            glow.setColorAt(0, QColor(40, 130, 255, 36))
            glow.setColorAt(0.45, QColor(28, 228, 255, 18))
            glow.setColorAt(1, QColor(20, 110, 255, 0))
            painter.setBrush(glow)
            painter.setPen(Qt.NoPen)
            painter.drawEllipse(int(cx - radius), int(cy - radius), int(radius * 2), int(radius * 2))
        for idx in range(48):
            x = (idx * 57 + self._tick * (1 + idx % 3)) % max(self.width(), 1)
            y = (idx * 31 + self._tick * (2 + idx % 5)) % max(self.height(), 1)
            size = 2 + (idx % 3)
            painter.setBrush(QColor(108, 224, 255, 110 if idx % 5 else 180))
            painter.drawEllipse(int(x), int(y), size, size)


class VispyAmbientBackground(QWidget):
    """统一的粒子科技背景。

    这次不再绘制旧的线框连接图，而是改成更偏高科技感的粒子漂浮、脉冲和光晕。
    如果 vispy/OpenGL 不可用，会自动回退到轻量版粒子背景。
    """
    def __init__(self, parent=None, density=22, prefer_fallback=False):
        super().__init__(parent)
        self._density = max(4, min(int(density), 10))
        self._np = None
        self._vispy_app = None
        self._vispy_scene = None
        self._canvas = None
        self._cleaned_up = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        if _headless_runtime():
            placeholder = QWidget(self)
            placeholder.setAttribute(Qt.WA_TransparentForMouseEvents, True)
            layout.addWidget(placeholder)
            return
        if prefer_fallback or not vispy_allowed():
            layout.addWidget(_FallbackAmbient(self))
            return

        modules = _load_vispy_modules()
        if modules is None:
            layout.addWidget(_FallbackAmbient(self))
            return
        from qt_compat import vispy_app_name
        self._np = modules['np']
        self._vispy_app = modules['app']
        self._vispy_scene = modules['scene']
        self._vispy_app.use_app(vispy_app_name())
        self._theta = 0.0
        self._canvas = self._vispy_scene.SceneCanvas(keys=None, show=False, bgcolor=(0, 0, 0, 0))
        layout.addWidget(self._canvas.native)
        self.view = self._canvas.central_widget.add_view()
        self.view.camera = 'panzoom'
        self.view.camera.set_range(x=(-1.3, 1.3), y=(-1.1, 1.1), margin=0)
        self.view.camera.interactive = False
        self.particles = self._vispy_scene.visuals.Markers(parent=self.view.scene)
        self.pulses = self._vispy_scene.visuals.Markers(parent=self.view.scene)
        self.timer = self._vispy_app.Timer(interval=1 / 18.0, connect=self._update_scene, start=True)
        self._update_scene(None)

    def cleanup(self):
        if self._cleaned_up:
            return
        self._cleaned_up = True
        if hasattr(self, 'timer') and self.timer is not None:
            try:
                self.timer.stop()
            except (RuntimeError, AttributeError):
                pass
            self.timer = None
        fallback = self.findChild(_FallbackAmbient)
        if fallback is not None:
            try:
                fallback.cleanup()
            except (RuntimeError, AttributeError):
                pass
        if getattr(self, '_canvas', None) is not None:
            try:
                self._canvas.close()
            except (RuntimeError, AttributeError):
                pass
            self._canvas = None

    def closeEvent(self, event):
        self.cleanup()
        super().closeEvent(event)

    def _update_scene(self, event):
        if self._canvas is None or self._np is None:
            return
        np = self._np
        self._theta += 0.01
        pts = []
        colors = []
        pulse_pts = []
        pulse_colors = []
        for i in range(self._density):
            angle = self._theta * (0.42 + i * 0.012) + i * 0.37
            x = math.cos(angle * (1.1 + (i % 4) * 0.1)) * (0.2 + (i % 7) * 0.13)
            y = math.sin(angle * (0.8 + (i % 5) * 0.08)) * (0.16 + (i % 6) * 0.11)
            pts.append([x, y, 0.0])
            glow = 0.28 + 0.22 * (0.5 + 0.5 * math.sin(self._theta * 2.4 + i))
            colors.append((0.16, 0.72 + (i % 3) * 0.08, 1.0, glow))
            if i % 4 == 0:
                pulse_pts.append([x, y, 0.0])
                pulse_colors.append((0.34, 0.92, 1.0, 0.07 + 0.05 * math.sin(self._theta * 2.2 + i)))
        pts_np = np.array(pts, dtype=np.float32)
        colors_np = np.array(colors, dtype=np.float32)
        self.particles.set_data(pos=pts_np, face_color=colors_np, size=8 + 3 * np.sin(self._theta * 1.8), edge_width=0)
        if pulse_pts:
            pulse_np = np.array(pulse_pts, dtype=np.float32)
            pulse_colors_np = np.array(pulse_colors, dtype=np.float32)
            self.pulses.set_data(pos=pulse_np, face_color=pulse_colors_np, size=22 + 7 * np.cos(self._theta * 1.3), edge_width=0)
        self._canvas.update()
