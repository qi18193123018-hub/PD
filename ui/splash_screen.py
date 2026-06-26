"""统一启动页。

在程序首次启动和登录后的工作区加载阶段复用同一套轻量启动界面。
"""

import math
import os
import time
from collections import deque

import numpy as np
from qt_compat import Qt
from qt_compat import QColor, QPainter, QRadialGradient
from qt_compat import QApplication, QFrame, QHBoxLayout, QLabel, QPlainTextEdit, QProgressBar, QVBoxLayout, QWidget
from theme import theme_palette

try:
    from vispy import app, scene
    from vispy.color import Color
    HAS_VISPY = True
except ImportError:
    HAS_VISPY = False


def _vispy_allowed():
    if not HAS_VISPY:
        return False
    platform = os.environ.get('QT_QPA_PLATFORM', '').lower()
    return platform not in {'offscreen', 'minimal'}


class _FallbackLoadingWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(180, 180)
        self._frame = 0
        self._timer_id = None
        self._cleaned_up = False
        self._start_timer()

    def _start_timer(self):
        if self._timer_id is None:
            self._timer_id = self.startTimer(16)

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
        self._frame += 1
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        cx = self.width() / 2
        cy = self.height() / 2
        glow = QRadialGradient(cx, cy, 74)
        glow.setColorAt(0.0, QColor(154, 193, 255, 90))
        glow.setColorAt(1.0, QColor(154, 193, 255, 0))
        painter.setBrush(glow)
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(self.rect().center(), 74, 74)
        painter.setBrush(QColor(255, 255, 255, 220))
        painter.drawEllipse(self.rect().center(), 28, 28)
        painter.setPen(QColor(84, 105, 128))
        painter.drawText(int(cx - 10), int(cy + 5), 'PD')


class VispyLoadingWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(200, 200)
        self._cleaned_up = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        if not _vispy_allowed():
            layout.addWidget(_FallbackLoadingWidget(self))
            self._canvas = None
            return

        from qt_compat import vispy_app_name
        app.use_app(vispy_app_name())
        self._theta = 0.0
        self._canvas = scene.SceneCanvas(keys=None, show=False, bgcolor=(0, 0, 0, 0), size=(200, 200))
        layout.addWidget(self._canvas.native)

        self.view = self._canvas.central_widget.add_view()
        self.view.camera = 'panzoom'
        self.view.camera.set_range(x=(-1.2, 1.2), y=(-1.2, 1.2), margin=0)
        self.view.camera.interactive = False

        self.ring = scene.visuals.Line(color=Color('#8cb8ff').rgba, width=4, method='gl', parent=self.view.scene)
        self.inner_ring = scene.visuals.Line(color=Color('#7de5d4').rgba, width=3, method='gl', parent=self.view.scene)
        self.orbit = scene.visuals.Markers(parent=self.view.scene)
        self.core = scene.visuals.Markers(parent=self.view.scene)

        self.timer = app.Timer(interval=1 / 60.0, connect=self._tick, start=True)
        self._tick(None)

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
        fallback = self.findChild(_FallbackLoadingWidget)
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

    def _arc_points(self, start, sweep, radius, steps=120):
        angles = np.linspace(start, start + sweep, steps, dtype=np.float32)
        x = np.cos(angles) * radius
        y = np.sin(angles) * radius
        z = np.zeros_like(x)
        return np.column_stack((x, y, z)).astype(np.float32)

    def _tick(self, event):
        if self._canvas is None:
            return
        self._theta += 0.055
        self.ring.set_data(pos=self._arc_points(self._theta, math.pi * 1.42, 0.78))
        self.inner_ring.set_data(pos=self._arc_points(-self._theta * 1.2, math.pi * 1.15, 0.52))

        orbit_points = []
        orbit_colors = []
        for idx in range(14):
            angle = self._theta * (1.5 + idx * 0.015) + idx * 0.42
            radius = 0.58 + (idx % 4) * 0.09
            orbit_points.append([math.cos(angle) * radius, math.sin(angle) * radius, 0.0])
            alpha = 0.25 + 0.05 * (idx % 5)
            orbit_colors.append((0.56, 0.74, 1.0, alpha))
        self.orbit.set_data(pos=np.array(orbit_points, dtype=np.float32), face_color=np.array(orbit_colors, dtype=np.float32), size=10, edge_width=0)
        pulse = 22 + 6 * (1 + math.sin(self._theta * 2.4))
        self.core.set_data(pos=np.array([[0.0, 0.0, 0.0]], dtype=np.float32), face_color=np.array([(1.0, 1.0, 1.0, 0.95)], dtype=np.float32), size=pulse, edge_color=np.array([(0.48, 0.83, 0.96, 0.55)], dtype=np.float32), edge_width=3)
        self._canvas.update()


class SplashScreen(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(860, 520)
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self._progress = 0
        self._log_lines = deque(maxlen=120)
        self._build_ui()

    def _build_ui(self):
        palette = theme_palette()
        accent = palette.get('accent', '#28c9ff')
        accent_soft = palette.get('accent_soft', 'rgba(40, 201, 255, 0.72)')
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        shell = QFrame()
        shell.setStyleSheet(
            'background-color:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 rgba(6,18,35,246),stop:1 rgba(10,26,48,244));'
            'border:none;border-radius:28px;'
        )
        root.addWidget(shell)

        body = QHBoxLayout(shell)
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)

        left = QFrame()
        left.setFixedWidth(295)
        left.setStyleSheet(
            'background-color:qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 rgba(8,28,53,245),stop:1 rgba(14,38,68,242));'
            'border-top-left-radius:28px;border-bottom-left-radius:28px;'
        )
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(28, 26, 28, 26)
        left_layout.setSpacing(14)

        dots = QHBoxLayout()
        for color in ('#ff5f57', '#ffbd2f', '#28c840'):
            dot = QLabel()
            dot.setFixedSize(12, 12)
            dot.setStyleSheet(f'background:{color};border-radius:6px;')
            dots.addWidget(dot)
        dots.addStretch()
        left_layout.addLayout(dots)

        product = QLabel('钓鱼链接\n检测系统')
        product.setStyleSheet('color:#ecf8ff;font-size:28px;font-weight:800;border:none;background:transparent;')
        left_layout.addWidget(product)
        left_layout.addStretch()
        self.loading_widget = VispyLoadingWidget()
        left_layout.addWidget(self.loading_widget, alignment=Qt.AlignCenter)
        left_layout.addStretch()
        body.addWidget(left)

        right = QFrame()
        right.setStyleSheet('QFrame{background:transparent;border-top-right-radius:28px;border-bottom-right-radius:28px;}')
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(30, 30, 30, 24)
        right_layout.setSpacing(12)
        self.status_label = QLabel('系统正在启动...')
        self.status_label.setStyleSheet('color:#eef8ff;font-size:28px;font-weight:800;border:none;background:transparent;')
        right_layout.addWidget(self.status_label)
        self.detail_label = QLabel('正在准备检测器和界面资源。')
        self.detail_label.setWordWrap(True)
        self.detail_label.setStyleSheet('color:#86b6d8;font-size:13px;border:none;background:transparent;')
        right_layout.addWidget(self.detail_label)

        progress_row = QHBoxLayout()
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(12)
        self.progress_bar.setStyleSheet(
            'QProgressBar{border:none;border-radius:6px;background:rgba(255,255,255,20);}'
            f'QProgressBar::chunk{{border-radius:6px;background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {accent},stop:1 #82e4d5);}}'
        )
        progress_row.addWidget(self.progress_bar, 1)
        self.progress_text = QLabel('0%')
        self.progress_text.setFixedWidth(48)
        self.progress_text.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.progress_text.setStyleSheet('color:#86b6d8;font-size:12px;font-weight:700;border:none;background:transparent;')
        progress_row.addWidget(self.progress_text)
        right_layout.addLayout(progress_row)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.log_view.setStyleSheet(
            'QPlainTextEdit{border:none;border-radius:18px;background:rgba(6,18,35,132);'
            'color:#dff3ff;padding:14px;font-family:Consolas,"Courier New",monospace;font-size:11px;}'
        )
        right_layout.addWidget(self.log_view, 1)
        body.addWidget(right, 1)

    def set_progress(self, value):
        value = max(0, min(100, int(value)))
        self._progress = value
        self.progress_bar.setValue(value)
        self.progress_text.setText(f'{value}%')

    def append_log(self, text):
        if not text:
            return
        timestamp = time.strftime('%H:%M:%S')
        self._log_lines.append(f'[{timestamp}] {text}')
        self.log_view.setPlainText('\n'.join(self._log_lines))
        self.log_view.verticalScrollBar().setValue(self.log_view.verticalScrollBar().maximum())

    def update_status(self, message, detail='', progress=None, log=None):
        if message:
            self.status_label.setText(message)
        if detail:
            self.detail_label.setText(detail)
        if progress is None:
            progress = min(self._progress + 8, 95)
        self.set_progress(progress)
        self.append_log(log or f'{message} - {detail}'.strip(' -'))
        QApplication.processEvents()

    def cleanup(self):
        if hasattr(self, 'loading_widget') and self.loading_widget is not None:
            try:
                self.loading_widget.cleanup()
            except (RuntimeError, AttributeError):
                pass

    def closeEvent(self, event):
        self.cleanup()
        super().closeEvent(event)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        glow = QRadialGradient(self.width() * 0.82, self.height() * 0.48, 340)
        glow.setColorAt(0.0, QColor(154, 193, 255, 32))
        glow.setColorAt(1.0, QColor(154, 193, 255, 0))
        painter.setBrush(glow)
        painter.setPen(Qt.NoPen)
        painter.drawEllipse(int(self.width() * 0.82 - 340), int(self.height() * 0.48 - 340), 680, 680)
