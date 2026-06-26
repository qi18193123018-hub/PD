"""Statistics page.
Shows detection trends, risk distribution, engine hits, and details.
"""
import csv
import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta

from qt_compat import QEasingCurve, QPropertyAnimation, QTimer, Qt, pyqtProperty, pyqtSignal
from qt_compat import QColor, QPainter, QPen
from qt_compat import (
    QAbstractItemView,
    QButtonGroup,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QListView,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from theme import _color_from_token, apply_glass_shadow, normalize_stylesheet, polish_combo_popup_view, theme_palette
from visual_effects import HudOverlay, localize_dialog_buttons, polish_dialog_window

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
_MPL_READY = False
_MPL_PYPLOT = None
_MPL_FIGURE = None
_HOVER_CANVAS_CLASS = None


def _token_qcolor(value, fallback):
    try:
        return _color_from_token(value, fallback)
    except Exception:
        color = QColor(str(value or fallback))
        if not color.isValid():
            color = QColor(fallback)
        return color


def _mpl_rgba(value, fallback, alpha=None):
    color = _token_qcolor(value, fallback)
    if alpha is not None:
        color.setAlpha(int(alpha))
    return (color.redF(), color.greenF(), color.blueF(), color.alphaF())


def _ensure_matplotlib_runtime():
    global _MPL_READY, _MPL_PYPLOT, _MPL_FIGURE, _HOVER_CANVAS_CLASS
    if _MPL_READY:
        return

    import matplotlib as matplotlib_module

    try:
        matplotlib_module.use('qtagg')
    except Exception:
        pass

    import matplotlib.pyplot as pyplot_module
    from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
    from matplotlib.figure import Figure as MatplotlibFigure

    pyplot_module.rcParams['font.sans-serif'] = ['Microsoft YaHei', 'Segoe UI']
    pyplot_module.rcParams['axes.unicode_minus'] = False

    class HoverFigureCanvas(FigureCanvasQTAgg):
        def __init__(self, figure):
            super().__init__(figure)
            self.setMouseTracking(True)
            self.setStyleSheet('background:rgba(5, 18, 35, 199);border:none;border-radius:20px;')

        def wheelEvent(self, event):
            parent = self.parentWidget()
            while parent is not None and not isinstance(parent, QScrollArea):
                parent = parent.parentWidget()
            if parent is not None and parent.verticalScrollBar() is not None:
                delta = event.angleDelta().y()
                step = 72 if delta < 0 else -72
                parent.verticalScrollBar().setValue(parent.verticalScrollBar().value() + step)
                event.accept()
                return
            event.ignore()

    _MPL_PYPLOT = pyplot_module
    _MPL_FIGURE = MatplotlibFigure
    _HOVER_CANVAS_CLASS = HoverFigureCanvas
    _MPL_READY = True


class HoverCard(QFrame):
    clicked = pyqtSignal()

    def __init__(self, title, value='0', parent=None):
        super().__init__(parent)
        self._hover = 0.0
        self._active = 0.0
        self._anim = QPropertyAnimation(self, b'hoverProgress', self)
        self._anim.setDuration(180)
        self._anim.setEasingCurve(QEasingCurve.OutCubic)
        self._active_anim = QPropertyAnimation(self, b'activeProgress', self)
        self._active_anim.setDuration(220)
        self._active_anim.setEasingCurve(QEasingCurve.OutCubic)
        self.setMinimumHeight(118)
        self.setCursor(Qt.PointingHandCursor)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(6)
        self.title_label = QLabel(title)
        self.title_label.setStyleSheet('color:#8ccfff;font-size:12px;font-weight:700;')
        layout.addWidget(self.title_label)
        self.value_label = QLabel(value)
        self.value_label.setStyleSheet('color:#eef8ff;font-size:28px;font-weight:800;')
        layout.addWidget(self.value_label)
        self.hint_label = QLabel('实时指标')
        self.hint_label.setStyleSheet('color:#7ba4ca;font-size:11px;')
        layout.addWidget(self.hint_label)
        layout.addStretch()
        self.refresh_theme()

    def enterEvent(self, event):
        self._anim.stop(); self._anim.setStartValue(self._hover); self._anim.setEndValue(1.0); self._anim.start(); super().enterEvent(event)

    def leaveEvent(self, event):
        self._anim.stop(); self._anim.setStartValue(self._hover); self._anim.setEndValue(0.0); self._anim.start(); super().leaveEvent(event)

    def getHoverProgress(self):
        return self._hover

    def setHoverProgress(self, value):
        self._hover = float(value)
        self.update()

    hoverProgress = pyqtProperty(float, getHoverProgress, setHoverProgress)

    def getActiveProgress(self):
        return self._active

    def setActiveProgress(self, value):
        self._active = float(value)
        self.update()

    activeProgress = pyqtProperty(float, getActiveProgress, setActiveProgress)

    def set_value(self, value, hint='实时指标'):
        self.value_label.setText(str(value))
        self.hint_label.setText(hint)

    def set_active(self, active, hint=None):
        self._active_anim.stop()
        self._active_anim.setStartValue(self._active)
        self._active_anim.setEndValue(1.0 if active else 0.0)
        self._active_anim.start()
        if hint is not None:
            self.hint_label.setText(hint)

    def refresh_theme(self):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        title_color = tokens.get('accent', '#20d6b5') if mode == 'dark' else tokens.get('text_muted', '#577089')
        self.title_label.setStyleSheet(f'color:{title_color};font-size:12px;font-weight:700;background:transparent;')
        self.value_label.setStyleSheet(
            f'color:{tokens.get("text_main", "#eef8ff")};font-size:28px;font-weight:800;background:transparent;'
        )
        self.hint_label.setStyleSheet(
            f'color:{tokens.get("text_muted", "#7ba4ca")};font-size:11px;background:transparent;'
        )
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        boost = self._hover
        active_boost = self._active
        rect = self.rect().adjusted(1, 1, -1, -1)
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        top = _token_qcolor(tokens.get('surface', tokens.get('panel_bg')), '#10263f')
        bottom = _token_qcolor(tokens.get('panel_bg', '#081426'), '#081426')
        border = _token_qcolor(tokens.get('accent', '#20d6b5'), '#20d6b5')
        if mode == 'light':
            top = top.lighter(106)
            bottom = bottom.lighter(103)
            top.setAlpha(252)
            bottom.setAlpha(246)
        else:
            top.setAlpha(235 + int(10 * boost))
            bottom.setAlpha(232 + int(8 * boost))
        painter.setBrush(top)
        border.setAlpha((40 if mode == 'light' else 28) + int(24 * boost) + int(42 * active_boost))
        painter.setPen(QPen(border, 1))
        painter.drawRoundedRect(rect, 20, 20)
        painter.fillRect(rect.adjusted(2, self.height() // 2, -2, -2), bottom)
        if boost > 0:
            hover_fill = _token_qcolor(tokens.get('accent_soft', '#20d6b5'), '#20d6b5')
            hover_fill.setAlpha(int((14 if mode == 'light' else 22) * boost))
            painter.setBrush(hover_fill)
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(rect.adjusted(4, 4, -4, -4), 18, 18)
        if active_boost > 0:
            active_fill = _token_qcolor(tokens.get('accent_soft', '#20d6b5'), '#20d6b5')
            active_fill.setAlpha(int((18 if mode == 'light' else 26) * active_boost))
            painter.setBrush(active_fill)
            painter.setPen(Qt.NoPen)
            painter.drawRoundedRect(rect.adjusted(6, 6, -6, -6), 16, 16)
            active_border = _token_qcolor(tokens.get('accent', '#20d6b5'), '#20d6b5')
            active_border.setAlpha(int(132 * active_boost))
            painter.setPen(QPen(active_border, 2))
            painter.drawRoundedRect(rect.adjusted(4, 4, -4, -4), 18, 18)
        super().paintEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mouseReleaseEvent(event)


class FilterChip(QLabel):
    def __init__(self, text='', parent=None):
        super().__init__(text, parent)
        self.hide()
        self.setStyleSheet(
            'QLabel{background:rgba(8, 29, 54, 224);color:#dff1ff;'
            'border:1px solid transparent;border-radius:14px;'
            'padding:6px 12px;font-size:12px;font-weight:700;}'
        )


class ExportChoiceDialog(QDialog):
    def __init__(self, mode='image', parent=None):
        super().__init__(parent)
        self.setWindowTitle('选择导出内容')
        self.setFixedSize(320, 220)
        polish_dialog_window(self, min_width=360, min_height=240)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(12)
        layout.addWidget(QLabel('请选择要导出的%s内容' % ('图片' if mode == 'image' else '数据')))
        self.group = QButtonGroup(self)
        for text, value in [('全部', 1), ('风险分布饼图', 2), ('引擎命中柱状', 3), ('用户活跃度图', 4)]:
            btn = QRadioButton(text)
            if value == 1:
                btn.setChecked(True)
            self.group.addButton(btn, value)
            layout.addWidget(btn)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        localize_dialog_buttons(buttons)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def get_choice(self):
        return self.group.checkedId()


class StatsPage(QWidget):
    """数据统计主页面"""
    stats_snapshot_ready = pyqtSignal(int, object)

    def __init__(self, username, role, parent=None):
        super().__init__(parent)
        self.username = username
        self.role = role
        self.parent = parent
        self._updating = False
        self._raw_rows = []
        self._current_filter = None
        self.risk_counts = {'': 0, ': 0, ': 0, '正常': 0}
        self.method_counts = {'离线': 0, '在线': 0, 'AI': 0, '其他': 0}
        self.user_detections = {}
        self._user_activity_chart_limit = 12
        self._user_activity_label_limit = 18
        self._detail_page_size = 200
        self._detail_page_index = 0
        self._detail_rows = []
        self._detail_total_count = 0
        self._detail_cache_key = None
        self._stats_total_detections = 0
        self._charts_ready = False
        self._charts_render_scheduled = False
        self._pending_chart_payload = None
        self._stats_loaded = False
        self._stats_load_scheduled = False
        self._detail_table_ready = False
        self._detail_refresh_scheduled = False
        self._stats_request_seq = 0
        self._hidden_warm_requested = False
        self._canvas_shell_ready = False
        self._init_ui()
        self._apply_material_depth()
        self.refresh_theme_styles()
        self.load_user_list()
        self.stats_snapshot_ready.connect(self._apply_stats_snapshot)
        QTimer.singleShot(220, self._queue_initial_load)

    def _apply_material_depth(self):
        for card in getattr(self, 'cards', {}).values():
            apply_glass_shadow(card, blur_radius=24, alpha=48, y_offset=6)
        for widget in (
            getattr(self, 'canvas_pie', None),
            getattr(self, 'canvas_bar', None),
            getattr(self, 'canvas_hbar', None),
            getattr(self, 'detail_table', None),
        ):
            if widget is not None:
                apply_glass_shadow(widget, blur_radius=18, alpha=30, y_offset=4)

    def refresh_theme_styles(self):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        accent = tokens.get('accent', '#28c9ff')
        accent_soft = tokens.get('accent_soft', 'rgba(40, 201, 255, 184)')
        panel_bg = tokens.get('panel_bg', 'rgba(8, 20, 38, 199)')
        surface = tokens.get('surface', panel_bg)
        header_bg = tokens.get('header_bg', panel_bg)
        text_main = tokens.get('text_main', '#eaf4ff')
        text_muted = tokens.get('text_muted', '#88a5c7')
        secondary_text = '#435b73' if mode == 'light' else '#b9d8eb'
        window_bg = tokens.get('window_bg', '#f3f7fb')
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setStyleSheet(f'background:{window_bg};')
        if hasattr(self, 'scroll_area'):
            self.scroll_area.setStyleSheet(
                f'QScrollArea{{background:transparent;border:none;}}'
                f'QScrollBar:vertical{{background:{panel_bg};width:12px;border-radius:6px;}}'
                f'QScrollBar::handle:vertical{{background:{accent_soft};border-radius:6px;min-height:28px;}}'
            )
        if hasattr(self, 'scroll_host'):
            self.scroll_host.setStyleSheet('background:transparent;border:none;')
        if hasattr(self, 'detail_table'):
            self.detail_table.setStyleSheet(
                f'QTableWidget{{background:{surface};color:{text_main};border:1px solid {accent_soft};border-radius:16px;'
                f'gridline-color:rgba(255, 255, 255, 10);alternate-background-color:{surface if mode == "light" else panel_bg};'
                f'selection-background-color:{accent_soft};selection-color:#ffffff;font-size:13px;}}'
                f'QTableWidget::item{{padding:8px 10px;}}'
                f'QTableWidget::item:selected{{background:{accent_soft};color:#ffffff;}}'
                f'QHeaderView::section{{background:{header_bg};color:{accent};border:none;padding:10px;font-weight:800;}}'
                f'QTableCornerButton::section{{background:{header_bg};border:none;}}'
            )
        if hasattr(self, 'filter_hint'):
            self.filter_hint.setStyleSheet(f'color:{secondary_text};font-size:12px;font-weight:700;')
        for chip in (getattr(self, 'chart_chip', None), getattr(self, 'scope_chip', None)):
            if chip is None:
                continue
            chip.setStyleSheet(
                f'QLabel{{background:{surface};color:{text_main};border:1px solid {accent_soft};'
                'border-radius:14px;padding:6px 12px;font-size:12px;font-weight:700;}'
            )
        if hasattr(self, 'detail_title'):
            self.detail_title.setStyleSheet(f'color:{text_main};font-size:16px;font-weight:800;padding-top:6px;')
        for label in (
            getattr(self, 'detail_page_hint', None),
            getattr(self, 'detail_jump_label', None),
        ):
            if label is not None:
                label.setStyleSheet(f'color:{secondary_text};font-size:12px;font-weight:700;')
        if hasattr(self, 'detail_page_label'):
            self.detail_page_label.setStyleSheet(f'color:{text_main};font-size:12px;font-weight:800;padding:0 6px;')
        for shell in (getattr(self, 'pie_shell', None), getattr(self, 'bar_shell', None), getattr(self, 'hbar_shell', None)):
            if shell is not None:
                shell.setStyleSheet(f'background:{surface if mode == "light" else panel_bg};border:1px solid {accent_soft};border-radius:20px;')
        for canvas in (getattr(self, 'canvas_pie', None), getattr(self, 'canvas_bar', None), getattr(self, 'canvas_hbar', None)):
            if canvas is not None:
                canvas.setStyleSheet(f'background:{surface if mode == "light" else panel_bg};border:none;border-radius:20px;')
        for card in getattr(self, 'cards', {}).values():
            refresh = getattr(card, 'refresh_theme', None)
            if callable(refresh):
                refresh()
        for button in self.findChildren(QPushButton):
            button.update()
        for combo in self.findChildren(QComboBox):
            self._polish_combo(combo, tokens)
        for spin in self.findChildren(QSpinBox):
            self._polish_jump_spin(spin, tokens)
        for widget in self.findChildren(QWidget):
            if isinstance(widget, QFrame):
                widget.update()
        if self._stats_loaded and self._pending_chart_payload:
            QTimer.singleShot(0, lambda: self._queue_chart_render(immediate=True))

    def _init_ui(self):
        outer_layout = QVBoxLayout(self)
        outer_layout.setSpacing(0)
        outer_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea(self)
        self.scroll_area = scroll
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setStyleSheet(
            'QScrollArea{background:transparent;border:none;}'
            'QScrollBar:vertical{background:rgba(6, 22, 42, 235);width:12px;border-radius:6px;}'
            'QScrollBar::handle:vertical{background:rgba(86, 223, 255, 115);border-radius:6px;min-height:28px;}'
        )
        outer_layout.addWidget(scroll)

        host = QWidget()
        self.scroll_host = host
        host.setAttribute(Qt.WA_StyledBackground, True)
        scroll.setWidget(host)

        layout = QVBoxLayout(host)
        layout.setSpacing(10)
        layout.setContentsMargins(10, 8, 10, 10)

        controls_panel = QVBoxLayout()
        controls = QHBoxLayout()
        controls.setSpacing(8)
        controls.addWidget(self._label('时间范围'))
        self.time_combo = self._combo(['今天', '最近7天', '最近30天', '最近90天', '全部'])
        self.time_combo.blockSignals(True)
        self.time_combo.setCurrentIndex(4)
        self.time_combo.blockSignals(False)
        self.time_combo.currentTextChanged.connect(self.on_filter_changed)
        controls.addWidget(self.time_combo)

        if self.role in ('admin', 'super_admin'):
            controls.addWidget(self._label('用户'))
            self.user_combo = self._combo([])
            self.user_combo.addItem('全部用户', 'all')
            self.user_combo.currentIndexChanged.connect(self.on_filter_changed)
            controls.addWidget(self.user_combo)
            controls.addWidget(self._label('角色'))
            self.role_combo = self._combo([])
            self.role_combo.addItem('全部角色', 'all')
            self.role_combo.addItem('普通用', 'user')
            if self.role == 'super_admin':
                self.role_combo.addItem('管理', 'admin')
                self.role_combo.addItem('超级管理', 'super_admin')
            self.role_combo.currentIndexChanged.connect(self.on_filter_changed)
            controls.addWidget(self.role_combo)

        self.filter_hint = QLabel('点击图表可联动筛选下方明细，查看控制台中的风险分布轨')
        self.filter_hint.setWordWrap(True)
        self.filter_hint.setStyleSheet('color:#b8d8f5;font-size:12px;font-weight:700;')
        controls_panel.addLayout(controls)
        controls_panel.addWidget(self.filter_hint)

        action_row = QHBoxLayout()
        action_row.setSpacing(8)
        btn_style = (
            f'QPushButton{{'
            f'background:rgba(8, 28, 53, 0.92);color:#eef8ff;border:1px solid rgba(90,208,255,0.3);'
            f'border-radius:10px;padding:8px 18px;font-size:13px;font-weight:600;'
            f'}}'
            f'QPushButton:hover{{background:rgba(40,201,255,0.15);border-color:#28c9ff;}}'
            f'QPushButton:pressed{{background:rgba(40,201,255,0.25);}}'
            f'QPushButton:disabled{{color:#4a6a82;background:rgba(8,20,38,0.5);}}'
        )
        self.clear_filter_btn = QPushButton('清除筛')
        self.clear_filter_btn.setStyleSheet(btn_style)
        self.clear_filter_btn.setMinimumHeight(34)
        self.clear_filter_btn.clicked.connect(self.clear_chart_filter)
        action_row.addWidget(self.clear_filter_btn)
        self.refresh_btn = QPushButton('刷新')
        self.refresh_btn.setStyleSheet(btn_style)
        self.refresh_btn.setMinimumHeight(34)
        self.refresh_btn.clicked.connect(self.load_stats)
        action_row.addWidget(self.refresh_btn)
        self.export_img_btn = QPushButton('导出图片')
        self.export_img_btn.setStyleSheet(btn_style)
        self.export_img_btn.setMinimumHeight(34)
        self.export_img_btn.clicked.connect(self.export_image)
        action_row.addWidget(self.export_img_btn)
        self.export_csv_btn = QPushButton('导出CSV')
        self.export_csv_btn.setStyleSheet(btn_style)
        self.export_csv_btn.setMinimumHeight(34)
        self.export_csv_btn.clicked.connect(self.export_csv)
        action_row.addWidget(self.export_csv_btn)
        controls_panel.addLayout(action_row)
        layout.addLayout(controls_panel)

        chip_row = QHBoxLayout()
        chip_row.setSpacing(8)
        self.scope_chip = FilterChip(parent=self)
        self.chart_chip = FilterChip(parent=self)
        chip_row.addWidget(self.scope_chip)
        chip_row.addWidget(self.chart_chip)
        chip_row.addStretch()
        layout.addLayout(chip_row)

        hud_row = QHBoxLayout()
        hud_row.setSpacing(8)
        for text in ('指标矩阵', '风险脉冲', '轨迹联动'):
            tag = QLabel(text)
            tag.setStyleSheet('background:rgba(8, 35, 68, 224);border:1px solid transparent;border-radius:10px;padding:4px 10px;color:#8de6ff;font-size:10px;font-weight:800;')
            hud_row.addWidget(tag)
        hud_row.addStretch()
        layout.addLayout(hud_row)

        card_layout = QGridLayout()
        card_layout.setSpacing(10)
        metrics = [
            ('total_detections', '总检测次数'), ('today_detections', '今日检测'), ('phishing_count', '风险链接'), ('normal_count', '安全链接'),
            ('keyword_count', '关键词总量'), ('blacklist_count', '高危特征'), ('whitelist_count', '白名单域'), ('avg_time', '平均耗时')
        ]
        self.card_filters = {
            'total_detections': None,
            'today_detections': None,
            'phishing_count': {'type': 'risk', 'value': ''},
            'normal_count': {'type': 'risk', 'value': '正常'},
            'keyword_count': {'type': 'engine', 'value': '离线'},
            'blacklist_count': {'type': 'risk', 'value': ''},
            'whitelist_count': {'type': 'risk', 'value': ''},
            'avg_time': {'type': 'engine', 'value': 'AI'},
        }
        self.cards = {}
        for index, (key, title) in enumerate(metrics):
            card = HoverCard(title)
            self.cards[key] = card
            card.clicked.connect(lambda _=False, card_key=key: self._handle_card_click(card_key))
            card_layout.addWidget(card, index // 4, index % 4)
        layout.addLayout(card_layout)

        charts_shell = QWidget()
        charts_shell.setStyleSheet('background:transparent;')
        layout.addWidget(charts_shell, 1)
        charts_layout = QVBoxLayout(charts_shell)
        charts_layout.setSpacing(12)
        charts_layout.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        self.pie_shell = QWidget()
        self.pie_shell.setMinimumHeight(320)
        self.pie_shell.setStyleSheet('background:rgba(5, 18, 35, 199);border:none;border-radius:20px;')
        self.pie_shell_layout = QVBoxLayout(self.pie_shell)
        self.pie_shell_layout.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.pie_shell, 1)
        self.bar_shell = QWidget()
        self.bar_shell.setMinimumHeight(320)
        self.bar_shell.setStyleSheet('background:rgba(5, 18, 35, 199);border:none;border-radius:20px;')
        self.bar_shell_layout = QVBoxLayout(self.bar_shell)
        self.bar_shell_layout.setContentsMargins(0, 0, 0, 0)
        row.addWidget(self.bar_shell, 1)
        charts_layout.addLayout(row)
        self.hbar_shell = QWidget()
        self.hbar_shell.setMinimumHeight(340)
        self.hbar_shell.setStyleSheet('background:rgba(5, 18, 35, 199);border:none;border-radius:20px;')
        self.hbar_shell_layout = QVBoxLayout(self.hbar_shell)
        self.hbar_shell_layout.setContentsMargins(0, 0, 0, 0)
        charts_layout.addWidget(self.hbar_shell)
        self.figure_pie = None
        self.canvas_pie = None
        self.figure_bar = None
        self.canvas_bar = None
        self.figure_hbar = None
        self.canvas_hbar = None

        self.detail_title = QLabel('检测明')
        self.detail_title.setStyleSheet('color:#eef8ff;font-size:16px;font-weight:800;padding-top:6px;')
        charts_layout.addWidget(self.detail_title)
        detail_toolbar = QHBoxLayout()
        detail_toolbar.setSpacing(8)
        self.detail_page_hint = QLabel('默认显示最新检测记')
        self.detail_page_hint.setStyleSheet('color:#b8d8f5;font-size:12px;font-weight:700;')
        detail_toolbar.addWidget(self.detail_page_hint)
        detail_toolbar.addStretch()
        self.detail_prev_btn = QPushButton('上一')
        self.detail_prev_btn.setStyleSheet(btn_style)
        self.detail_prev_btn.setMinimumHeight(34)
        self.detail_prev_btn.clicked.connect(lambda: self._change_detail_page(-1))
        self.detail_prev_btn.setEnabled(False)
        detail_toolbar.addWidget(self.detail_prev_btn)
        self.detail_page_label = QLabel('1 / 1')
        self.detail_page_label.setStyleSheet('color:#d9f2ff;font-size:12px;font-weight:800;padding:0 6px;')
        detail_toolbar.addWidget(self.detail_page_label)
        self.detail_next_btn = QPushButton('下一')
        self.detail_next_btn.setStyleSheet(btn_style)
        self.detail_next_btn.setMinimumHeight(34)
        self.detail_next_btn.clicked.connect(lambda: self._change_detail_page(1))
        self.detail_next_btn.setEnabled(False)
        detail_toolbar.addWidget(self.detail_next_btn)
        self.detail_jump_label = QLabel('跳至')
        self.detail_jump_label.setStyleSheet('color:#c8e8ff;font-size:12px;font-weight:700;')
        detail_toolbar.addWidget(self.detail_jump_label)
        self.detail_page_spin = QSpinBox()
        self.detail_page_spin.setRange(1, 1)
        self.detail_page_spin.setValue(1)
        self.detail_page_spin.setMinimumWidth(72)
        self.detail_page_spin.setMinimumHeight(36)
        detail_toolbar.addWidget(self.detail_page_spin)
        self._polish_jump_spin(self.detail_page_spin)
        self.detail_jump_btn = QPushButton('跳转')
        self.detail_jump_btn.setStyleSheet(btn_style)
        self.detail_jump_btn.setMinimumHeight(34)
        self.detail_jump_btn.clicked.connect(self._jump_to_detail_page)
        self.detail_jump_btn.setEnabled(False)
        detail_toolbar.addWidget(self.detail_jump_btn)
        self.detail_export_btn = QPushButton('导出当前明细')
        self.detail_export_btn.setStyleSheet(btn_style)
        self.detail_export_btn.setMinimumHeight(34)
        self.detail_export_btn.clicked.connect(self.export_filtered_details)
        self.detail_export_btn.setEnabled(False)
        detail_toolbar.addWidget(self.detail_export_btn)
        charts_layout.addLayout(detail_toolbar)
        self.detail_table = QTableWidget(0, 6)
        self.detail_table.setHorizontalHeaderLabels(['\u65f6\u95f4', 'URL', '\u98ce\u9669\u7b49\u7ea7', '\u7ed3\u679c', '\u68c0\u6d4b\u5f15\u64ce', '\u8017\u65f6'])
        self.detail_table.horizontalHeader().setStretchLastSection(True)
        self.detail_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.detail_table.horizontalHeader().setDefaultAlignment(Qt.AlignCenter)
        self.detail_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.detail_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.detail_table.setAlternatingRowColors(True)
        self.detail_table.setWordWrap(False)
        self.detail_table.setShowGrid(False)
        self.detail_table.setFrameShape(QFrame.NoFrame)
        self.detail_table.verticalHeader().setVisible(False)
        self.detail_table.verticalHeader().setDefaultSectionSize(38)
        self.detail_table.setMinimumHeight(360)
        self.detail_table.setStyleSheet(
            'QTableWidget{background:rgba(5, 18, 35, 245);color:#eaf6ff;border:none;'
            'border-radius:16px;gridline-color:rgba(59, 171, 255, 31);selection-background-color:rgba(38, 123, 255, 71);'
            'selection-color:#ffffff;alternate-background-color:rgba(9, 29, 54, 235);font-size:13px;}'
            'QHeaderView::section{background:rgba(16, 45, 78, 250);color:#9fdcff;border:none;'
            'padding:10px 8px;font-size:13px;font-weight:800;}'
            'QTableCornerButton::section{background:rgba(16, 45, 78, 250);border:none;}'
        )
        charts_layout.addWidget(self.detail_table, 1)

    def _label(self, text):
        label = QLabel(text)
        label.setStyleSheet('color:#c8e8ff;font-size:12px;font-weight:700;')
        return label

    def _combo(self, items):
        combo = QComboBox()
        combo.setMinimumWidth(120)
        combo.setMinimumHeight(40)
        combo.setView(QListView(combo))
        for item in items:
            combo.addItem(item)
        self._polish_combo(combo)
        return combo

    def _polish_combo(self, combo, tokens=None):
        if combo is None:
            return
        palette = tokens or theme_palette()
        accent = palette.get('accent', '#28c9ff')
        input_bg = palette.get('input_bg', 'rgba(9, 22, 40, 0.92)')
        panel_bg = palette.get('panel_bg', 'rgba(7, 18, 32, 0.96)')
        text_main = palette.get('text_main', '#eef8ff')
        combo.setStyleSheet(normalize_stylesheet(
            f"QComboBox{{background-color:{input_bg};color:{text_main};border:1px solid {accent};"
            "border-radius:14px;padding:8px 14px 8px 12px;font-size:13px;font-weight:700;}"
            f"QComboBox:hover{{background-color:{panel_bg};}}"
            f"QComboBox:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
            "QComboBox::drop-down{border:none;background:transparent;width:24px;}"
        ))
        polish_combo_popup_view(
            combo,
            combo.view(),
            background=panel_bg,
            border=accent,
            text=text_main,
            hover_background=panel_bg,
            selected_background=accent,
            radius=14,
            min_width=max(180, combo.minimumWidth()),
        )

    def _polish_jump_spin(self, spin, tokens=None):
        if spin is None:
            return
        palette = tokens or theme_palette()
        accent = palette.get('accent', '#28c9ff')
        input_bg = palette.get('input_bg', 'rgba(9, 22, 40, 0.92)')
        panel_bg = palette.get('panel_bg', 'rgba(7, 18, 32, 0.96)')
        text_main = palette.get('text_main', '#eef8ff')
        spin.setStyleSheet(normalize_stylesheet(
            f"QSpinBox{{background-color:{input_bg};color:{text_main};border:1px solid {accent};"
            "border-radius:14px;padding:8px 10px;font-size:13px;font-weight:700;}"
            f"QSpinBox:hover{{background-color:{panel_bg};}}"
            f"QSpinBox:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
            "QSpinBox::up-button,QSpinBox::down-button{background:transparent;border:none;width:18px;}"
        ))

    def _ensure_chart_canvases(self):
        _ensure_matplotlib_runtime()
        self._canvas_shell_ready = True
        if self.canvas_pie is None:
            self.figure_pie = _MPL_FIGURE(figsize=(7.2, 5.2), dpi=112)
            self.canvas_pie = _HOVER_CANVAS_CLASS(self.figure_pie)
            self.canvas_pie.setMinimumHeight(320)
            self.pie_shell_layout.addWidget(self.canvas_pie)
            apply_glass_shadow(self.canvas_pie, blur_radius=18, alpha=30, y_offset=4)
        if self.canvas_bar is None:
            self.figure_bar = _MPL_FIGURE(figsize=(7.2, 5.2), dpi=112)
            self.canvas_bar = _HOVER_CANVAS_CLASS(self.figure_bar)
            self.canvas_bar.setMinimumHeight(320)
            self.bar_shell_layout.addWidget(self.canvas_bar)
            apply_glass_shadow(self.canvas_bar, blur_radius=18, alpha=30, y_offset=4)
        if self.canvas_hbar is None:
            self.figure_hbar = _MPL_FIGURE(figsize=(13.2, 5.0), dpi=112)
            self.canvas_hbar = _HOVER_CANVAS_CLASS(self.figure_hbar)
            self.canvas_hbar.setMinimumHeight(340)
            self.hbar_shell_layout.addWidget(self.canvas_hbar)
            apply_glass_shadow(self.canvas_hbar, blur_radius=18, alpha=30, y_offset=4)

    def load_user_list(self):
        if self.role not in ('admin', 'super_admin'):
            return
        self.user_combo.blockSignals(True)
        self.user_combo.clear()
        self.user_combo.addItem('全部用户', 'all')
        selected_role = self.role_combo.currentData() if hasattr(self, 'role_combo') else 'all'
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            if self.role == 'admin':
                if selected_role in ('all', None):
                    cursor.execute("SELECT username FROM users WHERE role='user' OR username=? ORDER BY username", (self.username,))
                elif selected_role == 'user':
                    cursor.execute("SELECT username FROM users WHERE role='user' ORDER BY username")
                else:
                    cursor.execute("SELECT username FROM users WHERE username=? ORDER BY username", (self.username,))
            else:
                if selected_role in ('all', None):
                    cursor.execute('SELECT username FROM users ORDER BY username')
                else:
                    cursor.execute('SELECT username FROM users WHERE role=? ORDER BY username', (selected_role,))
            for (user_name,) in cursor.fetchall():
                self.user_combo.addItem(user_name, user_name)
            cursor.execute("SELECT COUNT(*) FROM detection_history WHERE username IS NULL OR TRIM(COALESCE(username, '')) = ''")
            system_rows = int(cursor.fetchone()[0] or 0)
            if system_rows > 0:
                self.user_combo.addItem('系统/未归', '__system__')
        self.user_combo.blockSignals(False)

    def get_date_range(self):
        today = datetime.now().date()
        mapping = {'今天': 0, '最近7天': 7, '最近30天': 30, '最近90天': 90}
        if self.time_combo.currentText() == '全部':
            return None, None
        return today - timedelta(days=mapping.get(self.time_combo.currentText(), 0)), today

    def get_filter_condition(self):
        conditions = []
        params = []
        start_date, end_date = self.get_date_range()
        if start_date and end_date:
            conditions.append('date(detection_time) BETWEEN ? AND ?')
            params.extend([start_date.isoformat(), end_date.isoformat()])
        if self.role in ('admin', 'super_admin'):
            selected_user = self.user_combo.currentData()
            selected_role = self.role_combo.currentData() if hasattr(self, 'role_combo') else 'all'
            if selected_user == '__system__':
                conditions.append('(detection_history.username IS NULL OR TRIM(COALESCE(detection_history.username, "")) = "")')
            elif selected_user != 'all':
                conditions.append('detection_history.username = ?')
                params.append(selected_user)
            elif selected_role != 'all':
                conditions.append('users.role = ?')
                params.append(selected_role)
            if self.role == 'admin':
                conditions.append("(users.role = 'user' OR detection_history.username = ? OR detection_history.username IS NULL OR TRIM(COALESCE(detection_history.username, '')) = '')")
                params.append(self.username)
        else:
            conditions.append('detection_history.username = ?')
            params.append(self.username)
        return (' AND '.join(conditions) if conditions else '1'), params

    def on_filter_changed(self):
        if self._updating:
            return
        self._updating = True
        if hasattr(self, 'role_combo'):
            self.load_user_list()
        self.clear_chart_filter(load=False)
        self._reset_detail_page()
        self.load_stats()
        self._updating = False

    def clear_chart_filter(self, load=True):
        from i18n import translate_literal_text
        self._current_filter = None
        self._reset_detail_page()
        self.filter_hint.setText(translate_literal_text('点击图表可联动筛选下方明细，查看控制台中的风险分布轨'))
        self.chart_chip.hide()
        self._refresh_card_emphasis()
        if load:
            self.populate_detail_table()

    def load_stats(self):
        where_clause, params = self.get_filter_condition()
        join_users = self.role in ('admin', 'super_admin')
        today_str = datetime.now().date().isoformat()
        self._stats_request_seq += 1
        request_seq = self._stats_request_seq

        def worker():
            snapshot = self._build_stats_snapshot(where_clause, list(params), join_users, today_str)
            self.stats_snapshot_ready.emit(request_seq, snapshot)

        threading.Thread(target=worker, daemon=True).start()

    def _queue_chart_render(self, immediate=False):
        if self._pending_chart_payload is None:
            return
        if immediate:
            self._render_pending_charts()
            return
        if not (self.isVisible() or self._charts_ready):
            return
        if self._charts_render_scheduled:
            return
        self._charts_render_scheduled = True
        QTimer.singleShot(0, self._render_pending_charts)

    def _render_pending_charts(self):
        self._charts_render_scheduled = False
        payload = self._pending_chart_payload
        if not payload:
            return
        self.draw_pie(payload.get('risk_counts') or {})
        self.draw_bar(payload.get('method_counts') or {})
        self.draw_hbar(payload.get('user_detections') or {})
        self._charts_ready = True

    def _queue_initial_load(self, delay_ms=0):
        if self._stats_loaded or self._stats_load_scheduled:
            return
        self._stats_load_scheduled = True

        def run():
            self._stats_load_scheduled = False
            if self._stats_loaded:
                return
            self.load_stats()

        QTimer.singleShot(delay_ms, run)

    def warm_up(self):
        self._hidden_warm_requested = True
        if not self._canvas_shell_ready:
            self._ensure_chart_canvases()
        if not self._stats_loaded:
            self.load_stats()
        self._queue_chart_render(immediate=True)
        self._queue_detail_refresh(immediate=True)

    def showEvent(self, event):
        super().showEvent(event)
        if not self._stats_loaded:
            self._queue_initial_load(delay_ms=320)
            return
        if self._pending_chart_payload is not None and not self._charts_ready:
            self._queue_chart_render(immediate=True)
        if self._raw_rows and not self._detail_table_ready:
            self._queue_detail_refresh(delay_ms=320)

    def _queue_detail_refresh(self, immediate=False, delay_ms=0):
        if immediate:
            self._render_detail_table()
            return
        if self._detail_refresh_scheduled:
            return
        self._detail_refresh_scheduled = True
        QTimer.singleShot(delay_ms, self._render_detail_table)

    def _render_detail_table(self):
        self._detail_refresh_scheduled = False
        self.populate_detail_table()
        self._detail_table_ready = True

    def _reset_detail_page(self):
        self._detail_page_index = 0
        self._detail_cache_key = None

    def _detail_page_count(self):
        page_size = max(1, int(self._detail_page_size or 200))
        total_count = max(0, int(self._detail_total_count or 0))
        return max(1, (total_count + page_size - 1) // page_size) if total_count else 1

    def _change_detail_page(self, delta):
        self._set_detail_page(int(self._detail_page_index or 0) + int(delta or 0))

    def _set_detail_page(self, page_index):
        page_count = self._detail_page_count()
        next_index = min(max(0, int(page_index or 0)), max(0, page_count - 1))
        if next_index == int(self._detail_page_index or 0):
            return
        self._detail_page_index = next_index
        self._detail_cache_key = None
        self.populate_detail_table()
        if self.detail_table.verticalScrollBar() is not None:
            self.detail_table.verticalScrollBar().setValue(0)
        self._refresh_card_emphasis()

    def _jump_to_detail_page(self):
        target_page = int(self.detail_page_spin.value() or 1) - 1
        self._set_detail_page(target_page)

    def _risk_filter_aliases(self, normalized_risk):
        aliases = {
            '高': ['高', '高风险', 'high'],
            '中': ['中', '中风险', 'medium', '未知', '未识别', '?', '??'],
            '低': ['低', '低风险', 'low'],
            '正常': ['正常', '安全', 'safe', 'normal'],
        }
        raw_values = aliases.get(str(normalized_risk or '').strip(), [str(normalized_risk or '').strip()])
        cleaned = []
        for item in raw_values:
            text = str(item or '').strip().lower()
            if text and text not in cleaned:
                cleaned.append(text)
        return cleaned or ['']

    def _build_detail_row(self, risk_level, detail_json, username, detection_time, duration, url, result):
        try:
            details = json.loads(detail_json or '{}')
        except (TypeError, ValueError):
            details = {}
        engines = details.get('used_engines', []) or []
        engine_labels = []
        if 'offline' in engines:
            engine_labels.append('离线')
        if 'online' in engines:
            engine_labels.append('在线')
        if 'ai' in engines:
            engine_labels.append('AI')
        if not engine_labels:
            engine_labels.append('其他')
        username_text = str(username).strip() if username is not None else ''
        return {
            'risk_level': self._normalize_risk(risk_level),
            'username': username_text or '系统/未归',
            'detection_time': str(detection_time),
            'duration': float(duration or 0.0),
            'url': url,
            'result': result,
            'engines': engine_labels,
        }

    def _detail_total_for_current_filter(self):
        if not self._current_filter:
            return int(self._stats_total_detections or len(self._raw_rows))
        filter_type = self._current_filter.get('type')
        filter_value = self._current_filter.get('value')
        if filter_type == 'risk':
            return int(self.risk_counts.get(filter_value, 0) or 0)
        if filter_type == 'engine':
            return int(self.method_counts.get(filter_value, 0) or 0)
        if filter_type == 'user':
            return int(self.user_detections.get(filter_value, 0) or 0)
        return len(self._raw_rows)

    def _build_filtered_detail_query_parts(self):
        where_clause, params = self.get_filter_condition()
        join_users = self.role in ('admin', 'super_admin')
        base_from = (
            'FROM detection_history LEFT JOIN users ON detection_history.username = users.username'
            if join_users else
            'FROM detection_history'
        )
        conditions = [f'({where_clause})'] if where_clause else ['1']
        query_params = list(params)
        filter_type = self._current_filter.get('type') if self._current_filter else None
        filter_value = self._current_filter.get('value') if self._current_filter else None

        if filter_type == 'user':
            if str(filter_value or '').strip() == '系统/未归':
                conditions.append("(detection_history.username IS NULL OR TRIM(COALESCE(detection_history.username, '')) = '')")
            else:
                conditions.append('detection_history.username = ?')
                query_params.append(filter_value)
        elif filter_type == 'engine':
            detail_expr = "COALESCE(detection_history.detail, '')"
            if filter_value == '离线':
                conditions.append(f"{detail_expr} LIKE ?")
                query_params.append('%"offline"%')
            elif filter_value == '在线':
                conditions.append(f"{detail_expr} LIKE ?")
                query_params.append('%"online"%')
            elif filter_value == 'AI':
                conditions.append(f"{detail_expr} LIKE ?")
                query_params.append('%"ai"%')
            else:
                conditions.append(
                    f"{detail_expr} NOT LIKE ? AND {detail_expr} NOT LIKE ? AND {detail_expr} NOT LIKE ?"
                )
                query_params.extend(['%"offline"%', '%"online"%', '%"ai"%'])
        elif filter_type == 'risk':
            aliases = self._risk_filter_aliases(filter_value)
            placeholders = ', '.join(['?'] * len(aliases))
            conditions.append(f"LOWER(TRIM(COALESCE(detection_history.risk_level, ''))) IN ({placeholders})")
            query_params.extend(aliases)

        final_where = ' AND '.join(part for part in conditions if part)
        return base_from, final_where, query_params

    def _load_filtered_detail_rows(self, limit=None, offset=0):
        preview_limit = max(1, int(limit or self._detail_page_size or 200))
        page_offset = max(0, int(offset or 0))
        base_from, final_where, query_params = self._build_filtered_detail_query_parts()
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                f'''SELECT detection_history.risk_level,
                           detection_history.detail,
                           detection_history.username,
                           detection_history.detection_time,
                           detection_history.duration,
                           detection_history.url,
                           detection_history.result
                    {base_from}
                    WHERE {final_where}
                    ORDER BY detection_history.id DESC
                    LIMIT ? OFFSET ?''',
                [*query_params, preview_limit, page_offset],
            )
            return [self._build_detail_row(*row) for row in cursor.fetchall()]

    def _detail_cache_signature(self):
        where_clause, params = self.get_filter_condition()
        current_filter = None
        if self._current_filter:
            current_filter = tuple(
                sorted((str(key), str(value)) for key, value in self._current_filter.items())
            )
        return (
            where_clause,
            tuple(params),
            current_filter,
            int(self._detail_page_index or 0),
            int(self._detail_page_size or 200),
        )

    def _refresh_detail_cache(self, force=False):
        cache_key = self._detail_cache_signature()
        if not force and cache_key == self._detail_cache_key:
            return
        self._detail_total_count = self._detail_total_for_current_filter()
        max_page_index = max(0, self._detail_page_count() - 1)
        self._detail_page_index = min(max(0, int(self._detail_page_index or 0)), max_page_index)
        self._detail_cache_key = cache_key
        self._detail_rows = self._load_filtered_detail_rows(
            limit=self._detail_page_size,
            offset=self._detail_page_index * max(1, int(self._detail_page_size or 200)),
        )

    def _refresh_detail_title(self):
        from i18n import translate_literal_text
        total_count = int(self._detail_total_count or 0)
        visible_count = len(self._detail_rows)
        page_count = self._detail_page_count()
        current_page = min(page_count, int(self._detail_page_index or 0) + 1)
        if total_count <= 0:
            self.detail_title.setText(translate_literal_text('检测明细（0 条）'))
            return
        page_size = max(1, int(self._detail_page_size or 200))
        start_index = self._detail_page_index * page_size + 1
        end_index = min(total_count, start_index + max(0, visible_count) - 1)
        if page_count > 1:
            self.detail_title.setText(
                translate_literal_text(
                    f'检测明细（{total_count} 条，{current_page}/{page_count} 页，当前显示 {start_index}-{end_index} 条）'
                )
            )
        else:
            self.detail_title.setText(translate_literal_text(f'检测明细（{total_count} 条）'))

    def _refresh_detail_pager(self):
        from i18n import translate_literal_text
        total_count = int(self._detail_total_count or 0)
        page_count = self._detail_page_count()
        current_page = min(page_count, int(self._detail_page_index or 0) + 1)
        self.detail_page_label.setText(translate_literal_text(f'{current_page} / {page_count}'))
        self.detail_prev_btn.setEnabled(total_count > 0 and current_page > 1)
        self.detail_next_btn.setEnabled(total_count > 0 and current_page < page_count)
        self.detail_jump_btn.setEnabled(total_count > 0 and page_count > 1)
        self.detail_export_btn.setEnabled(total_count > 0)
        self.detail_page_spin.blockSignals(True)
        self.detail_page_spin.setRange(1, max(1, page_count))
        self.detail_page_spin.setValue(max(1, current_page))
        self.detail_page_spin.blockSignals(False)
        if total_count <= 0:
            self.detail_page_hint.setText(translate_literal_text('当前筛选下暂无检测明'))
        elif page_count > 1:
            self.detail_page_hint.setText(
                translate_literal_text(f'按时间倒序分页加载，每页 {self._detail_page_size} 条，可直接跳页或导出当前筛选结果')
            )
        else:
            self.detail_page_hint.setText(translate_literal_text(f'当前筛选共 {total_count} 条记'))

    def _filtered_detail_rows(self):
        self._refresh_detail_cache()
        return list(self._detail_rows)

    def _update_detail_table_snapshot(self):
        self._refresh_detail_cache()
        self.detail_table.setRowCount(len(self._detail_rows))
        self._refresh_detail_title()
        self._refresh_detail_pager()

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
            '未知': '',
            '未识别': '',
            '?': '',
            '??': '',
        }
        if key in aliases:
            return aliases[key]
        if text in aliases:
            return aliases[text]
        return ''

    def _build_stats_snapshot(self, where_clause, params, join_users, today_str, recent_limit=360):
        risk_counts = {'': 0, ': 0, ': 0, '正常': 0}
        method_counts = {'离线': 0, '在线': 0, 'AI': 0, '其他': 0}
        user_detections = {}
        raw_rows = []
        base_from = (
            'FROM detection_history LEFT JOIN users ON detection_history.username = users.username'
            if join_users else
            'FROM detection_history'
        )

        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                f'''SELECT COUNT(*),
                           COALESCE(SUM(CASE WHEN date(detection_time)=? THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(duration), 0.0)
                    {base_from}
                    WHERE {where_clause}''',
                [today_str, *params],
            )
            summary_row = cursor.fetchone() or (0, 0, 0.0)
            total_detections = int(summary_row[0] or 0)
            today_detections = int(summary_row[1] or 0)
            total_time = float(summary_row[2] or 0.0)

            cursor.execute(
                f'''SELECT risk_level, COUNT(*)
                    {base_from}
                    WHERE {where_clause}
                    GROUP BY risk_level''',
                params,
            )
            for risk_level, count in cursor.fetchall():
                normalized = self._normalize_risk(risk_level)
                risk_counts[normalized] = risk_counts.get(normalized, 0) + int(count or 0)

            engine_patterns = ['%"offline"%', '%"online"%', '%"ai"%']
            cursor.execute(
                f'''SELECT
                           COALESCE(SUM(CASE WHEN COALESCE(detail, '') LIKE ? THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(CASE WHEN COALESCE(detail, '') LIKE ? THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(CASE WHEN COALESCE(detail, '') LIKE ? THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(CASE WHEN COALESCE(detail, '') NOT LIKE ? AND COALESCE(detail, '') NOT LIKE ? AND COALESCE(detail, '') NOT LIKE ? THEN 1 ELSE 0 END), 0)
                    {base_from}
                    WHERE {where_clause}''',
                [*engine_patterns, *engine_patterns, *params],
            )
            offline_count, online_count, ai_count, other_count = cursor.fetchone() or (0, 0, 0, 0)
            method_counts['离线'] = int(offline_count or 0)
            method_counts['在线'] = int(online_count or 0)
            method_counts['AI'] = int(ai_count or 0)
            method_counts['其他'] = int(other_count or 0)

            cursor.execute(
                f'''SELECT detection_history.username, COUNT(*)
                    {base_from}
                    WHERE {where_clause}
                    GROUP BY detection_history.username
                    ORDER BY COUNT(*) DESC''',
                params,
            )
            user_detections = {}
            for username, count in cursor.fetchall():
                label = str(username).strip() if username is not None else ''
                label = label or '系统/未归'
                user_detections[label] = user_detections.get(label, 0) + int(count or 0)

            cursor.execute(
                f'''SELECT detection_history.risk_level,
                           detection_history.detail,
                           detection_history.username,
                           detection_history.detection_time,
                           detection_history.duration,
                           detection_history.url,
                           detection_history.result
                    {base_from}
                    WHERE {where_clause}
                    ORDER BY detection_history.id DESC
                    LIMIT {recent_limit}''',
                params,
            )
            for risk_level, detail_json, username, detection_time, duration, url, result in cursor.fetchall():
                raw_rows.append(
                    self._build_detail_row(
                        risk_level,
                        detail_json,
                        username,
                        detection_time,
                        duration,
                        url,
                        result,
                    )
                )

            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='keyword'")
            keyword_count = int(cursor.fetchone()[0] or 0)
            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='keyword' AND risk_weight > 0.7")
            blacklist_count = int(cursor.fetchone()[0] or 0)
            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='domain' AND risk_weight < 0")
            whitelist_count = int(cursor.fetchone()[0] or 0)

        phishing_count = int(risk_counts.get(', 0) + risk_counts.get(', 0))
        normal_count = max(0, int(total_detections) - phishing_count)
        avg_time = total_time / total_detections if total_detections else 0.0
        return {
            'risk_counts': risk_counts,
            'method_counts': method_counts,
            'user_detections': user_detections,
            'raw_rows': raw_rows,
            'total_detections': total_detections,
            'today_detections': today_detections,
            'phishing_count': phishing_count,
            'normal_count': normal_count,
            'avg_time': avg_time,
            'keyword_count': keyword_count,
            'blacklist_count': blacklist_count,
            'whitelist_count': whitelist_count,
        }

    def _apply_stats_snapshot(self, request_seq, snapshot):
        if int(request_seq or 0) != int(self._stats_request_seq):
            return
        snapshot = dict(snapshot or {})
        self.risk_counts = dict(snapshot.get('risk_counts') or {'': 0, ': 0, ': 0, '正常': 0})
        self.method_counts = dict(snapshot.get('method_counts') or {'离线': 0, '在线': 0, 'AI': 0, '其他': 0})
        self.user_detections = dict(snapshot.get('user_detections') or {})
        self._raw_rows = list(snapshot.get('raw_rows') or [])
        self._stats_total_detections = int(snapshot.get('total_detections', 0) or 0)
        self._reset_detail_page()
        self.cards['total_detections'].set_value(snapshot.get('total_detections', 0), '当前筛选范围内记录')
        self.cards['today_detections'].set_value(snapshot.get('today_detections', 0), '今日完成的检测数')
        self.cards['phishing_count'].set_value(snapshot.get('phishing_count', 0), '中高风险链接总数')
        self.cards['normal_count'].set_value(snapshot.get('normal_count', 0), '低风险与安全链接')
        self.cards['keyword_count'].set_value(snapshot.get('keyword_count', 0), '离线关键词库容量')
        self.cards['blacklist_count'].set_value(snapshot.get('blacklist_count', 0), '高危特征数量')
        self.cards['whitelist_count'].set_value(snapshot.get('whitelist_count', 0), '可信白名单域')
        self.cards['avg_time'].set_value(f'{float(snapshot.get("avg_time", 0.0) or 0.0):.2f}', '平均检测耗时')
        self._update_scope_chip(snapshot.get('total_detections', 0))
        self._pending_chart_payload = {
            'risk_counts': dict(self.risk_counts),
            'method_counts': dict(self.method_counts),
            'user_detections': dict(self.user_detections),
        }
        self._stats_loaded = True
        force_hidden_warm = self._hidden_warm_requested
        self._queue_chart_render(immediate=self.isVisible() or self._charts_ready or force_hidden_warm)
        self._detail_table_ready = False
        self._update_detail_table_snapshot()
        if self.isVisible() or self._charts_ready or force_hidden_warm:
            self._queue_detail_refresh(immediate=True)
        self._refresh_card_emphasis()
        from i18n import translate_widget_tree
        translate_widget_tree(self)

    def _legacy_load_stats_impl(self):
        where_clause, params = self.get_filter_condition()
        join_users = self.role in ('admin', 'super_admin')
        self.risk_counts = {'': 0, ': 0, ': 0, '正常': 0}
        self.method_counts = {'离线': 0, '在线': 0, 'AI': 0, '其他': 0}
        self.user_detections = {}
        self._raw_rows = []
        total_detections = 0
        today_detections = 0
        total_time = 0.0
        today_str = datetime.now().date().isoformat()
        base_from = (
            'FROM detection_history LEFT JOIN users ON detection_history.username = users.username'
            if join_users else
            'FROM detection_history'
        )
        recent_limit = 360

        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                f'''SELECT COUNT(*),
                           COALESCE(SUM(CASE WHEN date(detection_time)=? THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(duration), 0.0)
                    {base_from}
                    WHERE {where_clause}''',
                [today_str, *params],
            )
            summary_row = cursor.fetchone() or (0, 0, 0.0)
            total_detections = int(summary_row[0] or 0)
            today_detections = int(summary_row[1] or 0)
            total_time = float(summary_row[2] or 0.0)

            cursor.execute(
                f'''SELECT risk_level, COUNT(*)
                    {base_from}
                    WHERE {where_clause}
                    GROUP BY risk_level''',
                params,
            )
            for risk_level, count in cursor.fetchall():
                normalized = self._normalize_risk(risk_level)
                self.risk_counts[normalized] = self.risk_counts.get(normalized, 0) + int(count or 0)

            engine_patterns = ['%"offline"%', '%"online"%', '%"ai"%']
            cursor.execute(
                f'''SELECT
                           COALESCE(SUM(CASE WHEN COALESCE(detail, '') LIKE ? THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(CASE WHEN COALESCE(detail, '') LIKE ? THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(CASE WHEN COALESCE(detail, '') LIKE ? THEN 1 ELSE 0 END), 0),
                           COALESCE(SUM(CASE WHEN COALESCE(detail, '') NOT LIKE ? AND COALESCE(detail, '') NOT LIKE ? AND COALESCE(detail, '') NOT LIKE ? THEN 1 ELSE 0 END), 0)
                    {base_from}
                    WHERE {where_clause}''',
                [*engine_patterns, *engine_patterns, *params],
            )
            offline_count, online_count, ai_count, other_count = cursor.fetchone() or (0, 0, 0, 0)
            self.method_counts['离线'] = int(offline_count or 0)
            self.method_counts['在线'] = int(online_count or 0)
            self.method_counts['AI'] = int(ai_count or 0)
            self.method_counts['其他'] = int(other_count or 0)

            cursor.execute(
                f'''SELECT detection_history.username, COUNT(*)
                    {base_from}
                    WHERE {where_clause}
                    GROUP BY detection_history.username
                    ORDER BY COUNT(*) DESC''',
                params,
            )
            self.user_detections = {}
            for username, count in cursor.fetchall():
                label = str(username).strip() if username is not None else ''
                label = label or '系统/未归'
                self.user_detections[label] = self.user_detections.get(label, 0) + int(count or 0)

            cursor.execute(
                f'''SELECT detection_history.risk_level,
                           detection_history.detail,
                           detection_history.username,
                           detection_history.detection_time,
                           detection_history.duration,
                           detection_history.url,
                           detection_history.result
                    {base_from}
                    WHERE {where_clause}
                    ORDER BY detection_history.id DESC
                    LIMIT {recent_limit}''',
                params,
            )
            for risk_level, detail_json, username, detection_time, duration, url, result in cursor.fetchall():
                self._raw_rows.append(
                    self._build_detail_row(
                        risk_level,
                        detail_json,
                        username,
                        detection_time,
                        duration,
                        url,
                        result,
                    )
                )

            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='keyword'")
            keyword_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='keyword' AND risk_weight > 0.7")
            blacklist_count = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='domain' AND risk_weight < 0")
            whitelist_count = cursor.fetchone()[0]

        phishing_count = int(self.risk_counts.get(', 0) + self.risk_counts.get(', 0))
        normal_count = max(0, int(total_detections) - phishing_count)
        avg_time = total_time / total_detections if total_detections else 0.0
        self.cards['total_detections'].set_value(total_detections, '当前筛选范围内记录')
        self.cards['today_detections'].set_value(today_detections, '今日完成的检测数')
        self.cards['phishing_count'].set_value(phishing_count, '中高风险链接总数')
        self.cards['normal_count'].set_value(normal_count, '低风险与安全链接')
        self.cards['keyword_count'].set_value(keyword_count, '离线关键词库容量')
        self.cards['blacklist_count'].set_value(blacklist_count, '高危特征数量')
        self.cards['whitelist_count'].set_value(whitelist_count, '可信白名单域')
        self.cards['avg_time'].set_value(f'{avg_time:.2f}', '平均检测耗时')
        self._update_scope_chip(total_detections)
        self._stats_total_detections = int(total_detections or 0)
        self._reset_detail_page()
        self._pending_chart_payload = {
            'risk_counts': dict(self.risk_counts),
            'method_counts': dict(self.method_counts),
            'user_detections': dict(self.user_detections),
        }
        self._stats_loaded = True
        self._queue_chart_render(immediate=self.isVisible() or self._charts_ready)
        self._detail_table_ready = False
        self._update_detail_table_snapshot()
        if self.isVisible() or self._charts_ready:
            self._queue_detail_refresh(immediate=True)
        self._refresh_card_emphasis()

    def _style_axes(self, ax, title):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        face_token = tokens.get('surface', '#ffffff') if mode == 'light' else tokens.get('panel_bg', '#09182c')
        title_color = tokens.get('text_main', '#f2fbff')
        tick_color = '#314a63' if mode == 'light' else tokens.get('text_muted', '#c6ecff')
        ax.set_facecolor(_mpl_rgba(face_token, '#09182c'))
        ax.figure.set_facecolor('#00000000')
        ax.set_title(title, color=title_color, fontsize=18, pad=20, fontweight='bold')
        for spine in ax.spines.values():
            spine.set_visible(False)
        ax.tick_params(axis='both', colors=tick_color, labelsize=13)

    def _set_mpl_hover(self, canvas, artists, labels, kind='patch'):
        return

    def _bind_pick(self, canvas, artists, payloads):
        artist_map = {artist: payload for artist, payload in zip(artists, payloads)}
        for artist in artists:
            artist.set_picker(True)

        def on_pick(event):
            from i18n import translate_literal_text
            artist = event.artist
            payload = artist_map.get(artist)
            if payload is None:
                return
            self._current_filter = payload
            self._reset_detail_page()
            if payload['type'] == 'risk':
                self.filter_hint.setText(translate_literal_text(f"当前图表筛选：风险等级 = {payload['value']}"))
            elif payload['type'] == 'engine':
                self.filter_hint.setText(translate_literal_text(f"当前图表筛选：检测引= {payload['value']}"))
            elif payload['type'] == 'user':
                self.filter_hint.setText(translate_literal_text(f"当前图表筛选：用户 = {payload['value']}"))
            self.chart_chip.setText(translate_literal_text(self._format_filter_label(payload)))
            self.chart_chip.show()
            self.populate_detail_table()
            self._refresh_card_emphasis()
        canvas.mpl_connect('pick_event', on_pick)

    def _handle_card_click(self, card_key):
        from i18n import translate_literal_text
        payload = self.card_filters.get(card_key)
        if payload is None:
            self.clear_chart_filter()
            self.filter_hint.setText(translate_literal_text('已切换为总览视图'))
            return
        self._current_filter = dict(payload)
        self._reset_detail_page()
        self.filter_hint.setText(translate_literal_text(f'当前卡片联动：{self._format_filter_label(self._current_filter)}'))
        self.chart_chip.setText(translate_literal_text(self._format_filter_label(self._current_filter)))
        self.chart_chip.show()
        self.populate_detail_table()
        self._refresh_card_emphasis()

    def _format_filter_label(self, payload):
        labels = {'risk': '风险维度', 'engine': '检测引', 'user': '用户'}
        return f"{labels.get(payload['type'], '筛')}：{payload['value']}"

    def _shorten_user_activity_label(self, label, limit=None):
        text = str(label or '').strip() or '系统/未归'
        max_chars = max(8, int(limit or self._user_activity_label_limit or 18))
        if len(text) <= max_chars:
            return text
        head = max(4, (max_chars - 3) // 2)
        tail = max(3, max_chars - 3 - head)
        return f'{text[:head]}...{text[-tail:]}'

    def _prepare_user_activity_chart_rows(self, data):
        rows = []
        for key, value in (data or {}).items():
            count = int(value or 0)
            if count <= 0:
                continue
            label = str(key or '').strip() or '系统/未归'
            rows.append((label, count))
        rows.sort(key=lambda item: (-item[1], item[0].lower()))
        total_users = len(rows)
        if not rows:
            return [], {
                'total_users': 0,
                'hidden_users': 0,
                'hidden_total': 0,
                'top_limit': self._user_activity_chart_limit,
            }

        top_limit = max(6, int(self._user_activity_chart_limit or 12))
        visible_rows = list(rows[:top_limit])
        hidden_rows = rows[top_limit:]
        hidden_users = len(hidden_rows)
        hidden_total = sum(value for _, value in hidden_rows)
        if hidden_users:
            visible_rows.append((f'其他用户（{hidden_users}人）', hidden_total))

        prepared_rows = []
        for label, count in visible_rows:
            aggregate = label.startswith('其他用户') and label.endswith('人）')
            prepared_rows.append({
                'full_label': label,
                'display_label': label if aggregate else self._shorten_user_activity_label(label),
                'count': count,
                'aggregate': aggregate,
            })

        return prepared_rows, {
            'total_users': total_users,
            'hidden_users': hidden_users,
            'hidden_total': hidden_total,
            'top_limit': top_limit,
        }

    def _update_scope_chip(self, total_detections):
        from i18n import translate_literal_text
        scope_parts = [self.time_combo.currentText()]
        if self.role in ('admin', 'super_admin'):
            user_text = self.user_combo.currentText()
            role_text = self.role_combo.currentText()
            if user_text != '全部用户':
                scope_parts.append(user_text)
            elif role_text != '全部角色':
                scope_parts.append(role_text)
        scope_parts.append(f'{total_detections} 条记')
        self.scope_chip.setText(translate_literal_text('范围' + ' / '.join(scope_parts)))
        self.scope_chip.show()

    def _refresh_card_emphasis(self):
        default_hints = {
            'total_detections': '当前筛选范围内记录',
            'today_detections': '今日完成的检测数',
            'phishing_count': '中高风险链接总数',
            'normal_count': '低风险与安全链接',
            'keyword_count': '离线关键词库',
            'blacklist_count': '高危特征数量',
            'whitelist_count': '可信白名单域',
            'avg_time': '平均检测耗时',
        }
        card_map = {
            'risk': {
                '': ['phishing_count', 'total_detections', 'blacklist_count'],
                '': ['phishing_count', 'total_detections', 'blacklist_count'],
                '': ['normal_count', 'total_detections', 'whitelist_count'],
                '正常': ['normal_count', 'total_detections', 'whitelist_count'],
            },
            'engine': {
                '离线': ['keyword_count', 'blacklist_count', 'total_detections'],
                '在线': ['avg_time', 'total_detections'],
                'AI': ['avg_time', 'total_detections'],
                '其他': ['total_detections'],
            },
            'user': {},
        }
        active_keys = {'total_detections'} if self._current_filter else set()
        hint_overrides = {}
        if self._current_filter:
            filter_type = self._current_filter['type']
            filter_value = self._current_filter['value']
            if filter_type == 'user':
                active_keys.update(['total_detections', 'today_detections', 'avg_time'])
                hint_overrides['today_detections'] = f'用户 {filter_value} 的今日检测量'
                hint_overrides['avg_time'] = f'用户 {filter_value} 的检测耗时表现'
            else:
                active_keys.update(card_map.get(filter_type, {}).get(filter_value, []))
            hint_overrides['total_detections'] = f"当前图表筛选关联 {int(self._detail_total_count or 0)} 条明细"
        for key, card in self.cards.items():
            card.set_active(key in active_keys, hint_overrides.get(key, default_hints[key]))

    def draw_pie(self, data):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        chart_text = '#17314d' if mode == 'light' else '#f2fbff'
        legend_text = '#24425d' if mode == 'light' else '#d8efff'
        edge_color = '#d6e4f2' if mode == 'light' else '#0c2747'
        self._ensure_chart_canvases()
        self.figure_pie.clear()
        self.figure_pie.subplots_adjust(top=0.84, left=0.06, right=0.9, bottom=0.08)
        ax = self.figure_pie.add_subplot(111)
        self._style_axes(ax, '风险分布')
        clean = {key: value for key, value in data.items() if value and key and key != '未知'}
        if not clean:
            clean = {'暂无数据': 1}
        labels = list(clean.keys())
        values = list(clean.values())
        risk_colors = {
            '': '#ff7f73',
            '': '#ffcb6e',
            '': '#58b8ff',
            '正常': '#56d364',
            '暂无数据': '#4aa8ff',
            '未知': '#6a8aaa',  # excluded from pie display
        }
        colors = [risk_colors.get(label, '#4aa8ff') for label in labels]
        wedges, _, _ = ax.pie(values, labels=labels, autopct='%1.1f%%', startangle=90, colors=colors, textprops={'color': chart_text, 'fontsize': 12, 'weight': 'bold'}, wedgeprops={'width': 0.46, 'edgecolor': edge_color, 'linewidth': 1.2, 'alpha': 0.92})
        ax.legend(wedges, labels, loc='center left', bbox_to_anchor=(1, 0.5), frameon=False, labelcolor=legend_text, fontsize=12)
        hover_labels = [f'{label}: {value}' for label, value in zip(labels, values)]
        self._set_mpl_hover(self.canvas_pie, wedges, hover_labels, kind='wedge')
        self._bind_pick(self.canvas_pie, wedges, [{'type': 'risk', 'value': label} for label in labels if label != '暂无数据'])
        self.canvas_pie.draw_idle()

    def draw_bar(self, data):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        grid_color = '#b9cee0' if mode == 'light' else '#2a5078'
        value_color = '#17314d' if mode == 'light' else '#f2fbff'
        self._ensure_chart_canvases()
        self.figure_bar.clear()
        self.figure_bar.subplots_adjust(top=0.84, left=0.1, right=0.98, bottom=0.18)
        ax = self.figure_bar.add_subplot(111)
        self._style_axes(ax, '引擎命中统计')
        names = list(data.keys())
        values = list(data.values())
        bars = ax.bar(names, values, color=['#48b2ff', '#40e6c3', '#9a8cff', '#ffc86b'], edgecolor='#0b2748', linewidth=1.0, alpha=0.9)
        ax.yaxis.grid(True, linestyle='--', alpha=0.32 if mode == 'light' else 0.25, color=grid_color)
        ax.set_axisbelow(True)
        for bar, value in zip(bars, values):
            ax.text(bar.get_x() + bar.get_width() / 2, value + 0.05, str(value), ha='center', va='bottom', color=value_color, fontweight='bold', fontsize=12)
        hover_labels = [f'{name}: {value}' for name, value in zip(names, values)]
        self._set_mpl_hover(self.canvas_bar, bars, hover_labels, kind='bar')
        self._bind_pick(self.canvas_bar, bars, [{'type': 'engine', 'value': name} for name in names])
        self.canvas_bar.draw_idle()

    def _draw_hbar_optimized(self, data):
        tokens = theme_palette()
        mode = tokens.get('mode', 'dark')
        label_color = '#17314d' if mode == 'light' else '#f2fbff'
        note_color = '#48627b' if mode == 'light' else '#8dc8ea'
        empty_color = '#48627b' if mode == 'light' else '#86abd0'
        grid_color = '#b9cee0' if mode == 'light' else '#2a5078'
        self._ensure_chart_canvases()
        self.figure_hbar.clear()
        rows, summary = self._prepare_user_activity_chart_rows(data)
        figure_height = max(340, 210 + len(rows) * 28)
        self.figure_hbar.set_size_inches(13.2, figure_height / 112.0, forward=True)
        self.canvas_hbar.setMinimumHeight(figure_height)
        self.hbar_shell.setMinimumHeight(figure_height + 18)
        self.figure_hbar.subplots_adjust(top=0.8, left=0.22, right=0.98, bottom=0.14)
        ax = self.figure_hbar.add_subplot(111)
        self._style_axes(ax, '用户检测活跃度')
        if not rows:
            ax.text(0.5, 0.5, '当前筛选条件下暂无用户活跃数据', ha='center', va='center', color='#86abd0', fontsize=13, transform=ax.transAxes)
            self.canvas_hbar.draw_idle()
            return
        users = [row['display_label'] for row in rows]
        counts = [row['count'] for row in rows]
        gradient = _MPL_PYPLOT.cm.winter([
            0.25 + (0.67 * index / max(1, len(rows) - 1))
            for index in range(len(rows))
        ])
        colors = ['#5f7896' if row['aggregate'] else color for row, color in zip(rows, gradient)]
        bars = ax.barh(users, counts, color=colors, alpha=0.88)
        ax.xaxis.grid(True, linestyle='--', alpha=0.32 if mode == 'light' else 0.25, color=grid_color)
        ax.set_axisbelow(True)
        ax.set_xlabel('检测次', color='#9fd9ff')
        ax.invert_yaxis()
        max_count = max(counts) if counts else 1
        ax.set_xlim(0, max_count * 1.16)
        ax.tick_params(axis='y', labelsize=11)
        label_artists = []
        for bar, row in zip(bars, rows):
            value = row['count']
            text = f"{value}（汇总）" if row['aggregate'] else str(value)
            label_artist = ax.text(
                value + max_count * 0.018,
                bar.get_y() + bar.get_height() / 2,
                text,
                va='center',
                color=label_color,
                fontweight='bold',
                fontsize=11,
            )
            label_artists.append(label_artist)
        if summary.get('hidden_users'):
            note = f"按检测次数降序，仅展示前 {summary['top_limit']} 名，其余 {summary['hidden_users']} 位用户已合并"
        else:
            note = f"当前 {summary.get('total_users', len(rows))} 位用户，已按检测次数降序展示"
        ax.text(0.0, 1.02, note, transform=ax.transAxes, color=note_color, fontsize=10, ha='left', va='bottom')
        hover_labels = [f"{row['full_label']}: {row['count']} 次检" for row in rows]
        self._set_mpl_hover(self.canvas_hbar, bars, hover_labels, kind='barh')
        payloads = [
            None if row['aggregate'] else {'type': 'user', 'value': row['full_label']}
            for row in rows
        ]
        self._bind_pick(
            self.canvas_hbar,
            list(bars) + label_artists,
            payloads + payloads,
        )
        self.canvas_hbar.draw_idle()

    def draw_hbar(self, data):
        self._draw_hbar_optimized(data)
        return
        self._ensure_chart_canvases()
        self.figure_hbar.clear()
        self.figure_hbar.subplots_adjust(top=0.84, left=0.16, right=0.98, bottom=0.14)
        ax = self.figure_hbar.add_subplot(111)
        self._style_axes(ax, '用户检测活跃度')
        clean = {str(key): value for key, value in data.items() if value > 0}
        if not clean:
            ax.text(0.5, 0.5, '当前筛选条件下暂无用户活跃数据', ha='center', va='center', color='#86abd0', fontsize=13, transform=ax.transAxes)
            self.canvas_hbar.draw_idle(); return
        users = list(clean.keys())
        counts = list(clean.values())
        colors = _MPL_PYPLOT.cm.winter([
            0.25 + (0.67 * index / max(1, len(users) - 1))
            for index in range(len(users))
        ])
        bars = ax.barh(users, counts, color=colors, alpha=0.88)
        ax.xaxis.grid(True, linestyle='--', alpha=0.25, color='#2a5078')
        ax.set_axisbelow(True)
        ax.set_xlabel('检测次', color='#9fd9ff')
        for bar, value in zip(bars, counts):
            ax.text(value + max(counts) * 0.02, bar.get_y() + bar.get_height() / 2, str(value), va='center', color='#f2fbff', fontweight='bold', fontsize=12)
        hover_labels = [f'{user}: {count}' for user, count in zip(users, counts)]
        self._set_mpl_hover(self.canvas_hbar, bars, hover_labels, kind='barh')
        self._bind_pick(self.canvas_hbar, bars, [{'type': 'user', 'value': user} for user in users])
        self.canvas_hbar.draw_idle()

    def populate_detail_table(self):
        rows = self._filtered_detail_rows()
        self.detail_table.clearContents()
        self.detail_table.setRowCount(len(rows))
        risk_colors = {'高': '#ff8d84', '中': '#ffc96e', '低': '#78c9ff', '正常': '#56d364'}
        for index, row in enumerate(rows):
            values = [
                row['detection_time'],
                row['url'],
                row['risk_level'],
                str(row['result']),
                ', '.join(row['engines']),
                f"{row['duration']:.2f}"
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setForeground(QColor('#eaf6ff'))
                if col == 2:
                    item.setForeground(QColor(risk_colors.get(row['risk_level'], '#dbeeff')))
                self.detail_table.setItem(index, col, item)
        self._refresh_detail_title()
        self._refresh_detail_pager()

    def export_filtered_details(self):
        self._refresh_detail_cache()
        total_count = int(self._detail_total_count or 0)
        if total_count <= 0:
            QMessageBox.information(self, '暂无数据', '当前筛选下暂无可导出的检测明细')
            return

        suffix = 'all'
        if self._current_filter:
            suffix = f"{self._current_filter.get('type', 'filter')}_{self._current_filter.get('value', 'detail')}"
        safe_suffix = ''.join(ch if ch.isalnum() or ch in ('-', '_') else '_' for ch in str(suffix))
        default_name = f'detection_details_{safe_suffix}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.csv'
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            '导出当前筛选明',
            os.path.join(os.path.expanduser('~'), default_name),
            'CSV 文件 (*.csv)',
        )
        if not file_path:
            return

        exported = self._write_filtered_detail_rows_to_csv(file_path)
        QMessageBox.information(self, '导出完成', f'已导{exported} 条明细到：{file_path}')

    def _write_filtered_detail_rows_to_csv(self, file_path):
        base_from, final_where, query_params = self._build_filtered_detail_query_parts()
        exported = 0
        with sqlite3.connect(DB_PATH) as conn, open(file_path, 'w', newline='', encoding='utf-8-sig') as handle:
            writer = csv.writer(handle)
            writer.writerow(['时间', 'URL', '风险等级', '结果', '检测引', '耗时', '用户'])
            cursor = conn.cursor()
            cursor.execute(
                f'''SELECT detection_history.risk_level,
                           detection_history.detail,
                           detection_history.username,
                           detection_history.detection_time,
                           detection_history.duration,
                           detection_history.url,
                           detection_history.result
                    {base_from}
                    WHERE {final_where}
                    ORDER BY detection_history.id DESC''',
                query_params,
            )
            for row in cursor:
                detail_row = self._build_detail_row(*row)
                writer.writerow([
                    detail_row['detection_time'],
                    detail_row['url'],
                    detail_row['risk_level'],
                    detail_row['result'],
                    ', '.join(detail_row['engines']),
                    f"{detail_row['duration']:.2f}",
                    detail_row['username'],
                ])
                exported += 1
        return exported

    def export_image(self):
        dialog = ExportChoiceDialog(mode='image', parent=self)
        if dialog.exec_() != QDialog.Accepted:
            return
        choice = dialog.get_choice()
        file_path, _ = QFileDialog.getSaveFileName(self, '保存图片', os.path.join(os.path.expanduser('~'), 'stats.png'), 'PNG 图片 (*.png);;JPEG 图片 (*.jpg)')
        if not file_path:
            return
        if choice == 1:
            pixmap = QPixmap(self.size() * 2)
            pixmap.setDevicePixelRatio(2.0)
            pixmap.fill(Qt.transparent)
            painter = QPainter(pixmap)
            painter.scale(2, 2)
            self.render(painter)
            painter.end()
            pixmap.save(file_path, quality=95)
        else:
            canvas = {2: self.canvas_pie, 3: self.canvas_bar, 4: self.canvas_hbar}.get(choice)
            if canvas is not None:
                canvas.figure.savefig(file_path, dpi=200, transparent=False, bbox_inches='tight',
                                     facecolor='#0a1224', edgecolor='none')
        QMessageBox.information(self, '导出完成', f'已保存到：{file_path}')

    def export_csv(self):
        dialog = ExportChoiceDialog(mode='csv', parent=self)
        if dialog.exec_() != QDialog.Accepted:
            return
        choice = dialog.get_choice()
        file_path, _ = QFileDialog.getSaveFileName(self, '保存 CSV', os.path.join(os.path.expanduser('~'), 'stats.csv'), 'CSV 文件 (*.csv)')
        if not file_path:
            return
        with open(file_path, 'w', newline='', encoding='utf-8-sig') as handle:
            writer = csv.writer(handle)
            if choice in (1, 2):
                writer.writerow(['风险等级', '数量'])
                for key, value in self.risk_counts.items():
                    writer.writerow([key, value])
                writer.writerow([])
            if choice in (1, 3):
                writer.writerow(['检测引', '数量'])
                for key, value in self.method_counts.items():
                    writer.writerow([key, value])
                writer.writerow([])
            if choice in (1, 4):
                writer.writerow(['用户', '数量'])
                for key, value in sorted(self.user_detections.items(), key=lambda item: (-int(item[1] or 0), str(item[0]).lower())):
                    writer.writerow([key, value])
        QMessageBox.information(self, '导出完成', f'已保存到：{file_path}')

    def refresh_language(self):
        """刷新界面语言"""
        from i18n import tr, translate_widget_tree
        if hasattr(self, 'time_combo'):
            self.time_combo.setItemText(0, tr('label.today', '今天'))
            self.time_combo.setItemText(1, tr('label.last_7_days', '最近7天'))
            self.time_combo.setItemText(2, tr('label.last_30_days', '最近30天'))
            self.time_combo.setItemText(3, tr('label.last_90_days', '最近90天'))
            self.time_combo.setItemText(4, tr('label.all', '全部'))
        self.load_stats()
        translate_widget_tree(self)
        QTimer.singleShot(0, lambda: translate_widget_tree(self))
