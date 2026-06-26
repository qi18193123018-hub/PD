"""历史记录页面"
负责按角色展示检测历史，并提供筛选、详情查看、重检、删除与导出功能"页面数据来自本地 SQLite 数据库"""

# history_page.py - 历史记录模块（按用户隔离
import csv
import html
import json
import os
import sqlite3
import weakref
from datetime import datetime, timedelta
from math import ceil

from qt_compat import (QWidget, QVBoxLayout, QHBoxLayout, QGroupBox,
                             QLabel, QLineEdit, QPushButton, QTableWidget,
                             QTableWidgetItem, QHeaderView, QComboBox,
                             QCalendarWidget, QDateEdit, QMessageBox, QFileDialog, QDialog,
                             QTextEdit, QListView, QAbstractItemView, QTreeWidget,
                             QTreeWidgetItem, QMenu, QSpinBox, QTableView, QToolButton)
from qt_compat import Qt, pyqtSignal, QDate, QTimer
from qt_compat import QColor, QBrush, QFont, QPainter, QLinearGradient, QPalette, QPdfWriter, QPageSize, QPen, QTextCharFormat, QTextDocument
from theme import normalize_stylesheet, polish_combo_popup_view, theme_palette
from visual_effects import (
    HoverLiftButton,
    create_menu_button,
    polish_dialog_window,
    polish_glass_page,
    polish_menu,
    polish_message_box,
)

try:
    from shiboken6 import isValid as _qt_object_is_valid
except Exception:
    def _qt_object_is_valid(_obj):
        return True

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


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


class HistoryCalendarWidget(QCalendarWidget):
    def __init__(self, tokens=None, parent=None):
        super().__init__(parent)
        self._tokens = {}
        self._panel_color = QColor('#081426')
        self._surface_color = QColor('#0d213c')
        self._text_color = QColor('#eef8ff')
        self._muted_text_color = QColor('#87a9c8')
        self._selected_bg = QColor('#0f78d8')
        self._selected_text = QColor('#ffffff')
        self._today_border = QColor('#28c9ff')
        self.setVerticalHeaderFormat(QCalendarWidget.NoVerticalHeader)
        self.setGridVisible(False)
        self._apply_tokens(tokens or theme_palette())

    def _apply_tokens(self, tokens):
        self._tokens = dict(tokens or {})
        self._panel_color = QColor('#081426')
        self._surface_color = QColor('#0d213c')
        self._text_color = QColor(self._tokens.get('text_main', '#eef8ff'))
        self._muted_text_color = QColor(self._tokens.get('text_muted', '#87a9c8'))
        self._selected_bg = QColor('#0f78d8')
        self._selected_text = QColor('#ffffff')
        self._today_border = QColor(self._tokens.get('accent', '#28c9ff'))
        self._apply_palette()
        self.update()

    def _apply_palette(self):
        palette = self.palette()
        palette.setColor(QPalette.Base, self._panel_color)
        palette.setColor(QPalette.Window, self._panel_color)
        palette.setColor(QPalette.AlternateBase, self._surface_color)
        palette.setColor(QPalette.Text, self._text_color)
        palette.setColor(QPalette.WindowText, self._text_color)
        palette.setColor(QPalette.Button, self._surface_color)
        palette.setColor(QPalette.ButtonText, self._text_color)
        palette.setColor(QPalette.Highlight, self._selected_bg)
        palette.setColor(QPalette.HighlightedText, self._selected_text)
        self.setPalette(palette)

    def paintCell(self, painter, rect, date):
        painter.save()
        painter.fillRect(rect, self._panel_color)

        font = painter.font()
        font.setPointSize(max(font.pointSize(), 11))
        font.setBold(False)
        text_color = self._text_color if date.month() == self.monthShown() else self._muted_text_color

        if date == self.selectedDate():
            highlight_rect = rect.adjusted(7, 5, -7, -5)
            painter.setRenderHint(QPainter.Antialiasing, True)
            painter.setPen(Qt.NoPen)
            painter.setBrush(self._selected_bg)
            painter.drawRoundedRect(highlight_rect, 8, 8)
            text_color = self._selected_text
            font.setBold(True)
        elif date == QDate.currentDate():
            today_rect = rect.adjusted(7, 5, -7, -5)
            painter.setRenderHint(QPainter.Antialiasing, True)
            painter.setPen(QPen(self._today_border, 1.5))
            painter.setBrush(Qt.NoBrush)
            painter.drawRoundedRect(today_rect, 8, 8)

        painter.setFont(font)
        painter.setPen(text_color)
        painter.drawText(rect, Qt.AlignCenter, str(date.day()))
        painter.restore()


class HistoryPage(QWidget):
    """历史记录主页面"""
    detection_requested = pyqtSignal(str)

    def __init__(self, username, role, parent=None):
        super().__init__(parent)
        self.username = username
        self.role = role
        self.parent = parent
        self._history_fill_token = 0
        self._history_load_scheduled = False
        self._history_loaded_once = False
        self._disposed = False
        self._page_size = 200
        self._current_page = 1
        self._total_rows = 0
        self._last_filter_signature = None
        self.destroyed.connect(self._mark_disposed)
        self.init_ui()
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(220)
        self._search_timer.timeout.connect(self._load_history_from_timer)

    def _mark_disposed(self, *_args):
        self._disposed = True
        self._history_fill_token += 1
        try:
            self._search_timer.stop()
        except Exception:
            pass

    def _can_fill_history_table(self):
        if getattr(self, '_disposed', False):
            return False
        table = getattr(self, 'table', None)
        if table is None:
            return False
        try:
            if not _qt_object_is_valid(self) or not _qt_object_is_valid(table):
                return False
        except Exception:
            return False
        try:
            table.rowCount()
        except RuntimeError:
            return False
        return True

    @staticmethod
    def _schedule_fill_batch(page_ref, rows, start_index, token, batch_size):
        page = page_ref() if callable(page_ref) else None
        if page is None or not page._can_fill_history_table():
            return
        page._fill_history_batch(rows, start_index, token, batch_size)

    def _schedule_history_refresh(self, delay_ms=0):
        if self._history_load_scheduled:
            return
        self._history_load_scheduled = True
        QTimer.singleShot(delay_ms, self._run_scheduled_history_refresh)

    def _run_scheduled_history_refresh(self):
        self._history_load_scheduled = False
        if not self._can_fill_history_table():
            return
        self.load_history()

    def showEvent(self, event):
        super().showEvent(event)
        if not self._history_loaded_once:
            self._request_history_refresh(reset_page=True, delay_ms=0)

    def warm_up(self):
        if not self._history_loaded_once:
            self._request_history_refresh(reset_page=True, delay_ms=0)

    def _load_history_from_timer(self):
        self._request_history_refresh(reset_page=True, delay_ms=0)

    def _current_filter_signature(self):
        start_value = self.start_date.date().toString(Qt.ISODate) if hasattr(self, 'start_date') else ''
        end_value = self.end_date.date().toString(Qt.ISODate) if hasattr(self, 'end_date') else ''
        return (
            self.search_edit.text().strip() if hasattr(self, 'search_edit') else '',
            self.result_combo.currentText() if hasattr(self, 'result_combo') else '',
            self.risk_combo.currentText() if hasattr(self, 'risk_combo') else '',
            start_value,
            end_value,
        )

    def _request_history_refresh(self, reset_page=False, delay_ms=0):
        if getattr(self, '_disposed', False):
            return
        if reset_page:
            self._current_page = 1
        if delay_ms and delay_ms > 0:
            if hasattr(self, '_search_timer') and self._search_timer is not None:
                self._search_timer.start(delay_ms)
            return
        if hasattr(self, '_search_timer') and self._search_timer.isActive():
            self._search_timer.stop()
        if not self.isVisible() and not self._history_loaded_once:
            return
        self._schedule_history_refresh(0)

    def _on_search_text_changed(self, _text):
        self._request_history_refresh(reset_page=True, delay_ms=220)

    def _on_filter_changed(self, *_args):
        self._request_history_refresh(reset_page=True, delay_ms=0)

    def _change_page(self, step):
        total_pages = max(1, ceil(self._total_rows / self._page_size)) if self._total_rows else 1
        next_page = max(1, min(total_pages, self._current_page + step))
        if next_page == self._current_page:
            return
        self._current_page = next_page
        self._request_history_refresh(reset_page=False, delay_ms=0)

    def _update_pagination_state(self, current_rows):
        total_rows = max(0, int(self._total_rows or 0))
        total_pages = max(1, ceil(total_rows / self._page_size)) if total_rows else 1
        self._current_page = max(1, min(self._current_page, total_pages))
        if total_rows:
            start_index = (self._current_page - 1) * self._page_size + 1
            end_index = start_index + max(0, current_rows) - 1
            page_text = f"{self._current_page}/{total_pages} - showing {start_index}-{end_index} / {total_rows}"
        else:
            page_text = "1/1 · 当前显示 0 / 0"
        if hasattr(self, 'page_status_label') and self.page_status_label is not None:
            self.page_status_label.setText(page_text)
        if hasattr(self, 'prev_page_btn') and self.prev_page_btn is not None:
            self.prev_page_btn.setEnabled(self._current_page > 1)
        if hasattr(self, 'next_page_btn') and self.next_page_btn is not None:
            self.next_page_btn.setEnabled(self._current_page < total_pages)

    @staticmethod
    def _normalize_result_text(value):
        text = str(value or '').strip()
        mapping = {
            '正常': '正常',
            '钓鱼': '钓鱼',
            '可疑': '可疑',
            '未知': '未知',
        }
        return mapping.get(text, text or '未知')

    @staticmethod
    def _normalize_risk_text(value):
        text = str(value or '').strip()
        mapping = {
            '高风险': '高',
            '中风险': '中',
            '低风险': '低',
            '正常': '正常',
            '未知': '未知',
        }
        if text in ('高风', '高危'):
            return '高'
        if text in ('中风', '中危'):
            return '中'
        if text in ('低风', '低危'):
            return '低'
        return mapping.get(text, text or '未知')

    @staticmethod
    def _result_aliases(value):
        normalized = HistoryPage._normalize_result_text(value)
        alias_map = {
            '正常': ['正常', '正常'],
            '钓鱼': ['钓鱼', '钓鱼'],
            '可疑': ['可疑', '可疑'],
            '未知': ['未知', '未知'],
        }
        return alias_map.get(normalized, [normalized])

    @staticmethod
    def _risk_aliases(value):
        normalized = HistoryPage._normalize_risk_text(value)
        alias_map = {
            '高': ['高', '高风险', '高危'],
            '中': ['中', '中风险', '中危'],
            '低': ['低', '低风险', '低危'],
            '正常': ['正常', '正常'],
            '未知': ['未知', '未知'],
        }
        return alias_map.get(normalized, [normalized])

    @staticmethod
    def _format_reason_tags(tags):
        values = [str(tag or '').strip() for tag in (tags or []) if str(tag or '').strip()]
        return ' / '.join(values) if values else '无明显风险原'

    def _collect_detail_engines(self, payload):
        if not isinstance(payload, dict):
            return {}
        details = {}
        root = payload.get('details')
        if isinstance(root, dict):
            details.update(root)
        for engine in ('offline', 'online', 'ai', 'multimodal', 'behavior', 'adaptive', 'graph'):
            value = payload.get(engine)
            if engine not in details and value not in (None, '', [], {}):
                details[engine] = value
        return details

    def _extract_reason_tags(self, result):
        details = (result or {}).get('details') or {}
        offline = details.get('offline') or {}
        tags = []
        seen = set()

        def add_tag(tag):
            value = str(tag or '').strip()
            if not value or value in seen:
                return
            seen.add(value)
            tags.append(value)

        for category in list(offline.get('keyword_categories') or []):
            add_tag(category)

        offline_text = ' '.join(str(item or '') for item in (offline.get('details') or [])).lower()
        if any(marker in offline_text for marker in (
            'visual brand impersonation',
            'brand impersonation keyword',
            'visual brand-variant similarity detected',
            'brand-like token similarity detected',
        )):
            add_tag('品牌仿冒')
        if any(marker in offline_text for marker in (
            'suspicious tld',
            'free-hosting',
            'known short-link service',
            'direct ip access',
            'punycode domain',
        )):
            add_tag('可疑域名')
        if any(marker in offline_text for marker in (
            'auth lure path markers',
            'legacy phishing delivery path',
            'brand lure tokens',
            'compromised-site style delivery path',
            'encoded or opaque query payload',
        )):
            add_tag('诱导路径')
        if any(marker in offline_text for marker in (
            'random-looking host label',
            'hash-like host label',
            'multiple opaque path segments',
            'clustered opaque path chain',
        )):
            add_tag('混淆特征')

        online = details.get('online') or {}
        if self._normalize_risk_text(online.get('risk_level', '正常')) in (', '):
            add_tag('在线情报')

        ai_info = details.get('ai') or {}
        if self._normalize_risk_text(ai_info.get('risk_level', '正常')) in (', '):
            add_tag('AI复核')

        multimodal = details.get('multimodal') or {}
        if self._normalize_risk_text(multimodal.get('risk_level', '正常')) in (', '):
            add_tag('多模')

        behavior = details.get('behavior') or {}
        if self._normalize_risk_text(behavior.get('risk_level', '正常')) in (', '):
            add_tag('敏感行为')

        graph_payload = details.get('graph') or {}
        graph = graph_payload.get('graph') or {}
        if int(graph.get('cluster_size', 0) or 0) >= 3 or len(graph.get('high_risk_neighbors', []) or []) >= 1:
            add_tag('关联图谱')

        return tags[:8]

    def _extract_reason_tags_from_payload(self, payload):
        details = self._collect_detail_engines(payload)
        return self._extract_reason_tags({'details': details})

    def _info(self, title, text):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Information)
        polish_message_box(box)
        return box.exec_()

    def _warn(self, title, text):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Warning)
        polish_message_box(box)
        return box.exec_()

    def _confirm(self, title, text):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Question)
        box.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        polish_message_box(box)
        return box.exec_() == QMessageBox.Yes

    # ---------- 统一风格的小按钮 ----------
    def _create_button(self, text, width, height, callback=None):
        btn = HoverLiftButton(text)
        btn.setMinimumSize(width, height)
        btn.setMaximumHeight(height + 4)
        if callback:
            btn.clicked.connect(callback)
        return btn

    def init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setSpacing(10)
        main_layout.setContentsMargins(15, 15, 15, 15)

        combo_style = """
            QComboBox {
                background: rgba(8, 24, 46, 0.92);
                color: #eef8ff;
                border: 1px solid rgba(77, 188, 255, 0.35);
                border-radius: 12px;
                padding: 6px 12px 6px 12px;
                min-width: 96px;
                font-size: 13px;
                font-weight: 700;
            }
            QComboBox:hover {
                background: rgba(12, 38, 68, 0.96);
                border: 1px solid #00d4ff;
            }
            QComboBox::drop-down {
                border: none;
                width: 18px;
                subcontrol-origin: padding;
                subcontrol-position: center right;
                background: transparent;
                margin-right: 4px;
            }
            QComboBox::down-arrow {
                image: none;
                width: 0px;
                height: 0px;
                border: none;
                background: transparent;
            }
        """
        combo_tokens = theme_palette()

        def polish_filter_combo(combo):
            combo.setView(QListView(combo))
            combo.setStyleSheet(normalize_stylesheet(combo_style))
            polish_combo_popup_view(
                combo,
                combo.view(),
                background=combo_tokens.get('panel_bg', 'rgba(6, 20, 38, 0.98)'),
                border=combo_tokens.get('accent', '#28c9ff'),
                text=combo_tokens.get('text_main', '#eaf6ff'),
                hover_background=combo_tokens.get('panel_bg', 'rgba(6, 20, 38, 0.98)'),
                selected_background=combo_tokens.get('accent', '#28c9ff'),
                radius=12,
                min_width=max(180, combo.minimumWidth()),
            )

        def polish_filter_date(date_edit):
            accent = combo_tokens.get('accent', '#28c9ff')
            panel_bg = combo_tokens.get('panel_bg', 'rgba(6, 20, 38, 0.98)')
            surface = combo_tokens.get('surface', 'rgba(9, 28, 52, 0.96)')
            text_main = combo_tokens.get('text_main', '#eaf6ff')
            date_edit.setMinimumWidth(156)
            date_edit.setMinimumHeight(38)
            calendar = HistoryCalendarWidget(combo_tokens, date_edit)
            date_edit.setCalendarWidget(calendar)
            date_edit.setStyleSheet(normalize_stylesheet(
                f"QDateEdit{{background-color:{surface};color:{text_main};"
                f"border:1px solid {accent};border-radius:10px;padding:5px 10px;font-size:13px;font-weight:700;}}"
                f"QDateEdit:hover{{background-color:{panel_bg};}}"
                f"QDateEdit:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
                "QDateEdit::drop-down{border:none;width:18px;subcontrol-origin:padding;"
                "subcontrol-position:center right;background:transparent;margin-right:4px;}"
                "QDateEdit::down-arrow{image:none;width:0px;height:0px;border:none;background:transparent;}"
            ))
            calendar.setStyleSheet('')
            nav_bar = calendar.findChild(QWidget, 'qt_calendar_navigationbar')
            if nav_bar is not None:
                nav_bar.setStyleSheet(normalize_stylesheet(
                    f"background-color:{surface};color:{text_main};"
                    f"border:none;border-bottom:1px solid {accent};"
                    "border-top-left-radius:16px;border-top-right-radius:16px;"
                ))
            for name in ('qt_calendar_prevmonth', 'qt_calendar_nextmonth', 'qt_calendar_monthbutton', 'qt_calendar_yearbutton'):
                button = calendar.findChild(QToolButton, name)
                if button is not None:
                    button.setStyleSheet(normalize_stylesheet(
                        f"QToolButton{{background:transparent;color:{text_main};border:none;border-radius:10px;"
                        "min-width:28px;min-height:28px;font-size:14px;font-weight:800;padding:2px 6px;}"
                        f"QToolButton:hover{{background-color:{surface};}}"
                    ))
            year_edit = calendar.findChild(QSpinBox, 'qt_calendar_yearedit')
            if year_edit is not None:
                year_edit.setStyleSheet(normalize_stylesheet(
                    f"QSpinBox{{background-color:{surface};color:{text_main};border:1px solid transparent;"
                    "border-radius:10px;padding:4px 6px;min-width:72px;}"
                    "QSpinBox::up-button,QSpinBox::down-button{width:16px;border:none;background:transparent;}"
                ))
            table_view = calendar.findChild(QTableView, 'qt_calendar_calendarview')
            if table_view is not None:
                table_view.setStyleSheet(normalize_stylesheet(
                    f"QTableView{{background-color:{panel_bg};color:{text_main};border:none;outline:none;"
                    f"selection-background-color:#0f78d8;selection-color:#ffffff;alternate-background-color:{surface};}}"
                    f"QHeaderView::section{{background-color:{surface};color:{text_main};border:none;padding:6px;font-weight:800;}}"
                ))
            header_fmt = QTextCharFormat()
            header_fmt.setForeground(QBrush(QColor('#eef8ff')))
            header_font = QFont()
            header_font.setBold(True)
            header_fmt.setFont(header_font)
            calendar.setHeaderTextFormat(header_fmt)

        label_style = "color: #00d4ff; font-size: 12px; background: transparent;"

        filter_group = QGroupBox("\u7b5b\u9009\u6761\u4ef6")
        filter_group.setStyleSheet(
            "QGroupBox{color:#35dfff;font-weight:800;border:1px solid rgba(53,223,255,36);"
            "border-radius:14px;margin-top:12px;padding-top:14px;"
            "background:rgba(6,19,36,235);}"
            "QGroupBox::title{subcontrol-origin:margin;left:14px;padding:0 8px;"
            "font-size:13px;}"
        )
        filter_layout = QHBoxLayout(filter_group)
        filter_layout.setContentsMargins(14, 18, 14, 12)
        filter_layout.setSpacing(10)

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText('\u641c\u7d22 URL \u6216\u5173\u952e\u5b57...')
        self.search_edit.setMinimumHeight(36)
        self.search_edit.textChanged.connect(self._on_search_text_changed)
        self.search_edit.setStyleSheet(
            'QLineEdit{background:rgba(9,22,40,0.92);border:1px solid rgba(63,159,255,46);'
            'border-radius:12px;padding:6px 14px;color:#dff0ff;font-size:13px;'
            'font-weight:600;}'
            'QLineEdit:hover{border-color:rgba(94,228,255,87);}'
            'QLineEdit:focus{border-color:#28c9ff;}'
        )
        filter_layout.addWidget(self.search_edit, 2)

        self.result_combo = QComboBox()
        self.result_combo.addItems(["\u5168\u90e8", "\u6b63\u5e38", "\u9493\u9c7c", "\u53ef\u7591"])
        self.result_combo.currentTextChanged.connect(self._on_filter_changed)
        polish_filter_combo(self.result_combo)
        self.result_combo.setMinimumHeight(36)
        self.result_combo.setMinimumWidth(112)
        filter_layout.addWidget(self.result_combo)

        self.risk_combo = QComboBox()
        self.risk_combo.addItems(["\u5168\u90e8", "\u9ad8", "\u4e2d", "\u4f4e", "\u6b63\u5e38"])
        self.risk_combo.currentTextChanged.connect(self._on_filter_changed)
        polish_filter_combo(self.risk_combo)
        self.risk_combo.setMinimumHeight(36)
        self.risk_combo.setMinimumWidth(100)
        filter_layout.addWidget(self.risk_combo)

        self.start_date = QDateEdit()
        self.start_date.setDate(QDate.currentDate().addDays(-30))
        self.start_date.setCalendarPopup(True)
        self.start_date.dateChanged.connect(self._on_filter_changed)
        polish_filter_date(self.start_date)
        self.start_date.setMinimumHeight(36)
        filter_layout.addWidget(self.start_date)

        self.end_date = QDateEdit()
        self.end_date.setDate(QDate.currentDate())
        self.end_date.setCalendarPopup(True)
        self.end_date.dateChanged.connect(self._on_filter_changed)
        polish_filter_date(self.end_date)
        self.end_date.setMinimumHeight(36)
        filter_layout.addWidget(self.end_date)

        reset_btn = HoverLiftButton('\u91cd\u7f6e')
        reset_btn.setMinimumHeight(36)
        reset_btn.setMinimumWidth(60)
        reset_btn.clicked.connect(self.reset_filters)
        reset_btn.setStyleSheet(
            'QPushButton{background:rgba(255,100,100,25);color:#ff9999;border-radius:10px;'
            'font-size:12px;font-weight:700;padding:0 16px;border:1px solid rgba(255,100,100,50);}'
            'QPushButton:hover{background:rgba(255,100,100,45);}'
        )
        filter_layout.addWidget(reset_btn)

        main_layout.addWidget(filter_group)

        # 表格
        self.table = QTableWidget()
        self.table.setColumnCount(7)  # 增加一列用于隐藏用户名
        self.table.setHorizontalHeaderLabels(["ID", "URL", "检测结果", "风险等级", "检测时间", "用户", "操作"])
        self.table.setColumnHidden(0, True)  # 隐藏ID
        self.table.setColumnHidden(5, True)  # 隐藏用户        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.table.setColumnWidth(2, 80)
        self.table.setColumnWidth(3, 80)
        self.table.setColumnWidth(4, 150)
        self.table.setColumnWidth(6, 100)
        self.table.verticalHeader().setDefaultSectionSize(50)
        self.table.setHorizontalHeaderLabels(["ID", "URL", "检测结果", "风险等级", "检测时间", "用户", "操作"])
        header = self.table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.Fixed)
        self.table.setColumnWidth(6, 86)
        self.table.verticalHeader().setDefaultSectionSize(46)
        self.table.setAlternatingRowColors(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSortingEnabled(False)
        self.table.doubleClicked.connect(self.show_detail_dialog)
        self.table.cellClicked.connect(self._handle_table_cell_clicked)
        self.table.setStyleSheet("""
            QTableWidget {
                background: rgba(0, 212, 255, 0.05);
                color: #e0f2fe;
                border: 1px solid rgba(0, 212, 255, 0.2);
                border-radius: 10px;
                gridline-color: rgba(0, 212, 255, 0.1);
            }
            QTableWidget QTableCornerButton::section {
                background: rgba(0, 212, 255, 0.1);
                border: none;
            }
            QTableWidget::item {
                padding: 8px;
                border-bottom: 1px solid rgba(0, 212, 255, 0.1);
            }
            QTableWidget::item:selected {
                background: rgba(0, 212, 255, 0.2);
                color: white;
            }
            QHeaderView::section {
                background: rgba(0, 212, 255, 0.15);
                color: #00d4ff;
                border: none;
                border-bottom: 1px solid rgba(0, 212, 255, 0.3);
                padding: 10px;
                font-weight: bold;
            }
            QScrollBar:vertical {
                background: rgba(0, 0, 0, 0.2);
                width: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:vertical {
                background: #00d4ff;
                border-radius: 4px;
            }
            QScrollBar:horizontal {
                background: rgba(0, 0, 0, 0.2);
                height: 8px;
                border-radius: 4px;
            }
            QScrollBar::handle:horizontal {
                background: #00d4ff;
                border-radius: 4px;
            }
        """)

        main_layout.addWidget(self.table)

        pagination_layout = QHBoxLayout()
        pagination_layout.setSpacing(10)
        self.page_status_label = QLabel("1/1 · 当前显示 0 / 0")
        self.page_status_label.setStyleSheet("color:#9fd9ff;font-size:12px;font-weight:700;background:transparent;")
        self.prev_page_btn = self._create_button("上一", 92, 30, lambda: self._change_page(-1))
        self.next_page_btn = self._create_button("下一", 92, 30, lambda: self._change_page(1))
        self.prev_page_btn.setEnabled(False)
        self.next_page_btn.setEnabled(False)
        pagination_layout.addWidget(self.page_status_label)
        pagination_layout.addStretch()
        pagination_layout.addWidget(self.prev_page_btn)
        pagination_layout.addWidget(self.next_page_btn)
        main_layout.addLayout(pagination_layout)

        # 底部批量操作
        bottom_layout = QHBoxLayout()
        self.batch_delete_btn = self._create_button("🗑批量删除", 100, 30, self.batch_delete)  # 宽度100
        self.export_btn = self._create_button("📤 导出检测报", 140, 30, self.export_all)  # 宽度140
        self.clear_all_btn = self._create_button("⚠️ 清空历史", 100, 30, self.clear_all_history)  # 宽度100
        self.cleanup_btn = self._create_button("🧹 清理过期数据", 120, 30, self.cleanup_old_data)  # 宽度120

        self.page_status_label.setText("1/1 - 当前显示 0 / 0")
        self.prev_page_btn.setText("上一页")
        self.next_page_btn.setText("下一页")
        self.batch_delete_btn.setText("批量删除")
        self.export_btn.setText("导出检测报告")
        self.clear_all_btn.setText("清空历史")
        self.cleanup_btn.setText("清理过期数据")

        bottom_layout.addWidget(self.batch_delete_btn)
        bottom_layout.addWidget(self.export_btn)
        if self.role == 'super_admin':
            bottom_layout.addWidget(self.clear_all_btn)
            bottom_layout.addWidget(self.cleanup_btn)
        bottom_layout.addStretch()
        main_layout.addLayout(bottom_layout)
        self._glass_effects = polish_glass_page(self)
        self.refresh_theme_styles()

    def _refresh_filter_combo_theme(self, combo, tokens):
        if combo is None:
            return
        accent = tokens.get('accent', '#28c9ff')
        input_bg = tokens.get('input_bg', 'rgba(8, 24, 46, 0.92)')
        panel_bg = tokens.get('panel_bg', 'rgba(6, 20, 38, 0.98)')
        surface = tokens.get('surface', 'rgba(9, 28, 52, 0.96)')
        text_main = tokens.get('text_main', '#eef8ff')
        combo.setStyleSheet(
            normalize_stylesheet(
                f"QComboBox{{background:{input_bg};color:{text_main};border:1px solid {accent};"
                "border-radius:12px;padding:6px 12px;min-width:96px;font-size:13px;font-weight:700;}"
                f"QComboBox:hover{{background:{surface};}}"
                f"QComboBox:focus{{background:{panel_bg};border:1px solid {accent};}}"
                "QComboBox::drop-down{border:none;width:18px;background:transparent;margin-right:4px;}"
                "QComboBox::down-arrow{image:none;width:0px;height:0px;border:none;background:transparent;}"
            )
        )
        polish_combo_popup_view(
            combo,
            combo.view(),
            background=panel_bg,
            border=accent,
            text=text_main,
            hover_background=surface,
            selected_background=accent,
            radius=12,
            min_width=max(180, combo.minimumWidth()),
        )

    def _refresh_filter_date_theme(self, date_edit, tokens):
        if date_edit is None:
            return
        accent = tokens.get('accent', '#28c9ff')
        panel_bg = tokens.get('panel_bg', 'rgba(6, 20, 38, 0.98)')
        surface = tokens.get('surface', 'rgba(9, 28, 52, 0.96)')
        text_main = tokens.get('text_main', '#eef8ff')
        date_edit.setStyleSheet(
            normalize_stylesheet(
                f"QDateEdit{{background-color:{surface};color:{text_main};"
                f"border:1px solid {accent};border-radius:10px;padding:5px 10px;font-size:13px;font-weight:700;}}"
                f"QDateEdit:hover{{background-color:{panel_bg};}}"
                f"QDateEdit:focus{{background-color:{panel_bg};border:1px solid {accent};}}"
                "QDateEdit::drop-down{border:none;width:18px;subcontrol-origin:padding;"
                "subcontrol-position:center right;background:transparent;margin-right:4px;}"
                "QDateEdit::down-arrow{image:none;width:0px;height:0px;border:none;background:transparent;}"
            )
        )
        calendar = date_edit.calendarWidget()
        if isinstance(calendar, HistoryCalendarWidget):
            calendar._apply_tokens(tokens)
        nav_bar = calendar.findChild(QWidget, 'qt_calendar_navigationbar') if calendar else None
        if nav_bar is not None:
            nav_bar.setStyleSheet(normalize_stylesheet(
                f"background-color:{surface};color:{text_main};"
                f"border:none;border-bottom:1px solid {accent};"
                "border-top-left-radius:16px;border-top-right-radius:16px;"
            ))
        for name in ('qt_calendar_prevmonth', 'qt_calendar_nextmonth', 'qt_calendar_monthbutton', 'qt_calendar_yearbutton'):
            button = calendar.findChild(QToolButton, name) if calendar else None
            if button is not None:
                button.setStyleSheet(normalize_stylesheet(
                    f"QToolButton{{background:transparent;color:{text_main};border:none;border-radius:10px;"
                    "min-width:28px;min-height:28px;font-size:14px;font-weight:800;padding:2px 6px;}"
                    f"QToolButton:hover{{background-color:{surface};}}"
                ))
        year_edit = calendar.findChild(QSpinBox, 'qt_calendar_yearedit') if calendar else None
        if year_edit is not None:
            year_edit.setStyleSheet(normalize_stylesheet(
                f"QSpinBox{{background-color:{surface};color:{text_main};border:1px solid transparent;"
                "border-radius:10px;padding:4px 6px;min-width:72px;}"
                "QSpinBox::up-button,QSpinBox::down-button{width:16px;border:none;background:transparent;}"
            ))
        table_view = calendar.findChild(QTableView, 'qt_calendar_calendarview') if calendar else None
        if table_view is not None:
            table_view.setStyleSheet(normalize_stylesheet(
                f"QTableView{{background-color:{panel_bg};color:{text_main};border:none;outline:none;"
                "selection-background-color:#0f78d8;selection-color:#ffffff;"
                f"alternate-background-color:{surface};}}"
                f"QHeaderView::section{{background-color:{surface};color:{text_main};border:none;padding:6px;font-weight:800;}}"
            ))

    def refresh_theme_styles(self):
        tokens = theme_palette()
        accent = tokens.get('accent', '#28c9ff')
        panel_bg = tokens.get('panel_bg', 'rgba(6,19,36,0.92)')
        input_bg = tokens.get('input_bg', 'rgba(9,22,40,0.92)')
        surface = tokens.get('surface', 'rgba(9,28,52,0.96)')
        text_main = tokens.get('text_main', '#eaf6ff')
        text_muted = tokens.get('text_muted', '#9fd9ff')
        self.setStyleSheet('background:transparent;')
        for group in self.findChildren(QGroupBox):
            group.setStyleSheet(
                f"QGroupBox{{color:{accent};font-weight:800;border:1px solid rgba(53,223,255,0.22);"
                f"border-radius:14px;margin-top:12px;padding-top:14px;background:{panel_bg};}}"
                "QGroupBox::title{subcontrol-origin:margin;left:14px;padding:0 8px;font-size:13px;}"
            )
        if hasattr(self, 'search_edit'):
            self.search_edit.setStyleSheet(
                f'QLineEdit{{background:{input_bg};border:1px solid rgba(63,159,255,0.46);'
                f'border-radius:12px;padding:6px 14px;color:{text_main};font-size:13px;font-weight:600;}}'
                f'QLineEdit:hover{{border-color:rgba(94,228,255,0.87);}}'
                f'QLineEdit:focus{{border-color:{accent};background:{surface};}}'
            )
        self._refresh_filter_combo_theme(getattr(self, 'result_combo', None), tokens)
        self._refresh_filter_combo_theme(getattr(self, 'risk_combo', None), tokens)
        self._refresh_filter_date_theme(getattr(self, 'start_date', None), tokens)
        self._refresh_filter_date_theme(getattr(self, 'end_date', None), tokens)
        if hasattr(self, 'table'):
            self.table.setStyleSheet(
                f"QTableWidget{{background:{panel_bg};color:{text_main};border:1px solid rgba(0, 212, 255, 0.2);"
                "border-radius:10px;gridline-color:rgba(0, 212, 255, 0.1);}"
                "QTableWidget QTableCornerButton::section{border:none;}"
                "QTableWidget::item{padding:8px;border-bottom:1px solid rgba(0, 212, 255, 0.1);}"
                "QTableWidget::item:selected{background:rgba(0, 212, 255, 0.2);color:white;}"
                f"QHeaderView::section{{background:{surface};color:{accent};border:none;"
                "border-bottom:1px solid rgba(0, 212, 255, 0.3);padding:10px;font-weight:bold;}"
            )
        if hasattr(self, 'page_status_label'):
            self.page_status_label.setStyleSheet(
                f"color:{text_muted};font-size:12px;font-weight:700;background:transparent;"
            )
        for button in self.findChildren(HoverLiftButton):
            button.update()
        self._glass_effects = polish_glass_page(self)

    def reset_filters(self):
        widgets = [
            getattr(self, 'search_edit', None),
            getattr(self, 'result_combo', None),
            getattr(self, 'risk_combo', None),
            getattr(self, 'start_date', None),
            getattr(self, 'end_date', None),
        ]
        for widget in widgets:
            if widget is not None:
                widget.blockSignals(True)
        self.search_edit.clear()
        self.result_combo.setCurrentIndex(0)
        self.risk_combo.setCurrentIndex(0)
        self.start_date.setDate(QDate.currentDate().addDays(-30))
        self.end_date.setDate(QDate.currentDate())
        for widget in widgets:
            if widget is not None:
                widget.blockSignals(False)
        self._request_history_refresh(reset_page=True, delay_ms=0)

    def get_filter_conditions(self):
        """根据用户角色构建基础筛选条件（不包含用户隔离）"""
        conditions = []
        params = []
        kw = self.search_edit.text().strip()
        if kw:
            conditions.append("url LIKE ?")
            params.append(f"%{kw}%")
        res = self.result_combo.currentText()
        if res != "全部":
            aliases = self._result_aliases(res)
            placeholders = ','.join('?' for _ in aliases)
            conditions.append(f"result IN ({placeholders})")
            params.extend(aliases)
        risk = self.risk_combo.currentText()
        if risk != "全部":
            aliases = self._risk_aliases(risk)
            placeholders = ','.join('?' for _ in aliases)
            conditions.append(f"risk_level IN ({placeholders})")
            params.extend(aliases)
        start = self.start_date.date().toString("yyyy-MM-dd") + " 00:00:00"
        end = self.end_date.date().toString("yyyy-MM-dd") + " 23:59:59"
        conditions.append("detection_time BETWEEN ? AND ?")
        params.append(start)
        params.append(end)
        return conditions, params

    def get_user_filter_condition(self):
        """根据角色返回用户隔离的SQL条件"""
        if self.role == 'super_admin':
            return "", []  # 超级管理员无条件
        elif self.role == 'admin':
            # 管理员：查看自己 + 所有普通用户的记录
            # 先查询所有普通用户
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("SELECT username FROM users WHERE role='user'")
            users = [row[0] for row in cursor.fetchall()]
            conn.close()
            # 加上管理员自己
            users.append(self.username)
            if not users:
                return "1=0", []  # 无用户，返回空条件
            placeholders = ','.join(['?'] * len(users))
            return f"username IN ({placeholders})", users
        else:  # 普通用户
            return "username = ?", [self.username]

    def _compose_history_where_clause(self):
        base_conditions, base_params = self.get_filter_conditions()
        user_condition, user_params = self.get_user_filter_condition()
        all_conditions = base_conditions[:]
        if user_condition and user_condition != "1=0":
            all_conditions.append(user_condition)
        elif user_condition == "1=0":
            return None, []
        where_clause = "WHERE " + " AND ".join(all_conditions) if all_conditions else ""
        return where_clause, base_params + user_params

    def _fetch_visible_rows(self):
        where_clause, params = self._compose_history_where_clause()
        if where_clause is None:
            return [], 0
        conn = sqlite3.connect(DB_PATH)
        try:
            cursor = conn.cursor()
            count_query = f"""
                SELECT COUNT(*)
                FROM detection_history
                {where_clause}
            """
            cursor.execute(count_query, params)
            total_rows = int((cursor.fetchone() or [0])[0] or 0)
            total_pages = max(1, ceil(total_rows / self._page_size)) if total_rows else 1
            self._current_page = max(1, min(self._current_page, total_pages))
            offset = (self._current_page - 1) * self._page_size
            query = f"""
                SELECT id, url, result, risk_level, detection_time, username
                FROM detection_history
                {where_clause}
                ORDER BY detection_time DESC
                LIMIT ? OFFSET ?
            """
            cursor.execute(query, params + [self._page_size, offset])
            return cursor.fetchall(), total_rows
        finally:
            conn.close()

    def _fetch_export_rows(self):
        where_clause, params = self._compose_history_where_clause()
        if where_clause is None:
            return []
        conn = sqlite3.connect(DB_PATH)
        try:
            cursor = conn.cursor()
            query = f"""
                SELECT id, url, result, risk_level, detection_time, username, duration,
                       offline_score, online_score, ai_score, final_score, detail
                FROM detection_history
                {where_clause}
                ORDER BY detection_time DESC
            """
            cursor.execute(query, params)
            rows = []
            for row in cursor.fetchall():
                (
                    rid,
                    url,
                    result,
                    risk_level,
                    detection_time,
                    username,
                    duration,
                    offline_score,
                    online_score,
                    ai_score,
                    final_score,
                    detail_json,
                ) = row
                try:
                    detail = json.loads(detail_json) if detail_json else {}
                except (json.JSONDecodeError, ValueError):
                    detail = {}
                rows.append(
                    {
                        'id': rid,
                        'url': url,
                        'result': self._normalize_result_text(result),
                        'risk_level': self._normalize_risk_text(risk_level),
                        'detection_time': detection_time,
                        'username': username,
                        'duration': float(duration or 0.0),
                        'offline_score': float(offline_score or 0.0),
                        'online_score': float(online_score or 0.0),
                        'ai_score': float(ai_score or 0.0),
                        'final_score': float(final_score or 0.0),
                        'detail': detail,
                        'reason_tags': self._extract_reason_tags_from_payload(detail),
                    }
                )
            return rows
        finally:
            conn.close()

    def load_history(self):
        """根据当前筛选条件加载历史记录"""
        if not self._can_fill_history_table():
            return
        signature = self._current_filter_signature()
        if signature != self._last_filter_signature:
            self._last_filter_signature = signature
            self._current_page = 1
        rows, total_rows = self._fetch_visible_rows()
        self._total_rows = total_rows
        self._history_loaded_once = True
        self._render_history_rows(rows)
        self._update_pagination_state(len(rows))

    def _render_history_rows(self, rows):
        if not self._can_fill_history_table():
            return
        self._history_fill_token += 1
        token = self._history_fill_token
        self.table.setUpdatesEnabled(False)
        self.table.clearContents()
        self.table.setRowCount(len(rows))
        if not rows:
            self.table.setUpdatesEnabled(True)
            return
        self._fill_history_batch(rows, 0, token)

    def _fill_history_batch(self, rows, start_index, token, batch_size=72):
        if token != self._history_fill_token or not self._can_fill_history_table():
            return
        end_index = min(start_index + batch_size, len(rows))
        color_map = {'高': '#ff4d4d', '中': '#ffaa00', '低': '#ffff66', '正常': '#66ff66'}
        for i in range(start_index, end_index):
            if token != self._history_fill_token or not self._can_fill_history_table():
                return
            rid, url, res, risk, dt, uname = rows[i]
            res = self._normalize_result_text(res)
            risk = self._normalize_risk_text(risk)
            self.table.setItem(i, 0, QTableWidgetItem(str(rid)))
            self.table.setItem(i, 1, QTableWidgetItem(url))
            res_item = QTableWidgetItem(res)
            res_item.setForeground(QBrush(QColor(255, 80, 80) if res == "钓鱼" else QColor(100, 255, 100)))
            self.table.setItem(i, 2, res_item)
            risk_item = QTableWidgetItem(risk)
            risk_item.setForeground(QBrush(QColor(color_map.get(risk, 'white'))))
            self.table.setItem(i, 3, risk_item)
            self.table.setItem(i, 4, QTableWidgetItem(dt))
            self.table.setItem(i, 5, QTableWidgetItem(uname))
            op_item = QTableWidgetItem("操作")
            op_item.setTextAlignment(Qt.AlignCenter)
            op_item.setForeground(QBrush(QColor("#8de6ff")))
            self.table.setItem(i, 6, op_item)
        if end_index < len(rows):
            page_ref = weakref.ref(self)
            QTimer.singleShot(
                0,
                lambda r=rows, idx=end_index, current=token, size=batch_size, ref=page_ref:
                    HistoryPage._schedule_fill_batch(ref, r, idx, current, size),
            )
            return
        if not self._can_fill_history_table():
            return
        self.table.setUpdatesEnabled(True)
        from i18n import translate_widget_tree
        translate_widget_tree(self.table)

    def _show_row_action_menu(self, row, global_pos):
        rid_item = self.table.item(row, 0)
        url_item = self.table.item(row, 1)
        if rid_item is None or url_item is None:
            return
        rid = int(rid_item.text())
        url = url_item.text()
        menu = polish_menu(QMenu(self))
        action_detail = menu.addAction("详情")
        action_detail.triggered.connect(lambda _=False, record_id=rid: self.show_detail_by_id(record_id))
        action_recheck = menu.addAction("重检")
        action_recheck.triggered.connect(lambda _=False, target_url=url: self.recheck_url(target_url))
        action_delete = menu.addAction("删除")
        action_delete.triggered.connect(lambda _=False, record_id=rid: self.delete_single(record_id))
        menu.exec_(global_pos)

    def _handle_table_cell_clicked(self, row, column):
        if column != 6:
            return
        item_rect = self.table.visualItemRect(self.table.item(row, column))
        global_pos = self.table.viewport().mapToGlobal(item_rect.bottomRight())
        self._show_row_action_menu(row, global_pos)

    def show_detail_by_id(self, record_id):
        """根据记录 ID 显示检测详情"""
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT url, result, risk_level, detection_time, duration,
                   offline_score, online_score, ai_score, final_score, detail
            FROM detection_history WHERE id=?
        """, (record_id,))
        row = cursor.fetchone()
        conn.close()
        if not row:
            QMessageBox.warning(self, "错误", "记录不存在！")
            return

        (url, result, risk_level, detection_time, duration,
         offline_score, online_score, ai_score, final_score, detail_json) = row
        result = self._normalize_result_text(result)
        risk_level = self._normalize_risk_text(risk_level)

        payload = {}
        if detail_json:
            try:
                payload = json.loads(detail_json)
            except (json.JSONDecodeError, ValueError):
                payload = {}

        detail_root = {}
        if isinstance(payload, dict) and isinstance(payload.get('details'), dict):
            detail_root = payload.get('details') or {}
        engine_order = ['offline', 'online', 'ai', 'multimodal', 'behavior', 'adaptive', 'graph']
        engine_details = {}
        for engine in engine_order:
            value = None
            if isinstance(detail_root, dict):
                value = detail_root.get(engine)
            if value in (None, '', [], {}) and isinstance(payload, dict):
                value = payload.get(engine)
            if value not in (None, '', [], {}):
                engine_details[engine] = value

        extra_details = {}
        if isinstance(payload, dict):
            skip_keys = set(engine_order) | {'details', 'mode', 'summary', 'warnings', 'status_text', 'result_state', 'engine_statuses'}
            for key, value in payload.items():
                if key in skip_keys or value in (None, '', [], {}):
                    continue
                extra_details[key] = value
        if extra_details:
            engine_details['meta'] = extra_details

        result_dict = {
            'url': url,
            'result': result,
            'risk_level': risk_level,
            'detection_time': detection_time,
            'elapsed': float(duration or 0.0),
            'offline_score': float(offline_score or 0.0),
            'online_score': float(online_score or 0.0),
            'ai_score': float(ai_score or 0.0),
            'final_score': float(final_score or 0.0),
            'mode': (payload.get('mode') if isinstance(payload, dict) else None) or 'auto',
            'used_engines': [engine for engine in engine_order if engine in engine_details],
            'details': engine_details,
            'runtime': {
                'result_state': payload.get('result_state') if isinstance(payload, dict) else '',
                'status_text': payload.get('status_text') if isinstance(payload, dict) else '',
                'summary': payload.get('summary') if isinstance(payload, dict) else '',
                'warnings': payload.get('warnings') if isinstance(payload, dict) else [],
                'engine_statuses': payload.get('engine_statuses') if isinstance(payload, dict) else {},
            },
        }

        self._show_detail_dialog(result_dict)

    def _detail_label(self, key):
        field_map = {
            "url": "检测网址",
            "domain": "域名",
            "keyword_score": "关键词得分",
            "similarity_score": "相似度得分",
            "regex_score": "正则得分",
            "feature_score": "特征得分",
            "total_score": "综合得分",
            "risk_level": "风险等级",
            "details": "详情",
            "timestamp": "时间戳",
            "offline_score": "离线得分",
            "online_score": "在线得分",
            "ai_score": "AI 得分",
            "final_score": "最终得分",
            "elapsed": "检测耗时(秒)",
            "mode": "检测模式",
            "used_engines": "使用引擎",
            "virustotal": "VirusTotal",
            "sucuri": "Sucuri",
            "google": "Google 安全浏览",
            "ip_reputation": "IP 信誉",
            "urlscan": "URLScan",
            "risk": "风险等级",
            "confidence": "置信度",
            "reasons": "判定依据",
            "suggestion": "处理建议",
            "score": "得分",
            "offline": "离线检测",
            "online": "在线情报",
            "ai": "AI 检测",
            "multimodal": "多模态补充",
            "behavior": "行为分析",
            "adaptive": "自适应分析",
            "graph": "关系图谱",
            "engine": "引擎",
            "engines": "子引擎",
            "result": "检测结果",
            "detection_time": "检测时间",
            "summary": "摘要",
            "status": "状态",
            "status_text": "状态说明",
            "result_state": "结果状态",
            "warnings": "提醒信息",
            "engine_statuses": "引擎状态",
            "reason_tags": "风险原因",
            "keyword_categories": "关键词分类",
            "meta": "补充信息",
            "metadata": "附加信息",
            "screenshot": "截图",
        }
        return field_map.get(str(key), str(key))

    def _format_detail_value(self, value):
        if value is None:
            return ""
        if isinstance(value, bool):
            return "是" if value else "否"
        if isinstance(value, float):
            text = f"{value:.4f}".rstrip('0').rstrip('.')
            return text or "0"
        if isinstance(value, (list, tuple)) and all(not isinstance(item, (dict, list, tuple)) for item in value):
            return "".join(str(item) for item in value)
        text = str(value)
        if len(text) > 160:
            return text[:157] + "..."
        return text

    def _summarize_detail_value(self, value):
        if isinstance(value, dict):
            if value.get('risk_level') is not None and value.get('total_score') is not None:
                return f"{value.get('risk_level')} | 得分 {self._format_detail_value(value.get('total_score'))}"
            if value.get('risk_level') is not None and value.get('status') is not None:
                return f"{value.get('risk_level')} | {value.get('status')}"
            if value.get('status') is not None:
                return self._format_detail_value(value.get('status'))
            if value.get('summary'):
                return self._format_detail_value(value.get('summary'))
            return f"{len(value)} "
        if isinstance(value, (list, tuple)):
            return f"{len(value)} "
        return self._format_detail_value(value)

    def _append_detail_node(self, parent_item, key, value):
        label = self._detail_label(key)
        if isinstance(value, dict):
            node = QTreeWidgetItem([label, self._summarize_detail_value(value)])
            parent_item.addChild(node)
            for sub_key, sub_value in value.items():
                self._append_detail_node(node, sub_key, sub_value)
            return
        if isinstance(value, (list, tuple)):
            if not value:
                parent_item.addChild(QTreeWidgetItem([label, ""]))
                return
            if all(not isinstance(item, (dict, list, tuple)) for item in value):
                parent_item.addChild(QTreeWidgetItem([label, self._format_detail_value(value)]))
                return
            node = QTreeWidgetItem([label, self._summarize_detail_value(value)])
            parent_item.addChild(node)
            for index, item in enumerate(value, 1):
                child_label = f"条目 {index}"
                if isinstance(item, (dict, list, tuple)):
                    self._append_detail_node(node, child_label, item)
                else:
                    node.addChild(QTreeWidgetItem([child_label, self._format_detail_value(item)]))
            return
        parent_item.addChild(QTreeWidgetItem([label, self._format_detail_value(value)]))

    def _show_detail_dialog(self, result):
        dlg = QDialog(self)
        dlg.setWindowTitle("检测详情")
        dlg.resize(780, 680)
        polish_dialog_window(dlg, min_width=760, min_height=660)
        tokens = theme_palette()
        accent = tokens.get('accent', '#20d6b5')
        accent_soft = tokens.get('accent_soft', 'rgba(32,214,181,184)')
        panel_bg = tokens.get('panel_bg', 'rgba(8,20,38,199)')
        surface = tokens.get('surface', panel_bg)
        text_main = tokens.get('text_main', '#eaf4ff')
        header_bg = tokens.get('header_bg', surface)
        dlg.setStyleSheet(
            normalize_stylesheet(
                f'QDialog{{background:{panel_bg};color:{text_main};}}'
                f'QLabel{{color:{text_main};background:transparent;}}'
            )
        )

        layout = QVBoxLayout(dlg)

        tree = QTreeWidget()
        tree.setHeaderLabels(["项目", "详情"])
        tree.header().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        tree.header().setMinimumSectionSize(120)
        tree.header().setSectionResizeMode(1, QHeaderView.Stretch)
        tree.setAlternatingRowColors(True)
        tree.setStyleSheet(
            normalize_stylesheet(
                f'QTreeWidget{{background:{surface};color:{text_main};border:1px solid {accent_soft};'
                f'border-radius:16px;alternate-background-color:{panel_bg};}}'
                'QTreeWidget::item{padding:6px;background:transparent;}'
                f'QTreeWidget::item:selected{{background:{accent_soft};color:#ffffff;}}'
                f'QTreeWidget::branch{{background:transparent;}}'
                f'QHeaderView::section{{background:{header_bg};color:{accent};border:none;padding:8px;font-weight:700;}}'
            )
        )

        overview = QTreeWidgetItem(["检测概览", ""])
        overview.addChild(QTreeWidgetItem([self._detail_label("url"), self._format_detail_value(result.get('url'))]))
        overview.addChild(QTreeWidgetItem([self._detail_label("result"), self._format_detail_value(result.get('result'))]))
        overview.addChild(QTreeWidgetItem([self._detail_label("risk_level"), self._format_detail_value(result.get('risk_level'))]))
        overview.addChild(QTreeWidgetItem([self._detail_label("detection_time"), self._format_detail_value(result.get('detection_time'))]))
        overview.addChild(QTreeWidgetItem([self._detail_label("elapsed"), self._format_detail_value(result.get('elapsed'))]))
        overview.addChild(QTreeWidgetItem([self._detail_label("mode"), self._format_detail_value(result.get('mode'))]))
        overview.addChild(QTreeWidgetItem([self._detail_label("used_engines"), self._format_detail_value(result.get('used_engines', []))]))
        tree.addTopLevelItem(overview)

        reason_tags = self._extract_reason_tags(result)
        if reason_tags:
            reason_item = QTreeWidgetItem(["风险原因", self._format_reason_tags(reason_tags)])
            for index, tag in enumerate(reason_tags, 1):
                reason_item.addChild(QTreeWidgetItem([f"原因 {index}", tag]))
            tree.addTopLevelItem(reason_item)

        score_item = QTreeWidgetItem(["评分信息", ""])
        score_item.addChild(QTreeWidgetItem([self._detail_label("final_score"), self._format_detail_value(result.get('final_score'))]))
        score_item.addChild(QTreeWidgetItem([self._detail_label("offline_score"), self._format_detail_value(result.get('offline_score'))]))
        score_item.addChild(QTreeWidgetItem([self._detail_label("online_score"), self._format_detail_value(result.get('online_score'))]))
        score_item.addChild(QTreeWidgetItem([self._detail_label("ai_score"), self._format_detail_value(result.get('ai_score'))]))
        tree.addTopLevelItem(score_item)

        runtime = result.get('runtime') or {}
        if any(runtime.get(key) not in (None, "", [], {}) for key in ('result_state', 'status_text', 'summary', 'warnings', 'engine_statuses')):
            runtime_item = QTreeWidgetItem(["运行状态", ""])
            for key in ('result_state', 'status_text', 'summary', 'warnings'):
                value = runtime.get(key)
                if value not in (None, "", [], {}):
                    self._append_detail_node(runtime_item, key, value)
            # 引擎状态：每行一个引擎，显示名称、状态、耗时、得分
            engine_statuses = runtime.get('engine_statuses')
            if isinstance(engine_statuses, dict) and engine_statuses:
                _engine_labels = {
                    'offline': '离线规则引擎', 'online': '在线情报引擎', 'ai': 'AI 检测引擎',
                    'multimodal': '多模态补充引擎', 'behavior': '行为分析引擎',
                    'adaptive': '自适应分析引擎', 'graph': '关系图谱引擎',
                }
                _state_labels = {
                    'success': '执行成功', 'completed': '已完成', 'partial': '部分完成',
                    'failed': '执行失败', 'timeout': '检测超时', 'skipped': '未启用/已跳过',
                    'pending': '等待执行中', 'error': '执行错误', 'running': '正在运行',
                    'unknown': '状态未知', 'init': '初始化中',
                }
                for engine in ('offline', 'online', 'ai', 'multimodal', 'behavior', 'adaptive', 'graph'):
                    payload = engine_statuses.get(engine)
                    if not payload or not isinstance(payload, dict):
                        eng_label = _engine_labels.get(engine, engine)
                        runtime_item.addChild(QTreeWidgetItem([eng_label, '无数据']))
                        continue
                    state = str(payload.get('state') or 'unknown').lower()
                    elapsed = payload.get('elapsed')
                    score = payload.get('score')
                    status_text = payload.get('status_text') or ''
                    reason = payload.get('reason') or ''

                    eng_label = _engine_labels.get(engine, engine)
                    state_label = _state_labels.get(state, state)

                    eng_item = QTreeWidgetItem([eng_label, f'状态: {state_label}'])
                    if elapsed is not None:
                        try:
                            eng_item.addChild(QTreeWidgetItem(['  耗时', f'{float(elapsed):.2f} 秒']))
                        except (ValueError, TypeError):
                            pass
                    if score is not None:
                        try:
                            eng_item.addChild(QTreeWidgetItem(['  得分', f'{float(score):.4f}']))
                        except (ValueError, TypeError):
                            pass
                    if status_text:
                        eng_item.addChild(QTreeWidgetItem(['  说明', status_text]))
                    if reason:
                        eng_item.addChild(QTreeWidgetItem(['  原因', reason]))
                    runtime_item.addChild(eng_item)
            tree.addTopLevelItem(runtime_item)

        details = result.get('details') or {}
        for engine in ('offline', 'online', 'ai', 'multimodal', 'behavior', 'adaptive', 'graph', 'meta'):
            value = details.get(engine)
            if value in (None, '', [], {}):
                continue
            engine_item = QTreeWidgetItem([self._detail_label(engine), self._summarize_detail_value(value)])
            tree.addTopLevelItem(engine_item)
            if isinstance(value, dict):
                for sub_key, sub_value in value.items():
                    self._append_detail_node(engine_item, sub_key, sub_value)
            else:
                self._append_detail_node(engine_item, "details", value)

        for index in range(tree.topLevelItemCount()):
            top_item = tree.topLevelItem(index)
            top_item.setExpanded(True)
            for child_index in range(top_item.childCount()):
                child = top_item.child(child_index)
                if child.childCount() and child.childCount() <= 12:
                    child.setExpanded(True)

        layout.addWidget(tree)

        close_btn = HoverLiftButton("关闭")
        close_btn.setFixedSize(96, 36)
        close_btn.clicked.connect(dlg.accept)
        layout.addWidget(close_btn)
        close_btn.update()

        from i18n import translate_widget_tree
        translate_widget_tree(dlg)
        dlg.exec_()

    def show_detail_dialog(self, index):
        row = index.row()
        rid = int(self.table.item(row, 0).text())
        self.show_detail_by_id(rid)

    def recheck_url(self, url):
        if self._confirm("重新检", f"确定重新检测这个链接吗？\n{url}"):
            self.detection_requested.emit(url)

    def delete_single(self, rid):
        if self._confirm("确认删除", "确定删除这条历史记录吗？"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM detection_history WHERE id=?", (rid,))
            conn.commit()
            conn.close()
            self.load_history()

    def batch_delete(self):
        rows = set(item.row() for item in self.table.selectedItems())
        if not rows:
            self._info("未选择记录", "请先选中要删除的历史记录")
            return

        if not self._confirm("确认批量删除", f"确定删除选中 {len(rows)} 条记录吗？"):
            return
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        for r in rows:
            rid = int(self.table.item(r, 0).text())
            cursor.execute("DELETE FROM detection_history WHERE id=?", (rid,))
        conn.commit()
        conn.close()
        self.load_history()

    def export_all(self):
        export_rows = self._fetch_export_rows()
        if not export_rows:
            self._info("暂无数据", "当前筛选条件下没有可导出的检测记录")
            return
        default_name = f"检测历史报{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "导出检测报",
            os.path.join(os.path.expanduser("~"), f"{default_name}.html"),
            "HTML报告 (*.html);;JSON报告 (*.json);;PDF报告 (*.pdf);;CSV文件 (*.csv);;文本文件 (*.txt)",
        )
        if not path:
            return
        try:
            export_type = self._resolve_export_type(path, selected_filter)
            normalized_path = self._ensure_export_suffix(path, export_type)
            if export_type == 'csv':
                self._export_csv(normalized_path, export_rows)
            elif export_type == 'json':
                self._export_json(normalized_path, export_rows)
            elif export_type == 'txt':
                self._export_text(normalized_path, export_rows)
            elif export_type == 'pdf':
                self._export_pdf(normalized_path, export_rows)
            else:
                self._export_html(normalized_path, export_rows)
            self._info("导出成功", f"已导{len(export_rows)} 条历史记录。\n{normalized_path}")
        except (OSError, IOError, PermissionError) as e:
            self._warn("导出失败", str(e))

    def _resolve_export_type(self, path, selected_filter):
        suffix = os.path.splitext(path)[1].lower()
        if suffix in ('.csv', '.json', '.txt', '.html', '.pdf'):
            return suffix.lstrip('.')
        selected = str(selected_filter or '').lower()
        if 'json' in selected:
            return 'json'
        if 'pdf' in selected:
            return 'pdf'
        if 'csv' in selected:
            return 'csv'
        if '文本' in selected or 'txt' in selected:
            return 'txt'
        return 'html'

    def _ensure_export_suffix(self, path, export_type):
        suffix = f'.{export_type}'
        if path.lower().endswith(suffix):
            return path
        return path + suffix

    def _build_export_payload(self, rows):
        return {
            'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'username': self.username,
            'role': self.role,
            'filters': {
                'keyword': self.search_edit.text().strip(),
                'result': self.result_combo.currentText(),
                'risk': self.risk_combo.currentText(),
                'start_date': self.start_date.date().toString('yyyy-MM-dd'),
                'end_date': self.end_date.date().toString('yyyy-MM-dd'),
            },
            'records': rows,
        }

    def _export_csv(self, path, rows):
        with open(path, 'w', newline='', encoding='utf-8-sig') as handle:
            writer = csv.writer(handle)
            writer.writerow([
                "ID", "URL", "检测结果", "风险等级", "检测时间", "用户",
                "耗时(秒)", "离线得分", "在线得分", "AI得分", "最终得分", "风险原因", "检测详情"
            ])
            for item in rows:
                writer.writerow([
                    item['id'],
                    item['url'],
                    item['result'],
                    item['risk_level'],
                    item['detection_time'],
                    item['username'],
                    f"{item['duration']:.3f}",
                    f"{item['offline_score']:.3f}",
                    f"{item['online_score']:.3f}",
                    f"{item['ai_score']:.3f}",
                    f"{item['final_score']:.3f}",
                    self._format_reason_tags(item.get('reason_tags')),
                    json.dumps(item['detail'], ensure_ascii=False),
                ])

    def _export_json(self, path, rows):
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(self._build_export_payload(rows), handle, ensure_ascii=False, indent=2)

    def _export_text(self, path, rows):
        payload = self._build_export_payload(rows)
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write("检测历史报告\n\n")
            handle.write(f"导出时间：{payload['generated_at']}\n")
            handle.write(f"导出用户：{payload['username']} ({payload['role']})\n")
            handle.write(
                f"筛选条件：关键字={payload['filters']['keyword'] or '-'}，"
                f"结果={payload['filters']['result']}，风险={payload['filters']['risk']}，"
                f"时间={payload['filters']['start_date']} ~ {payload['filters']['end_date']}\n\n"
            )
            for index, item in enumerate(rows, 1):
                handle.write(
                    f"[{index}] {item['url']}\n"
                    f"结果：{item['result']} | 风险：{item['risk_level']} | 最终得分：{item['final_score']:.3f}\n"
                    f"时间：{item['detection_time']} | 用户：{item['username']} | 耗时：{item['duration']:.3f}s\n"
                    f"风险原因：{self._format_reason_tags(item.get('reason_tags'))}\n"
                    f"详情：{self._format_detail_text(item['detail'])}\n\n"
                )

    def _export_html(self, path, rows):
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(self._render_html_report(rows))

    def _export_pdf(self, path, rows):
        document = QTextDocument()
        document.setDefaultFont(QFont("Microsoft YaHei UI", 10))
        document.setHtml(self._render_html_report(rows))
        writer = QPdfWriter(path)
        if hasattr(writer, 'setPageSize'):
            writer.setPageSize(QPageSize(QPageSize.A4))
        if hasattr(writer, 'setResolution'):
            writer.setResolution(96)
        print_method = getattr(document, 'print_', None) or getattr(document, 'print')
        print_method(writer)

    def _render_html_report(self, rows):
        payload = self._build_export_payload(rows)
        table_rows = []
        for item in rows:
            table_rows.append(
                "<tr>"
                f"<td>{item['id']}</td>"
                f"<td>{html.escape(item['url'])}</td>"
                f"<td>{html.escape(item['result'])}</td>"
                f"<td>{html.escape(item['risk_level'])}</td>"
                f"<td>{html.escape(str(item['detection_time']))}</td>"
                f"<td>{html.escape(item['username'] or '-')}</td>"
                f"<td>{item['final_score']:.3f}</td>"
                f"<td>{html.escape(self._format_reason_tags(item.get('reason_tags')))}</td>"
                f"<td>{html.escape(self._format_detail_text(item['detail']))}</td>"
                "</tr>"
            )
        filter_text = (
            f"关键词：{html.escape(payload['filters']['keyword'] or '-')}"
            f" / 结果：{html.escape(payload['filters']['result'])}"
            f" / 风险：{html.escape(payload['filters']['risk'])}"
            f" / 时间：{html.escape(payload['filters']['start_date'])} ~ {html.escape(payload['filters']['end_date'])}"
        )
        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>检测历史报/title>
  <style>
    body {{ font-family: 'Microsoft YaHei UI', 'Segoe UI', sans-serif; color: #17324d; margin: 24px; }}
    h1 {{ margin-bottom: 8px; }}
    .meta {{ color: #4a6782; margin-bottom: 18px; }}
    table {{ width: 100%; border-collapse: collapse; table-layout: fixed; }}
    th, td {{ border: 1px solid #c8d9eb; padding: 8px; vertical-align: top; word-break: break-word; }}
    th {{ background: #eef6fd; }}
    tr:nth-child(even) {{ background: #f8fbff; }}
  </style>
</head>
<body>
  <h1>检测历史报/h1>
  <div class="meta">导出时间：{html.escape(payload['generated_at'])}</div>
  <div class="meta">导出用户：{html.escape(payload['username'])} ({html.escape(payload['role'])})</div>
  <div class="meta">{filter_text}</div>
  <table>
    <thead>
      <tr>
        <th style="width:5%;">ID</th>
        <th style="width:22%;">URL</th>
        <th style="width:9%;">结果</th>
        <th style="width:9%;">风险</th>
        <th style="width:16%;">检测时/th>
        <th style="width:10%;">用户</th>
        <th style="width:8%;">得分</th>
        <th style="width:14%;">风险原因</th>
        <th style="width:17%;">详情摘要</th>
      </tr>
    </thead>
    <tbody>
      {' '.join(table_rows)}
    </tbody>
  </table>
</body>
</html>"""

    def _format_detail_text(self, detail):
        if not detail:
            return ''
        if isinstance(detail, dict):
            summary = []
            reason_tags = self._extract_reason_tags_from_payload(detail)
            if reason_tags:
                summary.append(f"风险原因: {self._format_reason_tags(reason_tags)}")
            detail_items = list(detail.items())[:3] if reason_tags else list(detail.items())[:4]
            for key, value in detail_items:
                if isinstance(value, dict):
                    if 'risk_level' in value:
                        summary.append(f"{key}: 风险={value.get('risk_level')}")
                    elif 'score' in value:
                        summary.append(f"{key}: 得分={value.get('score')}")
                    else:
                        summary.append(f"{key}: {','.join(list(value.keys())[:3])}")
                else:
                    summary.append(f"{key}: {value}")
            return ''.join(summary)
        return str(detail)

    def clear_all_history(self):
        # 同样，只清空当前用户可见的记录；这里保留现有逻辑：仅允许超级管理员执行全量清空。
        if self.role != 'super_admin':
            self._warn("权限不足", "只有超级管理员可以清空全部历史记录")
            return
        if self._confirm("确认清空", "确定要清空所有历史记录吗？此操作不可撤销"):
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM detection_history")
            conn.commit()
            conn.close()
            self.load_history()
            self._info("清空完成", "所有历史记录已清空")

    def cleanup_old_data(self):
        """清理过期的检测历史数"""
        from db_manager import get_db_manager
        
        db = get_db_manager()
        stats = db.get_stats()
        
        if stats['total_detections'] == 0:
            self._info("无需清理", "当前没有检测记录")
            return
        
        if not self._confirm("确认清理", f"当前共有 {stats['total_detections']} 条检测记录。\n确定清理90天前的过期数据吗？\n收藏记录将被保留"):
            return
        
        try:
            deleted = db.cleanup_old_data(days_to_keep=90, keep_favorites=True)
            self.load_history()
            if deleted > 0:
                self._info("清理完成", f"已删除 {deleted} 条过期检测记录")
            else:
                self._info("无需清理", "没有找到需要清理的过期记录")
        except Exception as e:
            self._warn("清理失败", f"清理过程中出错：{e}")

    def refresh_language(self):
        """刷新界面语言"""
        from i18n import tr, translate_widget_tree
        if hasattr(self, 'search_edit'):
            self.search_edit.setPlaceholderText(tr('placeholder.search', '搜索URL或关键词...'))
        if hasattr(self, 'export_btn'):
            self.export_btn.setText(tr('button.export', '导出'))
        if hasattr(self, 'clear_btn'):
            self.clear_btn.setText(tr('button.clear', '清空'))
        self.load_history()
        translate_widget_tree(self)
        QTimer.singleShot(0, lambda: translate_widget_tree(self))
