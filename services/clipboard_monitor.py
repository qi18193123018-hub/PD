"""剪贴板监控、托盘入口与快捷检测窗口。"""

from __future__ import annotations

import re

from qt_compat import (
    QAction,
    QApplication,
    QBrush,
    QColor,
    QFrame,
    QFormLayout,
    QHBoxLayout,
    QIcon,
    QLabel,
    QLineEdit,
    QLinearGradient,
    QMenu,
    QPainter,
    QPen,
    QPixmap,
    QPushButton,
    QSystemTrayIcon,
    Qt,
    QThread,
    QTimer,
    QVBoxLayout,
    QWidget,
    pyqtSignal,
)
from url_utils import normalize_user_url
from visual_effects import polish_dialog_window


FULL_URL_PATTERN = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>'\"()]+")
DOMAIN_PATTERN = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|edu|gov|io|co|cc|top|xyz|vip|info|site|me|tv|club|shop|app|tech|online|pro|biz|dev)"
    r"(?::\d{1,5})?(?:/[^\s<>'\"]*)?"
)


def _dedupe_keep_order(values):
    seen = set()
    ordered = []
    for value in values:
        item = str(value or "").strip()
        if not item or item in seen:
            continue
        seen.add(item)
        ordered.append(item)
    return ordered


def _extract_candidate_urls(text: str):
    payload = str(text or "").strip()
    if not payload:
        return []
    candidates = []
    occupied_ranges = []
    for match in FULL_URL_PATTERN.finditer(payload):
        candidates.append(match.group(0))
        occupied_ranges.append((match.start(), match.end()))
    for match in DOMAIN_PATTERN.finditer(payload):
        start, end = match.span()
        if any(start < used_end and end > used_start for used_start, used_end in occupied_ranges):
            continue
        candidates.append(match.group(0))
    normalized = []
    for candidate in _dedupe_keep_order(candidates):
        url, error = normalize_user_url(candidate)
        if not error and url:
            normalized.append(url)
    return _dedupe_keep_order(normalized)


def _result_metadata(result: dict | None):
    result = result or {}
    details = result.get("details") or {}
    online = details.get("online") or {}
    metadata = online.get("metadata") or {}
    title = (
        metadata.get("title")
        or online.get("title")
        or result.get("title")
        or "-"
    )
    ip_value = (
        metadata.get("ip")
        or online.get("ip")
        or online.get("ip_address")
        or "-"
    )
    return {
        "title": str(title or "-").strip() or "-",
        "ip": str(ip_value or "-").strip() or "-",
        "country": str(metadata.get("country") or online.get("country") or "-").strip() or "-",
        "risk_level": str(result.get("risk_level") or "未知").strip() or "未知",
        "final_score": float(result.get("final_score", 0.0) or 0.0),
        "elapsed": float(result.get("elapsed", 0.0) or 0.0),
        "status_text": str(result.get("status_text") or "已完成").strip() or "已完成",
    }


class DetectUrlWorker(QThread):
    result_ready = pyqtSignal(str, dict)
    error_occurred = pyqtSignal(str, str)

    def __init__(self, detector, url, username="", analysis_profile="quick"):
        super().__init__(None)
        self.detector = detector
        self.url = url
        self.username = username
        self.analysis_profile = analysis_profile

    def run(self):
        if self.detector is None:
            self.error_occurred.emit(self.url, "检测引擎尚未初始化。")
            return
        try:
            result = self.detector.detect(
                self.url,
                username=self.username or None,
                save_history=False,
                analysis_profile=self.analysis_profile,
            )
            self.result_ready.emit(self.url, result or {})
        except Exception as exc:
            self.error_occurred.emit(self.url, str(exc))


class ClipboardMonitor(QWidget):
    """后台剪贴板 URL 监控。"""

    suspicious_url_detected = pyqtSignal(str, dict)
    url_checked = pyqtSignal(str, dict)
    check_failed = pyqtSignal(str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.parent_window = parent
        self.detector = None
        self.enabled = False
        self.last_clipboard_text = ""
        self._pending_urls = []
        self._worker = None
        self._clipboard = QApplication.clipboard()

        self.clipboard_timer = QTimer(self)
        self.clipboard_timer.setInterval(1200)
        self.clipboard_timer.timeout.connect(self.check_clipboard)

        if self._clipboard is not None:
            try:
                self._clipboard.dataChanged.connect(self._on_clipboard_changed)
            except Exception:
                pass

    def set_detector(self, detector):
        self.detector = detector

    def toggle_monitoring(self):
        self.set_enabled(not self.enabled)

    def set_enabled(self, enabled: bool):
        target = bool(enabled)
        if self.enabled == target:
            return
        self.enabled = target
        if self.enabled:
            self.clipboard_timer.start()
            self.check_clipboard(force=True)
        else:
            self.clipboard_timer.stop()
            self._pending_urls.clear()

    def _on_clipboard_changed(self):
        if not self.enabled:
            return
        self.check_clipboard(force=False)

    def check_clipboard(self, force=False):
        if not self.enabled or self._clipboard is None:
            return
        text = str(self._clipboard.text() or "")
        if not text:
            return
        if not force and text == self.last_clipboard_text:
            return
        self.last_clipboard_text = text
        urls = self.extract_urls(text)
        for url in urls:
            self._enqueue_url(url)
        self._process_next_url()

    def extract_urls(self, text):
        return _extract_candidate_urls(text)

    def _enqueue_url(self, url):
        candidate = str(url or "").strip()
        if not candidate:
            return
        if candidate not in self._pending_urls:
            self._pending_urls.append(candidate)

    def _process_next_url(self):
        if not self.enabled:
            return
        worker = getattr(self, "_worker", None)
        if worker is not None and worker.isRunning():
            return
        if not self._pending_urls:
            return
        url = self._pending_urls.pop(0)
        username = getattr(self.parent_window, "username", "") if self.parent_window else ""
        self._worker = DetectUrlWorker(
            self.detector,
            url,
            username=username,
            analysis_profile="quick",
        )
        self._worker.result_ready.connect(self._on_worker_finished)
        self._worker.error_occurred.connect(self._on_worker_failed)
        self._worker.finished.connect(self._release_worker)
        self._worker.start()

    def _release_worker(self):
        worker = getattr(self, "_worker", None)
        if worker is None:
            self._process_next_url()
            return
        if worker.isRunning():
            return
        try:
            worker.deleteLater()
        except Exception:
            pass
        self._worker = None
        self._process_next_url()

    def _on_worker_finished(self, url, result):
        self.url_checked.emit(url, result)
        risk = str((result or {}).get("risk_level") or "未知").strip()
        if risk in {"高", "中"}:
            self.suspicious_url_detected.emit(url, result)

    def _on_worker_failed(self, url, message):
        self.check_failed.emit(url, message)

    def cleanup(self):
        if self.clipboard_timer.isActive():
            self.clipboard_timer.stop()
        self.enabled = False
        self._pending_urls.clear()
        worker = getattr(self, "_worker", None)
        if worker is not None:
            try:
                worker.requestInterruption()
                worker.quit()
                worker.wait(1500)
            except Exception:
                pass
            if not worker.isRunning():
                try:
                    worker.deleteLater()
                except Exception:
                    pass
                self._worker = None


class FloatingIcon(QWidget):
    """桌面悬浮快捷入口。"""

    clicked = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(None)
        self.parent_window = parent
        self._drag_offset = None
        self._dragging = False
        self._press_pos = None
        self.setWindowFlags(Qt.Tool | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WA_ShowWithoutActivating, True)
        self.setFixedSize(72, 72)
        self.setToolTip("快捷检测")

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.rect().adjusted(4, 4, -4, -4)
        shadow_rect = rect.adjusted(2, 3, 2, 3)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(2, 10, 24, 130))
        painter.drawEllipse(shadow_rect)

        gradient = QLinearGradient(rect.topLeft(), rect.bottomRight())
        gradient.setColorAt(0, QColor("#1bf0d4"))
        gradient.setColorAt(0.55, QColor("#11bdf4"))
        gradient.setColorAt(1, QColor("#1d6cff"))
        painter.setBrush(QBrush(gradient))
        painter.setPen(QPen(QColor(220, 249, 255, 190), 1.5))
        painter.drawEllipse(rect)

        inner = rect.adjusted(7, 7, -7, -7)
        painter.setBrush(QColor(5, 18, 35, 228))
        painter.setPen(QPen(QColor(96, 231, 255, 140), 1.2))
        painter.drawEllipse(inner)

        painter.setPen(QColor("#eaf9ff"))
        font = painter.font()
        font.setPointSize(16)
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(inner, Qt.AlignCenter, "检")

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._press_pos = event.globalPos()
            self._drag_offset = event.globalPos() - self.frameGeometry().topLeft()
            self._dragging = False
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if event.buttons() & Qt.LeftButton and self._drag_offset is not None:
            self.move(event.globalPos() - self._drag_offset)
            if self._press_pos is not None:
                self._dragging = (event.globalPos() - self._press_pos).manhattanLength() > 6
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton:
            moved = self._dragging
            self._drag_offset = None
            self._dragging = False
            if not moved:
                self.clicked.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)


class QuickDetectWindow(QWidget):
    """托盘和悬浮窗使用的独立快捷检测窗口。"""

    def __init__(self, detector=None, parent=None):
        super().__init__(None)
        self.parent_window = parent
        self.detector = detector
        self._worker = None
        self._drag_offset = None

        self.setWindowFlags(Qt.Tool | Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        self.setAttribute(Qt.WA_StyledBackground, True)
        self.setFixedSize(430, 360)
        self._build_ui()

    def _build_ui(self):
        self.setObjectName("QuickDetectWindow")
        polish_dialog_window(self, min_width=430, min_height=360)
        self.setStyleSheet(
            "QWidget#QuickDetectWindow{background:rgba(5,18,35,246);color:#eef8ff;border:1px solid rgba(65,210,255,0.22);border-radius:20px;}"
            "QFrame#QuickDetectCard{background:rgba(8,24,45,0.96);border:1px solid rgba(65,210,255,0.14);border-radius:16px;}"
            "QLabel#QuickTitle{font-size:18px;font-weight:800;color:#eef8ff;border:none;background:transparent;}"
            "QLabel#QuickSubtitle{font-size:12px;color:#9dc8ea;border:none;background:transparent;}"
            "QLabel#QuickStatus{font-size:12px;color:#9ed6ff;border:none;background:transparent;padding:2px 4px;}"
            "QLabel#QuickRisk{font-size:20px;font-weight:800;color:#eef8ff;border:none;background:transparent;}"
            "QLabel#QuickField{font-size:12px;font-weight:700;color:#8fc8ee;border:none;background:transparent;padding:2px 0;}"
            "QLabel#QuickValue{font-size:14px;color:#eef8ff;border:none;background:transparent;padding:2px 0;}"
            "QLineEdit{background:rgba(7,22,42,0.95);border:1px solid rgba(65,210,255,0.22);border-radius:12px;padding:10px 12px;color:#eef8ff;font-size:13px;}"
            "QLineEdit:focus{border:1px solid rgba(65,210,255,0.5);}"
            "QPushButton{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 rgba(24,170,255,0.95),stop:1 rgba(8,88,230,0.95));"
            "border:1px solid rgba(120,226,255,0.24);border-radius:12px;padding:10px 14px;color:#f3fbff;font-weight:700;min-height:18px;}"
            "QPushButton:hover{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 rgba(48,186,255,0.98),stop:1 rgba(12,104,246,0.98));}"
            "QPushButton#GhostBtn{background:rgba(10,34,60,0.96);}"
            "QPushButton#CloseBtn{background:rgba(255,255,255,0.04);border:none;min-width:32px;max-width:32px;padding:6px;font-size:16px;}"
            "QPushButton#CloseBtn:hover{background:rgba(255,255,255,0.10);}"
        )

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        title_box = QVBoxLayout()
        title_box.setSpacing(3)
        title = QLabel("快捷检测")
        title.setObjectName("QuickTitle")
        subtitle = QLabel("从托盘或悬浮窗直接检测网址。")
        subtitle.setObjectName("QuickSubtitle")
        subtitle.setWordWrap(True)
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header.addLayout(title_box, 1)
        close_btn = QPushButton("×")
        close_btn.setObjectName("CloseBtn")
        close_btn.clicked.connect(self.hide)
        header.addWidget(close_btn)
        root.addLayout(header)

        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("请输入网址，例如：https://example.com")
        self.url_edit.returnPressed.connect(self.start_detection)
        root.addWidget(self.url_edit)

        action_row = QHBoxLayout()
        action_row.setSpacing(10)
        self.paste_btn = QPushButton("读取剪贴板")
        self.paste_btn.setObjectName("GhostBtn")
        self.paste_btn.clicked.connect(self.prefill_from_clipboard)
        action_row.addWidget(self.paste_btn)
        self.detect_btn = QPushButton("开始检测")
        self.detect_btn.clicked.connect(self.start_detection)
        action_row.addWidget(self.detect_btn)
        root.addLayout(action_row)

        self.status_label = QLabel("状态：等待输入网址。")
        self.status_label.setObjectName("QuickStatus")
        self.status_label.setWordWrap(True)
        root.addWidget(self.status_label)

        card = QFrame()
        card.setObjectName("QuickDetectCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(14, 14, 14, 14)
        card_layout.setSpacing(10)

        self.risk_label = QLabel("风险等级：未检测")
        self.risk_label.setObjectName("QuickRisk")
        card_layout.addWidget(self.risk_label)

        form = QFormLayout()
        form.setContentsMargins(0, 0, 0, 0)
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(8)

        self.url_value = self._make_value_label("尚未检测")
        self.title_value = self._make_value_label("-")
        self.ip_value = self._make_value_label("-")
        self.score_value = self._make_value_label("-")
        self.status_value = self._make_value_label("-")

        form.addRow(self._make_field_label("检测网址："), self.url_value)
        form.addRow(self._make_field_label("网站标题："), self.title_value)
        form.addRow(self._make_field_label("IP 地址："), self.ip_value)
        form.addRow(self._make_field_label("综合得分："), self.score_value)
        form.addRow(self._make_field_label("检测状态："), self.status_value)
        card_layout.addLayout(form)
        root.addWidget(card, 1)

    def _make_field_label(self, text):
        label = QLabel(text)
        label.setObjectName("QuickField")
        label.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        return label

    def _make_value_label(self, text):
        label = QLabel(text)
        label.setObjectName("QuickValue")
        label.setWordWrap(True)
        label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        return label

    def set_detector(self, detector):
        self.detector = detector

    def prefill_from_clipboard(self):
        clipboard = QApplication.clipboard()
        if clipboard is None:
            return
        urls = _extract_candidate_urls(clipboard.text())
        if urls:
            self.url_edit.setText(urls[0])
            self.url_edit.selectAll()

    def showEvent(self, event):
        super().showEvent(event)
        if not self.url_edit.text().strip():
            self.prefill_from_clipboard()
        self.url_edit.setFocus()
        self.url_edit.selectAll()

    def start_detection(self):
        raw_url = self.url_edit.text().strip()
        normalized_url, error = normalize_user_url(raw_url)
        if error:
            self.status_label.setText(f"状态：{error}")
            self.status_value.setText("输入无效")
            return
        if self._worker is not None and self._worker.isRunning():
            self.status_label.setText("状态：正在检测上一条网址，请稍候。")
            return

        self.detect_btn.setEnabled(False)
        self.detect_btn.setText("检测中...")
        self.url_value.setText(normalized_url)
        self.title_value.setText("正在获取...")
        self.ip_value.setText("正在获取...")
        self.score_value.setText("计算中...")
        self.status_value.setText("检测中")
        self.status_label.setText("状态：正在进行快捷检测，只返回关键结果。")

        username = getattr(self.parent_window, "username", "") if self.parent_window else ""
        self._worker = DetectUrlWorker(
            self.detector,
            normalized_url,
            username=username,
            analysis_profile="quick",
        )
        self._worker.result_ready.connect(self._on_detect_finished)
        self._worker.error_occurred.connect(self._on_detect_failed)
        self._worker.finished.connect(self._release_worker)
        self._worker.start()

    def _release_worker(self):
        worker = getattr(self, "_worker", None)
        if worker is None or worker.isRunning():
            return
        try:
            worker.deleteLater()
        except Exception:
            pass
        self._worker = None
        self.detect_btn.setEnabled(True)
        self.detect_btn.setText("开始检测")

    def _on_detect_finished(self, url, result):
        meta = _result_metadata(result)
        risk = meta["risk_level"]
        palette = {
            "高": "#ff6b7a",
            "中": "#ffb347",
            "低": "#ffd86b",
            "正常": "#63d979",
        }
        accent = palette.get(risk, "#4ac6ff")
        self.risk_label.setText(f"风险等级：{risk}")
        self.risk_label.setStyleSheet(
            f"font-size:20px;font-weight:800;color:{accent};border:none;background:transparent;"
        )
        self.url_value.setText(url)
        self.title_value.setText(meta["title"])
        self.ip_value.setText(meta["ip"])
        self.score_value.setText(f"{meta['final_score']:.3f}")
        self.status_value.setText(meta["status_text"])
        self.status_label.setText(
            f"状态：检测完成，用时 {meta['elapsed']:.3f}s。"
        )

    def _on_detect_failed(self, url, message):
        self.risk_label.setText("风险等级：检测失败")
        self.risk_label.setStyleSheet(
            "font-size:20px;font-weight:800;color:#ff7f8a;border:none;background:transparent;"
        )
        self.url_value.setText(url or "-")
        self.title_value.setText("-")
        self.ip_value.setText("-")
        self.score_value.setText("-")
        self.status_value.setText("检测失败")
        self.status_label.setText(f"状态：{message}")

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._drag_offset = event.globalPos() - self.frameGeometry().topLeft()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if event.buttons() & Qt.LeftButton and self._drag_offset is not None:
            self.move(event.globalPos() - self._drag_offset)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._drag_offset = None
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def cleanup(self):
        worker = getattr(self, "_worker", None)
        if worker is not None:
            try:
                worker.requestInterruption()
                worker.quit()
                worker.wait(1500)
            except Exception:
                pass
            if not worker.isRunning():
                try:
                    worker.deleteLater()
                except Exception:
                    pass
                self._worker = None


class SystemTrayIcon(QSystemTrayIcon):
    """系统托盘入口。"""

    def __init__(self, parent=None):
        super().__init__(self.create_icon(), parent)
        self.parent_window = parent
        self.setVisible(True)
        self.setToolTip("钓鱼链接检测系统")

        menu = QMenu()
        menu.setStyleSheet(
            "QMenu{background:rgba(8,24,45,245);color:#eef8ff;"
            "border:1px solid rgba(78,178,255,0.18);border-radius:14px;padding:8px;}"
            "QMenu::item{padding:10px 18px;border-radius:8px;}"
            "QMenu::item:selected{background:rgba(39,164,255,0.18);}"
            "QMenu::separator{height:1px;background:rgba(78,178,255,0.16);margin:6px 8px;}"
        )
        show_action = QAction("显示主界面", self)
        show_action.triggered.connect(self.show_main_window)
        menu.addAction(show_action)

        quick_detect_action = QAction("快捷检测", self)
        quick_detect_action.triggered.connect(self.show_quick_detect)
        menu.addAction(quick_detect_action)

        menu.addSeparator()

        quit_action = QAction("退出程序", self)
        quit_action.triggered.connect(self.quit_app)
        menu.addAction(quit_action)

        self.setContextMenu(menu)
        self.activated.connect(self.on_activated)

    def create_icon(self):
        pixmap = QPixmap(64, 64)
        pixmap.fill(Qt.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)
        gradient = QLinearGradient(0, 0, 64, 64)
        gradient.setColorAt(0, QColor(0, 255, 200))
        gradient.setColorAt(1, QColor(0, 212, 255))
        painter.setBrush(QBrush(gradient))
        painter.setPen(QPen(QColor(0, 255, 200), 2))
        painter.drawRoundedRect(8, 8, 48, 48, 10, 10)
        painter.setPen(QPen(QColor(5, 8, 16), 3))
        painter.drawText(18, 39, "PD")
        painter.end()
        return QIcon(pixmap)

    def on_activated(self, reason):
        if reason == QSystemTrayIcon.Trigger:
            self.show_main_window()

    def show_main_window(self):
        if self.parent_window:
            self.parent_window.showNormal()
            self.parent_window.raise_()
            self.parent_window.activateWindow()

    def show_quick_detect(self):
        if self.parent_window and hasattr(self.parent_window, "show_quick_detect_window"):
            self.parent_window.show_quick_detect_window(activate=True)

    def show_alert(self, title, message, level="info", timeout_ms=8000):
        icon_map = {
            "info": QSystemTrayIcon.Information,
            "warning": QSystemTrayIcon.Warning,
            "error": QSystemTrayIcon.Critical,
        }
        try:
            self.showMessage(
                str(title or "提示"),
                str(message or ""),
                icon_map.get(str(level or "info").lower(), QSystemTrayIcon.Information),
                int(timeout_ms or 8000),
            )
        except Exception:
            pass

    def quit_app(self):
        QApplication.quit()
