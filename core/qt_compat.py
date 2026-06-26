"""Qt 兼容层。

优先使用 PySide6；如果环境里没有，再回退到 PyQt5。
这样可以逐步完成迁移，同时保持现有页面代码可运行。
"""

from __future__ import annotations

import os

QT_BINDING = "PySide6"


def _qtwebengine_allowed() -> bool:
    platform = os.environ.get("QT_QPA_PLATFORM", "").lower()
    return platform not in {"offscreen", "minimal"}

try:
    from PySide6.QtCore import *  # noqa: F401,F403
    from PySide6.QtGui import *  # noqa: F401,F403
    from PySide6.QtWidgets import *  # noqa: F401,F403
    if _qtwebengine_allowed():
        from PySide6.QtWebEngineCore import *  # noqa: F401,F403
        from PySide6.QtWebEngineWidgets import *  # noqa: F401,F403

    pyqtSignal = Signal
    pyqtProperty = Property
    pyqtSlot = Slot

    if not hasattr(QApplication, "exec_"):
        QApplication.exec_ = QApplication.exec
    if not hasattr(QDialog, "exec_"):
        QDialog.exec_ = QDialog.exec
    if not hasattr(QMenu, "exec_"):
        QMenu.exec_ = QMenu.exec
    if "QAction" not in globals():
        from PySide6.QtGui import QAction  # noqa: F401
    if hasattr(QDate, "toPython") and not hasattr(QDate, "toPyDate"):
        QDate.toPyDate = QDate.toPython
    if hasattr(QDateTime, "toPython") and not hasattr(QDateTime, "toPyDateTime"):
        QDateTime.toPyDateTime = QDateTime.toPython
except ImportError:
    QT_BINDING = "PyQt5"
    from PyQt5.QtCore import *  # type: ignore # noqa: F401,F403
    from PyQt5.QtGui import *  # type: ignore # noqa: F401,F403
    from PyQt5.QtWidgets import *  # type: ignore # noqa: F401,F403
    if _qtwebengine_allowed():
        try:
            from PyQt5.QtWebEngineCore import *  # type: ignore # noqa: F401,F403
            from PyQt5.QtWebEngineWidgets import *  # type: ignore # noqa: F401,F403
        except ImportError:
            pass


_BaseQMessageBox = QMessageBox


def _message_box_stylesheet() -> str:
    return (
        "QMessageBox{background:rgba(5,18,35,0.98);color:#eaf6ff;border:1px solid rgba(78,178,255,0.22);"
        "border-radius:18px;}"
        "QLabel#qt_msgbox_label{color:#eef8ff;font-size:15px;font-weight:700;line-height:1.5;"
        "min-width:380px;max-width:560px;padding:4px 2px 6px 2px;}"
        "QLabel#qt_msgbox_informativelabel{color:#9fd7ff;font-size:13px;line-height:1.5;"
        "min-width:380px;max-width:560px;padding:0 2px 2px 2px;}"
        "QLabel#qt_msgboxex_icon_label{min-width:54px;max-width:54px;padding:0;margin:0 10px 0 0;}"
        "QTextEdit{background:rgba(7,24,44,0.92);color:#dff0ff;border:1px solid rgba(78,178,255,0.18);"
        "border-radius:12px;padding:10px;font-size:12px;selection-background-color:rgba(34,139,255,0.28);"
        "min-width:420px;min-height:120px;}"
        "QMessageBox QPushButton{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,"
        "stop:0 rgba(24,170,255,0.94),stop:0.55 rgba(15,103,237,0.96),stop:1 rgba(7,47,124,0.98));"
        "color:#eff8ff;border:1px solid rgba(100,215,255,0.34);border-radius:12px;padding:9px 20px;"
        "font-weight:700;min-width:98px;min-height:38px;}"
        "QMessageBox QPushButton:hover{background:qlineargradient(x1:0,y1:0,x2:0,y2:1,"
        "stop:0 rgba(51,186,255,0.96),stop:0.55 rgba(24,122,255,0.98),stop:1 rgba(10,62,150,1.0));}"
    )


def _localize_message_box_buttons(box):
    mapping = {
        _BaseQMessageBox.Ok: "确定",
        _BaseQMessageBox.Cancel: "取消",
        _BaseQMessageBox.Yes: "继续",
        _BaseQMessageBox.No: "取消",
        _BaseQMessageBox.Close: "关闭",
        _BaseQMessageBox.Save: "保存",
        _BaseQMessageBox.Apply: "应用",
        _BaseQMessageBox.Retry: "重试",
        _BaseQMessageBox.Ignore: "忽略",
        _BaseQMessageBox.Abort: "终止",
    }
    for button in box.buttons():
        standard = box.standardButton(button)
        if standard in mapping:
            button.setText(mapping[standard])
        button.setCursor(Qt.PointingHandCursor)


def _prepare_message_box(box):
    if box is None:
        return None
    try:
        box.setStyleSheet(_message_box_stylesheet())
        box.setWindowFlag(Qt.WindowContextHelpButtonHint, False)
        box.setTextInteractionFlags(Qt.TextSelectableByMouse)
    except Exception:
        pass

    for label in box.findChildren(QLabel):
        try:
            name = (label.objectName() or "").lower()
            pixmap = label.pixmap()
            if "icon" in name or (pixmap is not None and not pixmap.isNull()):
                label.setMinimumWidth(54)
                label.setMaximumWidth(54)
                label.setAlignment(Qt.AlignTop | Qt.AlignHCenter)
            else:
                label.setWordWrap(True)
                label.setMinimumWidth(0)
                label.setMaximumWidth(560)
                label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        except Exception:
            continue

    for text_edit in box.findChildren(QTextEdit):
        try:
            text_edit.setReadOnly(True)
            text_edit.setLineWrapMode(QTextEdit.WidgetWidth)
        except Exception:
            continue

    _localize_message_box_buttons(box)
    try:
        box.adjustSize()
        box.setMinimumWidth(max(box.minimumWidth(), 460))
    except Exception:
        pass
    return box


class QMessageBox(_BaseQMessageBox):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        _prepare_message_box(self)

    def apply_message_box_chrome(self):
        _prepare_message_box(self)

    def exec(self):
        _prepare_message_box(self)
        return super().exec()

    def exec_(self):
        _prepare_message_box(self)
        base_exec = getattr(super(), "exec_", None)
        if callable(base_exec):
            return base_exec()
        return super().exec()

    @classmethod
    def _show_box(
        cls,
        parent,
        title,
        text,
        icon,
        buttons=None,
        default_button=None,
        informative_text=None,
        detailed_text=None,
        rich_text=False,
    ):
        box = cls(parent)
        box.setWindowTitle(str(title or "提示"))
        box.setIcon(icon)
        box.setTextFormat(Qt.RichText if rich_text else Qt.PlainText)
        box.setText(str(text or ""))
        if informative_text:
            box.setInformativeText(str(informative_text))
        if detailed_text:
            box.setDetailedText(str(detailed_text))
        if buttons is not None:
            box.setStandardButtons(buttons)
        if default_button not in (None, cls.NoButton):
            box.setDefaultButton(default_button)
        return box.exec_()

    @classmethod
    def information(cls, parent, title, text, buttons=_BaseQMessageBox.Ok, defaultButton=_BaseQMessageBox.NoButton):
        return cls._show_box(parent, title, text, cls.Information, buttons, defaultButton)

    @classmethod
    def warning(cls, parent, title, text, buttons=_BaseQMessageBox.Ok, defaultButton=_BaseQMessageBox.NoButton):
        return cls._show_box(parent, title, text, cls.Warning, buttons, defaultButton)

    @classmethod
    def critical(cls, parent, title, text, buttons=_BaseQMessageBox.Ok, defaultButton=_BaseQMessageBox.NoButton):
        return cls._show_box(parent, title, text, cls.Critical, buttons, defaultButton)

    @classmethod
    def question(cls, parent, title, text, buttons=_BaseQMessageBox.Yes | _BaseQMessageBox.No, defaultButton=_BaseQMessageBox.NoButton):
        return cls._show_box(parent, title, text, cls.Question, buttons, defaultButton)

    @classmethod
    def about(cls, parent, title, text):
        return cls._show_box(parent, title, text, cls.NoIcon, cls.Ok, rich_text=True)


def vispy_app_name() -> str:
    return "pyside6" if QT_BINDING == "PySide6" else "pyqt5"


def _iter_parent_chain(widget):
    current = widget
    while current is not None:
        yield current
        parent = getattr(current, "parent", None)
        current = parent() if callable(parent) else parent


def _should_block_wheel_change(widget) -> bool:
    has_guard_target = False
    for current in _iter_parent_chain(widget):
        if isinstance(current, QAbstractItemView):
            return False
        if isinstance(current, (QComboBox, QAbstractSpinBox)):
            has_guard_target = True
    return has_guard_target


class _InputWheelGuard(QObject):
    def eventFilter(self, watched, event):
        if event is None or event.type() != QEvent.Wheel:
            return False
        if _should_block_wheel_change(watched):
            try:
                event.ignore()
            except Exception:
                pass
            return True
        return False


def install_input_wheel_guard(app=None):
    if app is None:
        app = QApplication.instance()
    if app is None:
        return None
    guard = getattr(app, "_phishing_input_wheel_guard", None)
    if guard is not None:
        return guard
    guard = _InputWheelGuard(app)
    app.installEventFilter(guard)
    app._phishing_input_wheel_guard = guard
    return guard
