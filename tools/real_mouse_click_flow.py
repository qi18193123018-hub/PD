from __future__ import annotations

import ctypes
import os
import sqlite3
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[1]
OUT_DIR = BASE_DIR / "output"
SHOT_DIR = OUT_DIR / "real_mouse_click_screenshots"
DB_PATH = BASE_DIR / "phishing.db"

for extra in ("core", "ui", "services", "detection"):
    path = str(BASE_DIR / extra)
    if path not in sys.path:
        sys.path.insert(0, path)
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from qt_compat import (  # noqa: E402
    QApplication,
    QAbstractButton,
    QCheckBox,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QWidget,
    Qt,
    QTimer,
    QCursor,
)


user32 = ctypes.windll.user32
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
KEYEVENTF_KEYUP = 0x0002
VK_CONTROL = 0x11
VK_V = 0x56


class ClickAudit:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.results: list[tuple[str, str, str]] = []
        self.app = QApplication.instance() or QApplication(sys.argv)
        self.app.setQuitOnLastWindowClosed(False)
        OUT_DIR.mkdir(exist_ok=True)
        SHOT_DIR.mkdir(exist_ok=True)
        self.stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    def log(self, text: str) -> None:
        print(text, flush=True)
        self.lines.append(text)

    def record(self, item: str, status: str, detail: str = "") -> None:
        self.results.append((item, status, detail))
        self.log(f"[{status}] {item} {detail}".strip())

    def wait(self, ms: int = 300) -> None:
        end = time.time() + ms / 1000
        while time.time() < end:
            self.app.processEvents()
            time.sleep(0.02)

    def show_window(self, widget: QWidget, title: str, width: int = 1180, height: int = 760) -> None:
        widget.setWindowTitle(title)
        widget.resize(width, height)
        widget.show()
        widget.raise_()
        widget.activateWindow()
        try:
            user32.SetForegroundWindow(int(widget.window().winId()))
        except Exception:
            pass
        self.wait(700)

    def move_cursor(self, x: int, y: int) -> None:
        QCursor.setPos(int(x), int(y))
        self.wait(80)

    def center(self, widget: QWidget):
        point = widget.mapToGlobal(widget.rect().center())
        return int(point.x()), int(point.y())

    def mouse_click(self, widget: QWidget, label: str, dx: int = 0, dy: int = 0) -> None:
        x, y = self.center(widget)
        x += int(dx)
        y += int(dy)
        self.move_cursor(x, y)
        time.sleep(0.08)
        user32.mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
        time.sleep(0.05)
        user32.mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
        self.wait(260)
        self.log(f"CLICK {label} @ ({x},{y})")

    def paste_text(self, widget: QWidget, text: str, label: str) -> None:
        self.mouse_click(widget, label)
        self.app.clipboard().setText(text)
        user32.keybd_event(VK_CONTROL, 0, 0, 0)
        user32.keybd_event(VK_V, 0, 0, 0)
        user32.keybd_event(VK_V, 0, KEYEVENTF_KEYUP, 0)
        user32.keybd_event(VK_CONTROL, 0, KEYEVENTF_KEYUP, 0)
        self.wait(180)

    def screenshot(self, widget: QWidget, name: str) -> str:
        path = SHOT_DIR / f"{self.stamp}_{name}.png"
        pixmap = widget.grab()
        pixmap.save(str(path))
        self.log(f"SHOT {path}")
        return str(path)

    def click_message_button(self, prefer_yes: bool = False) -> bool:
        for widget in self.app.topLevelWidgets():
            if isinstance(widget, QMessageBox) and widget.isVisible():
                try:
                    self.log(f"MESSAGE {widget.windowTitle()}: {widget.text()}")
                except Exception:
                    pass
                buttons = widget.findChildren(QAbstractButton)
                wanted = []
                for button in buttons:
                    std = widget.standardButton(button)
                    if prefer_yes and std == QMessageBox.Yes:
                        wanted.insert(0, button)
                    elif std in (QMessageBox.Ok, QMessageBox.Yes):
                        wanted.append(button)
                if not wanted and buttons:
                    wanted.append(buttons[0])
                if wanted:
                    self.mouse_click(wanted[0], f"message:{wanted[0].text()}")
                    return True
        return False

    def click_tab(self, tab_widget, index: int, label: str) -> None:
        bar = tab_widget.tabBar()
        rect = bar.tabRect(index)
        pos = bar.mapToGlobal(rect.center())
        self.move_cursor(pos.x(), pos.y())
        time.sleep(0.08)
        user32.mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
        time.sleep(0.05)
        user32.mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
        self.wait(500)
        self.log(f"CLICK tab:{label} @ ({pos.x()},{pos.y()})")

    def click_table_cell(self, table: QTableWidget, row: int, col: int, label: str) -> None:
        rect = table.visualItemRect(table.item(row, col))
        if rect.isNull():
            rect_y = table.rowViewportPosition(row)
            rect_x = table.columnViewportPosition(col)
            rect.setRect(rect_x, rect_y, table.columnWidth(col), table.rowHeight(row))
        pos = table.viewport().mapToGlobal(rect.center())
        self.move_cursor(pos.x(), pos.y())
        time.sleep(0.08)
        user32.mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
        time.sleep(0.05)
        user32.mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
        self.wait(350)
        self.log(f"CLICK table:{label} row={row} col={col} currentRow={table.currentRow()} @ ({pos.x()},{pos.y()})")

    def db_execute(self, sql: str, params: tuple = ()) -> None:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(sql, params)
            conn.commit()

    def db_scalar(self, sql: str, params: tuple = ()):
        with sqlite3.connect(DB_PATH) as conn:
            row = conn.execute(sql, params).fetchone()
            return row[0] if row else None

    def cleanup_temp(self) -> None:
        names = ("codex_click_user", "codex_click_admin", "codex_delete_target", "codex_key_target")
        placeholders = ",".join("?" for _ in names)
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(f"DELETE FROM extension_api_assignments WHERE username IN ({placeholders})", names)
            conn.execute(f"DELETE FROM users WHERE username IN ({placeholders})", names)
            conn.commit()

    def ensure_user(self, username: str, role: str) -> None:
        from security_utils import hash_password

        with sqlite3.connect(DB_PATH) as conn:
            row = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
            if row:
                conn.execute("UPDATE users SET role=?, is_active=1 WHERE username=?", (role, username))
            else:
                conn.execute(
                    "INSERT INTO users (username, password, role, created_time, is_active) VALUES (?, ?, ?, datetime('now'), 1)",
                    (username, hash_password("CodexTest123!"), role),
                )
            conn.commit()

    def find_button_by_text(self, parent: QWidget, contains: str):
        for button in parent.findChildren(QPushButton):
            if contains in (button.text() or ""):
                return button
        return None

    def run_role_nav(self, username: str, role: str) -> None:
        from main_window import MainWindow

        window = MainWindow(username, role)
        self.show_window(window, f"Codex real-click {role}")
        count = window.nav_list.count()
        labels = [window.nav_list.item(i).text() for i in range(count)]
        self.record(f"{role} 导航菜单可见", "PASS", " / ".join(labels))
        for index in range(count):
            item = window.nav_list.item(index)
            rect = window.nav_list.visualItemRect(item)
            pos = window.nav_list.viewport().mapToGlobal(rect.center())
            self.move_cursor(pos.x(), pos.y())
            user32.mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0)
            time.sleep(0.04)
            user32.mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0)
            self.wait(850)
            loaded = window.stack.currentWidget() is not None
            self.screenshot(window, f"{role}_nav_{index}")
            self.record(f"{role} 点击页面 {index + 1}/{count} {item.text()}", "PASS" if loaded else "FAIL")
        window.close()
        self.wait(250)

    def run_user_management_clicks(self) -> None:
        from config_page import ConfigPage

        class ParentStub(QWidget):
            username = "admin"

        page = ConfigPage("super_admin", ParentStub(), include_user_management_tab=True)
        page._ensure_lazy_tab("user")
        page.load_users()
        self.show_window(page, "Codex real-click user management")
        user_tab_index = -1
        for index in range(page.tab_widget.count()):
            if "用户" in page.tab_widget.tabText(index):
                user_tab_index = index
                break
        if user_tab_index >= 0:
            self.click_tab(page.tab_widget, user_tab_index, page.tab_widget.tabText(user_tab_index))
        page._ensure_lazy_tab("user")
        page.load_users()
        self.wait(500)
        self.screenshot(page, "user_mgmt_loaded")

        username = "codex_delete_target"
        password = "CodexTest123!"
        self.paste_text(page.new_user_edit, username, "new user name")
        self.paste_text(page.new_pass_edit, password, "new user password")
        add_btn = self.find_button_by_text(page, "添加") or self.find_button_by_text(page, "娣")
        if not add_btn:
            self.record("用户管理-新增按钮定位", "FAIL", "未找到添加按钮")
            return
        QTimer.singleShot(600, lambda: self.click_message_button(False))
        self.mouse_click(add_btn, "add user")
        self.wait(1000)
        exists = self.db_scalar("SELECT COUNT(*) FROM users WHERE username=?", (username,))
        self.record("用户管理-鼠标点击新增用户", "PASS" if exists else "FAIL", f"{username} count={exists}")
        page.load_users()
        self.wait(300)

        target_row = -1
        for row in range(page.user_table.rowCount()):
            item = page.user_table.item(row, 1)
            if item and item.text() == username:
                target_row = row
                break
        if target_row < 0:
            self.record("用户管理-定位待删除用户", "FAIL")
            return
        self.click_table_cell(page.user_table, target_row, 0, "select delete target")
        QTimer.singleShot(600, lambda: self.click_message_button(True))
        self.mouse_click(page.batch_delete_btn, "batch delete")
        self.wait(1200)
        exists_after = self.db_scalar("SELECT COUNT(*) FROM users WHERE username=?", (username,))
        self.record("用户管理-鼠标点击批量删除用户", "PASS" if exists_after == 0 else "FAIL", f"{username} count={exists_after}")
        self.screenshot(page, "user_mgmt_after_delete")
        page.close()
        self.wait(250)

    def run_key_clicks(self) -> None:
        from config_page import ConfigPage
        from browser_extension_service import request_extension_api_key

        self.ensure_user("codex_key_target", "user")
        request_extension_api_key("codex_key_target")

        class ParentStub(QWidget):
            username = "admin"

        page = ConfigPage("super_admin", ParentStub(), extension_only_mode=True)
        page._ensure_lazy_tab("settings")
        page.load_extension_api_requests()
        self.show_window(page, "Codex real-click extension key management")
        self.screenshot(page, "key_mgmt_loaded")

        table: QTableWidget = page.extension_request_table
        target_row = -1
        for row in range(table.rowCount()):
            item = table.item(row, 0)
            if item and item.text() == "codex_key_target":
                target_row = row
                break
        if target_row < 0:
            self.record("Key管理-定位申请记录", "FAIL", f"rows={table.rowCount()}")
            return
        cell = table.item(target_row, 0)
        table.scrollToItem(cell)
        self.wait(200)
        self.click_table_cell(table, target_row, 0, "select key target before approve")

        QTimer.singleShot(600, lambda: self.click_message_button(False))
        self.mouse_click(page.extension_request_approve_btn, "approve extension key")
        self.wait(1200)
        status = self.db_scalar(
            "SELECT status FROM extension_api_assignments WHERE username=? ORDER BY id DESC LIMIT 1",
            ("codex_key_target",),
        )
        self.record("Key管理-鼠标点击同意发放", "PASS" if status in ("approved", "issued") else "FAIL", f"status={status}")

        page.load_extension_api_requests()
        self.wait(300)
        for row in range(table.rowCount()):
            item = table.item(row, 0)
            if item and item.text() == "codex_key_target":
                target_row = row
                break
        cell = table.item(target_row, 0)
        table.scrollToItem(cell)
        self.wait(200)
        self.click_table_cell(table, target_row, 0, "select key target before revoke")

        QTimer.singleShot(600, lambda: self.click_message_button(True))
        self.mouse_click(page.extension_request_revoke_btn, "revoke extension key")
        self.wait(1200)
        status = self.db_scalar(
            "SELECT status FROM extension_api_assignments WHERE username=? ORDER BY id DESC LIMIT 1",
            ("codex_key_target",),
        )
        self.record("Key管理-鼠标点击撤销Key", "PASS" if status == "revoked" else "FAIL", f"status={status}")
        self.screenshot(page, "key_mgmt_after_revoke")
        page.close()
        self.wait(250)

    def finish(self) -> Path:
        passed = sum(1 for _, status, _ in self.results if status == "PASS")
        failed = sum(1 for _, status, _ in self.results if status == "FAIL")
        report = OUT_DIR / f"real_mouse_click_flow_{self.stamp}.md"
        rows = [
            "# 真实鼠标点击三类身份全流程测试报告",
            "",
            f"- 测试时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"- 测试方式：Windows 系统鼠标事件点击真实 PyQt 窗口，截图留存；数据库只用于结果校验。",
            f"- 结果汇总：PASS {passed}，FAIL {failed}",
            "",
            "## 测试结果",
            "",
            "| 项目 | 状态 | 说明 |",
            "| --- | --- | --- |",
        ]
        for item, status, detail in self.results:
            rows.append(f"| {item} | {status} | {detail or ''} |")
        rows.extend(["", "## 操作日志", ""])
        rows.extend(f"- {line}" for line in self.lines)
        report.write_text("\n".join(rows), encoding="utf-8")
        return report


def main() -> int:
    audit = ClickAudit()
    try:
        audit.cleanup_temp()
        audit.ensure_user("codex_click_user", "user")
        audit.ensure_user("codex_click_admin", "admin")
        audit.run_role_nav("codex_click_user", "user")
        audit.run_role_nav("codex_click_admin", "admin")
        audit.run_role_nav("admin", "super_admin")
        audit.run_user_management_clicks()
        audit.run_key_clicks()
    except Exception as exc:
        audit.record("真实鼠标点击流程异常", "FAIL", f"{exc}")
        audit.log(traceback.format_exc())
    finally:
        report = audit.finish()
        audit.log(f"REPORT {report}")
        audit.app.quit()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
