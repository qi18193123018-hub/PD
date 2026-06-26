"""Notification service module.

Desktop notifications and detection alerts.
"""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


class NotificationManager:
    """通知管理器"""

    def __init__(self):
        self._notifications: List[Dict[str, Any]] = []
        self._callbacks: List[Callable] = []
        self._enabled = True
        self._sound_enabled = True
        self._load_settings()

    def _load_settings(self) -> None:
        """加载通知设置"""
        try:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS notification_settings (
                    id INTEGER PRIMARY KEY,
                    enabled INTEGER DEFAULT 1,
                    sound_enabled INTEGER DEFAULT 1
                )
            ''')
            cursor.execute('SELECT enabled, sound_enabled FROM notification_settings WHERE id = 1')
            row = cursor.fetchone()
            if row:
                self._enabled = bool(row[0])
                self._sound_enabled = bool(row[1])
            conn.close()
        except sqlite3.Error:
            pass

    def _save_settings(self) -> None:
        """保存通知设置"""
        try:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO notification_settings (id, enabled, sound_enabled)
                VALUES (1, ?, ?)
            ''', (int(self._enabled), int(self._sound_enabled)))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

    def is_enabled(self) -> bool:
        return self._enabled

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self._save_settings()

    def is_sound_enabled(self) -> bool:
        return self._sound_enabled

    def set_sound_enabled(self, enabled: bool) -> None:
        self._sound_enabled = enabled
        self._save_settings()

    def show_notification(
        self,
        title: str,
        message: str,
        level: str = 'info',
        duration: int = 5000,
    ) -> None:
        """显示通知"""
        if not self._enabled:
            return

        notification = {
            'title': title,
            'message': message,
            'level': level,
            'duration': duration,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        }
        self._notifications.append(notification)
        self._notify_callbacks(notification)
        self._show_desktop_notification(title, message, level)

    def show_detection_complete(
        self,
        url: str,
        risk_level: str,
        score: float,
    ) -> None:
        """显示检测完成通知"""
        level_colors = {
            '': 'error',
            '': 'warning',
            '': 'info',
            '正常': 'success',
        }
        level = level_colors.get(risk_level, 'info')

        title = f"检测完- {risk_level}风险"
        message = f"URL: {url[:50]}{'...' if len(url) > 50 else ''}\n得分: {score:.2f}"

        self.show_notification(title, message, level)

    def show_high_risk_warning(self, url: str, details: str = '') -> None:
        """显示高风险警告"""
        title = "⚠️ 高风险警"
        message = f"检测到高风险网站！\nURL: {url[:50]}{'...' if len(url) > 50 else ''}"
        if details:
            message += f"\n{details[:100]}"

        self.show_notification(title, message, 'error', duration=10000)

    def show_update_available(self, version: str) -> None:
        """显示更新可用通知"""
        title = "更新可用"
        message = f"新版 {version} 已发布，请及时更新"
        self.show_notification(title, message, 'info')

    def show_backup_reminder(self) -> None:
        """显示备份提醒"""
        title = "备份提醒"
        message = "建议定期备份您的检测数据和配置"
        self.show_notification(title, message, 'info')

    def _show_desktop_notification(
        self,
        title: str,
        message: str,
        level: str,
    ) -> None:
        """显示桌面通知"""
        try:
            from qt_compat import QSystemTrayIcon, QMessageBox, QApplication

            app = QApplication.instance()
            if app is None:
                return

            icon_map = {
                'info': QSystemTrayIcon.Information,
                'success': QSystemTrayIcon.Information,
                'warning': QSystemTrayIcon.Warning,
                'error': QSystemTrayIcon.Critical,
            }

            icon = icon_map.get(level, QSystemTrayIcon.Information)

            tray = getattr(app, '_tray_icon', None)
            if tray and tray.isVisible():
                tray.showMessage(title, message, icon, 5000)
        except Exception:
            pass

    def register_callback(self, callback: Callable) -> None:
        """注册通知回调"""
        self._callbacks.append(callback)

    def unregister_callback(self, callback: Callable) -> None:
        """取消注册通知回调"""
        if callback in self._callbacks:
            self._callbacks.remove(callback)

    def _notify_callbacks(self, notification: Dict[str, Any]) -> None:
        """通知所有回调"""
        for callback in self._callbacks:
            try:
                callback(notification)
            except Exception:
                pass

    def get_recent_notifications(self, limit: int = 20) -> List[Dict[str, Any]]:
        """获取最近的通知"""
        return self._notifications[-limit:]

    def clear_notifications(self) -> None:
        """清除所有通知"""
        self._notifications.clear()


_notification_manager: Optional[NotificationManager] = None


def get_notification_manager() -> NotificationManager:
    """获取通知管理器单例"""
    global _notification_manager
    if _notification_manager is None:
        _notification_manager = NotificationManager()
    return _notification_manager


def notify(title: str, message: str, level: str = 'info') -> None:
    """快捷通知函数"""
    get_notification_manager().show_notification(title, message, level)


def notify_detection_complete(url: str, risk_level: str, score: float) -> None:
    """快捷检测完成通知函数"""
    get_notification_manager().show_detection_complete(url, risk_level, score)


def notify_high_risk(url: str, details: str = '') -> None:
    """快捷高风险警告函数"""
    get_notification_manager().show_high_risk_warning(url, details)
