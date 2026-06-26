"""Shortcut manager module.

Supports global and UI shortcuts.
"""
from __future__ import annotations

import json
import os
from typing import Any, Callable, Dict, List, Optional, Tuple

SHORTCUTS_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'shortcuts.json')

DEFAULT_SHORTCUTS = {
    'detect': {'key': 'Ctrl+Return', 'description': '开始检'},
    'clear': {'key': 'Ctrl+L', 'description': '清空输入'},
    'paste': {'key': 'Ctrl+V', 'description': '粘贴URL'},
    'copy_result': {'key': 'Ctrl+Shift+C', 'description': '复制结果'},
    'export': {'key': 'Ctrl+E', 'description': '导出结果'},
    'report': {'key': 'Ctrl+R', 'description': '生成报告'},
    'settings': {'key': 'Ctrl+,', 'description': '打开设置'},
    'history': {'key': 'Ctrl+H', 'description': '查看历史'},
    'stats': {'key': 'Ctrl+Shift+S', 'description': '查看统计'},
    'batch_detect': {'key': 'Ctrl+B', 'description': '批量检'},
    'quick_detect': {'key': 'Ctrl+Q', 'description': '快速检'},
    'toggle_monitor': {'key': 'Ctrl+M', 'description': '切换监控'},
    'fullscreen': {'key': 'F11', 'description': '全屏模式'},
}


def _clone_shortcuts(source: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, str]]:
    return {
        str(action): dict(info or {})
        for action, info in (source or {}).items()
    }


class ShortcutManager:
    """快捷键管理器"""

    def __init__(self):
        self._shortcuts: Dict[str, Dict[str, str]] = {}
        self._callbacks: Dict[str, Callable] = {}
        self._qt_shortcuts: Dict[str, Any] = {}
        self._parent_widget = None
        self._loaded = False

    def load_shortcuts(self) -> Dict[str, Dict[str, str]]:
        """从文件加载快捷键配置"""
        self._shortcuts = _clone_shortcuts(DEFAULT_SHORTCUTS)

        if os.path.exists(SHORTCUTS_FILE):
            try:
                with open(SHORTCUTS_FILE, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    for key, value in data.get('shortcuts', {}).items():
                        if key in self._shortcuts and isinstance(value, dict):
                            merged = dict(self._shortcuts[key])
                            if value.get('key') is not None:
                                merged['key'] = str(value.get('key') or '')
                            if value.get('description') is not None:
                                merged['description'] = str(value.get('description') or '')
                            self._shortcuts[key] = merged
            except (json.JSONDecodeError, OSError):
                pass

        self._loaded = True
        return _clone_shortcuts(self._shortcuts)

    def save_shortcuts(self) -> bool:
        """保存快捷键配置到文件"""
        try:
            data = {
                'version': '1.0',
                'shortcuts': _clone_shortcuts(self._shortcuts),
            }
            with open(SHORTCUTS_FILE, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            return True
        except OSError:
            return False

    def get_shortcut(self, action: str) -> Optional[str]:
        """获取指定动作的快捷键"""
        if not self._loaded:
            self.load_shortcuts()
        shortcut = self._shortcuts.get(action)
        return shortcut.get('key') if shortcut else None

    def get_shortcut_info(self, action: str) -> Optional[Dict[str, str]]:
        """获取指定动作的快捷键信息"""
        if not self._loaded:
            self.load_shortcuts()
        return self._shortcuts.get(action)

    def set_shortcut(self, action: str, key: str) -> bool:
        """设置指定动作的快捷键"""
        if not self._loaded:
            self.load_shortcuts()

        if action not in self._shortcuts:
            return False

        self._shortcuts[action]['key'] = key
        result = self.save_shortcuts()
        if result and action in self._callbacks:
            self._register_qt_shortcut(action, key)
        return result

    def reset_shortcut(self, action: str) -> bool:
        """重置指定动作的快捷键为默认值"""
        if action in DEFAULT_SHORTCUTS:
            self._shortcuts[action] = dict(DEFAULT_SHORTCUTS[action])
            result = self.save_shortcuts()
            if result and action in self._callbacks:
                self._register_qt_shortcut(action, self._shortcuts[action].get('key', ''))
            return result
        return False

    def reset_all(self) -> bool:
        """重置所有快捷键为默认值"""
        self._shortcuts = _clone_shortcuts(DEFAULT_SHORTCUTS)
        result = self.save_shortcuts()
        if result:
            for action in self._callbacks:
                info = self._shortcuts.get(action) or {}
                self._register_qt_shortcut(action, info.get('key', ''))
        return result

    def get_all_shortcuts(self) -> Dict[str, Dict[str, str]]:
        """获取所有快捷键配置"""
        if not self._loaded:
            self.load_shortcuts()
        return _clone_shortcuts(self._shortcuts)

    def register_callback(self, action: str, callback: Callable) -> None:
        """注册快捷键回调函数"""
        self._callbacks[action] = callback

    def unregister_callback(self, action: str) -> None:
        """取消注册快捷键回调函数"""
        self._callbacks.pop(action, None)

    def set_parent_widget(self, widget: Any) -> None:
        """设置父窗口部件，用于创建Qt快捷键"""
        self._parent_widget = widget

    def register_all_qt_shortcuts(self, parent: Any = None) -> None:
        """注册所有快捷键到Qt"""
        if parent:
            self._parent_widget = parent

        if not self._parent_widget:
            return

        if not self._loaded:
            self.load_shortcuts()

        for action, callback in self._callbacks.items():
            info = self._shortcuts.get(action)
            if info and info.get('key'):
                self._register_qt_shortcut(action, info['key'])

    def _register_qt_shortcut(self, action: str, key: str) -> None:
        """注册单个快捷键到Qt"""
        if not self._parent_widget:
            return

        try:
            from qt_compat import QShortcut, QKeySequence

            if action in self._qt_shortcuts:
                old_shortcut = self._qt_shortcuts[action]
                if hasattr(old_shortcut, 'setEnabled'):
                    old_shortcut.setEnabled(False)
                del self._qt_shortcuts[action]

            callback = self._callbacks.get(action)
            if not callback:
                return

            key_seq = QKeySequence(key)
            shortcut = QShortcut(key_seq, self._parent_widget)
            shortcut.activated.connect(callback)
            self._qt_shortcuts[action] = shortcut

        except Exception as e:
            print(f'[WARN] Failed to register shortcut {action}: {e}')

    def _convert_key_to_qt(self, key: str) -> Any:
        """将快捷键字符串转换为Qt的QKeySequence"""
        try:
            from qt_compat import QKeySequence
            return QKeySequence(key)
        except Exception:
            return None

    def trigger(self, action: str) -> bool:
        """触发快捷键动作"""
        callback = self._callbacks.get(action)
        if callback:
            try:
                callback()
                return True
            except Exception:
                pass
        return False

    def find_conflicts(self, key: str, exclude_action: Optional[str] = None) -> List[str]:
        """查找快捷键冲突"""
        conflicts = []
        for action, info in self._shortcuts.items():
            if action == exclude_action:
                continue
            if info.get('key') == key:
                conflicts.append(action)
        return conflicts

    def is_valid_key(self, key: str) -> Tuple[bool, str]:
        """验证快捷键是否有效"""
        if not key or not key.strip():
            return False, '快捷键不能为'

        parts = key.split('+')
        if len(parts) < 1:
            return False, '快捷键格式无'

        modifiers = {'Ctrl', 'Alt', 'Shift', 'Meta'}
        has_modifier = any(p in modifiers for p in parts[:-1])

        if len(parts) > 1 and not has_modifier:
            return False, '组合键必须包含Ctrl、Alt、Shift或Meta'

        valid_keys = set('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')
        valid_keys.update({'Return', 'Enter', 'Space', 'Tab', 'Escape', 'Backspace'})
        valid_keys.update({f'F{i}' for i in range(1, 13)})
        valid_keys.update({'Up', 'Down', 'Left', 'Right', 'Home', 'End', 'PageUp', 'PageDown'})
        valid_keys.update({'Insert', 'Delete'})

        last_key = parts[-1]
        if last_key not in valid_keys and len(last_key) != 1:
            return False, f'无效的按 {last_key}'

        return True, ''


_shortcut_manager: Optional[ShortcutManager] = None


def get_shortcut_manager() -> ShortcutManager:
    """获取快捷键管理器单例"""
    global _shortcut_manager
    if _shortcut_manager is None:
        _shortcut_manager = ShortcutManager()
        _shortcut_manager.load_shortcuts()
    return _shortcut_manager
