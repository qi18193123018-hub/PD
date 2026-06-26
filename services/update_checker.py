"""
自动更新检查模块。

支持检查新版本并提示用户更新。
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime
from typing import Any, Callable, Dict, Optional, Tuple

import requests

UPDATE_CONFIG_FILE = os.path.join(os.path.dirname(__file__), 'update_config.json')

CURRENT_VERSION = '1.0.0'
UPDATE_CHECK_URL = 'https://api.github.com/repos/your-repo/phishing-detector/releases/latest'
VERSION_FILE_URL = 'https://raw.githubusercontent.com/your-repo/phishing-detector/main/version.json'


class UpdateChecker:
    """更新检查器。"""

    def __init__(self):
        self._last_check: Optional[str] = None
        self._update_available = False
        self._latest_version: Optional[str] = None
        self._download_url: Optional[str] = None
        self._release_notes: Optional[str] = None
        self._config: Dict[str, Any] = {}
        self._load_config()

    def _load_config(self) -> None:
        """加载更新配置。"""
        if os.path.exists(UPDATE_CONFIG_FILE):
            try:
                with open(UPDATE_CONFIG_FILE, 'r', encoding='utf-8') as f:
                    self._config = json.load(f)
                    self._last_check = self._config.get('last_check')
            except (json.JSONDecodeError, OSError):
                self._config = {}

    def _save_config(self) -> None:
        """保存更新配置。"""
        try:
            self._config['last_check'] = self._last_check
            self._config['auto_check'] = self._config.get('auto_check', True)
            with open(UPDATE_CONFIG_FILE, 'w', encoding='utf-8') as f:
                json.dump(self._config, f, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def is_auto_check_enabled(self) -> bool:
        """检查是否启用自动检查。"""
        return self._config.get('auto_check', True)

    def set_auto_check(self, enabled: bool) -> None:
        """设置是否启用自动检查。"""
        self._config['auto_check'] = enabled
        self._save_config()

    def should_check(self) -> bool:
        """检查是否应该进行更新检查。"""
        if not self.is_auto_check_enabled():
            return False

        if not self._last_check:
            return True

        try:
            last = datetime.strptime(self._last_check, '%Y-%m-%d')
            now = datetime.now()
            return (now - last).days >= 1
        except ValueError:
            return True

    def check_for_updates(
        self,
        callback: Optional[Callable[[bool, Optional[str], Optional[str]], None]] = None,
    ) -> None:
        """检查更新（异步）。"""
        def _check():
            try:
                response = requests.get(
                    VERSION_FILE_URL,
                    timeout=10,
                    headers={'Accept': 'application/json'},
                )
                response.raise_for_status()
                data = response.json()

                self._latest_version = data.get('version')
                self._download_url = data.get('download_url')
                self._release_notes = data.get('release_notes', '')

                if self._latest_version:
                    self._update_available = self._compare_versions(
                        CURRENT_VERSION, self._latest_version
                    ) < 0

                self._last_check = datetime.now().strftime('%Y-%m-%d')
                self._save_config()

                if callback:
                    callback(
                        self._update_available,
                        self._latest_version,
                        self._release_notes,
                    )
            except Exception:
                if callback:
                    callback(False, None, None)

        thread = threading.Thread(target=_check, daemon=True)
        thread.start()

    def check_for_updates_sync(self) -> Tuple[bool, Optional[str], Optional[str]]:
        """检查更新（同步）。"""
        try:
            response = requests.get(
                VERSION_FILE_URL,
                timeout=10,
                headers={'Accept': 'application/json'},
            )
            response.raise_for_status()
            data = response.json()

            self._latest_version = data.get('version')
            self._download_url = data.get('download_url')
            self._release_notes = data.get('release_notes', '')

            if self._latest_version:
                self._update_available = self._compare_versions(
                    CURRENT_VERSION, self._latest_version
                ) < 0

            self._last_check = datetime.now().strftime('%Y-%m-%d')
            self._save_config()

            return self._update_available, self._latest_version, self._release_notes
        except Exception:
            return False, None, None

    def _compare_versions(self, v1: str, v2: str) -> int:
        """比较版本号，返回 -1, 0, 1。"""
        def parse(v):
            return [int(x) for x in v.split('.')]

        parts1 = parse(v1)
        parts2 = parse(v2)

        for p1, p2 in zip(parts1, parts2):
            if p1 < p2:
                return -1
            if p1 > p2:
                return 1

        if len(parts1) < len(parts2):
            return -1
        if len(parts1) > len(parts2):
            return 1

        return 0

    @property
    def update_available(self) -> bool:
        return self._update_available

    @property
    def latest_version(self) -> Optional[str]:
        return self._latest_version

    @property
    def download_url(self) -> Optional[str]:
        return self._download_url

    @property
    def release_notes(self) -> Optional[str]:
        return self._release_notes

    @property
    def current_version(self) -> str:
        return CURRENT_VERSION


_update_checker: Optional[UpdateChecker] = None


def get_update_checker() -> UpdateChecker:
    """获取更新检查器单例。"""
    global _update_checker
    if _update_checker is None:
        _update_checker = UpdateChecker()
    return _update_checker
