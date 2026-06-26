"""
自定义规则编辑器模块
允许用户创建和管理自定义检测规则，包括- URL模式匹配规则
- 关键词规- 正则表达式规- 风险评分权重
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
RULES_FILE = os.path.join(os.path.dirname(__file__), 'custom_rules.json')


class CustomRule:
    """自定义规则类"""

    def __init__(
        self,
        name: str,
        rule_type: str,
        pattern: str,
        risk_weight: float = 0.5,
        description: str = '',
        enabled: bool = True,
        created_at: Optional[str] = None,
        updated_at: Optional[str] = None,
        rule_id: Optional[int] = None,
    ):
        self.rule_id = rule_id
        self.name = name
        self.rule_type = rule_type
        self.pattern = pattern
        self.risk_weight = max(0.0, min(1.0, risk_weight))
        self.description = description
        self.enabled = enabled
        self.created_at = created_at or datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        self.updated_at = updated_at or self.created_at

    def to_dict(self) -> Dict[str, Any]:
        return {
            'rule_id': self.rule_id,
            'name': self.name,
            'rule_type': self.rule_type,
            'pattern': self.pattern,
            'risk_weight': self.risk_weight,
            'description': self.description,
            'enabled': self.enabled,
            'created_at': self.created_at,
            'updated_at': self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'CustomRule':
        return cls(
            rule_id=data.get('rule_id'),
            name=data.get('name', ''),
            rule_type=data.get('rule_type', 'keyword'),
            pattern=data.get('pattern', ''),
            risk_weight=data.get('risk_weight', 0.5),
            description=data.get('description', ''),
            enabled=data.get('enabled', True),
            created_at=data.get('created_at'),
            updated_at=data.get('updated_at'),
        )

    def validate(self) -> Tuple[bool, str]:
        """验证规则是否有效"""
        if not self.name or not self.name.strip():
            return False, '规则名称不能为空'

        if not self.pattern or not self.pattern.strip():
            return False, '规则模式不能为空'

        if self.rule_type == 'regex':
            try:
                re.compile(self.pattern)
            except re.error as e:
                return False, f'正则表达式无 {str(e)}'

        if self.rule_type not in ('keyword', 'regex', 'url_pattern', 'domain'):
            return False, f'不支持的规则类型: {self.rule_type}'

        return True, ''

    def match(self, text: str) -> bool:
        """检查文本是否匹配规则"""
        if not self.enabled or not self.pattern:
            return False

        text_lower = text.lower()
        pattern_lower = self.pattern.lower()

        if self.rule_type == 'keyword':
            return pattern_lower in text_lower
        elif self.rule_type == 'regex':
            try:
                return bool(re.search(self.pattern, text, re.IGNORECASE))
            except re.error:
                return False
        elif self.rule_type == 'url_pattern':
            return pattern_lower in text_lower
        elif self.rule_type == 'domain':
            from urllib.parse import urlparse
            try:
                parsed = urlparse(text)
                domain = parsed.netloc or parsed.path
                return pattern_lower in domain.lower()
            except Exception:
                return False

        return False


class RuleManager:
    """规则管理器"""

    RULE_TYPES = {
        'keyword': '关键词匹',
        'regex': '正则表达',
        'url_pattern': 'URL模式',
        'domain': '域名匹配',
    }

    def __init__(self):
        self._rules: List[CustomRule] = []
        self._loaded = False

    def load_rules(self) -> List[CustomRule]:
        """从文件和数据库加载规则"""
        self._rules = []

        if os.path.exists(RULES_FILE):
            try:
                with open(RULES_FILE, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    for item in data.get('rules', []):
                        rule = CustomRule.from_dict(item)
                        self._rules.append(rule)
            except (json.JSONDecodeError, OSError):
                pass

        try:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS custom_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    rule_type TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    risk_weight REAL DEFAULT 0.5,
                    description TEXT,
                    enabled INTEGER DEFAULT 1,
                    created_at TEXT,
                    updated_at TEXT
                )
            ''')
            conn.commit()

            cursor.execute('SELECT id, name, rule_type, pattern, risk_weight, description, enabled, created_at, updated_at FROM custom_rules')
            for row in cursor.fetchall():
                rule = CustomRule(
                    rule_id=row[0],
                    name=row[1],
                    rule_type=row[2],
                    pattern=row[3],
                    risk_weight=row[4],
                    description=row[5] or '',
                    enabled=bool(row[6]),
                    created_at=row[7],
                    updated_at=row[8],
                )
                existing = next((r for r in self._rules if r.rule_id == rule.rule_id), None)
                if not existing:
                    self._rules.append(rule)

            conn.close()
        except sqlite3.Error:
            pass

        self._loaded = True
        return self._rules

    def save_rules(self) -> bool:
        """保存规则到文件和数据库"""
        try:
            data = {
                'version': '1.0',
                'updated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'rules': [r.to_dict() for r in self._rules],
            }
            with open(RULES_FILE, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False, indent=2)

            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS custom_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    rule_type TEXT NOT NULL,
                    pattern TEXT NOT NULL,
                    risk_weight REAL DEFAULT 0.5,
                    description TEXT,
                    enabled INTEGER DEFAULT 1,
                    created_at TEXT,
                    updated_at TEXT
                )
            ''')

            for rule in self._rules:
                if rule.rule_id:
                    cursor.execute('''
                        UPDATE custom_rules
                        SET name=?, rule_type=?, pattern=?, risk_weight=?, description=?, enabled=?, updated_at=?
                        WHERE id=?
                    ''', (rule.name, rule.rule_type, rule.pattern, rule.risk_weight, rule.description, int(rule.enabled), rule.updated_at, rule.rule_id))
                else:
                    cursor.execute('''
                        INSERT INTO custom_rules (name, rule_type, pattern, risk_weight, description, enabled, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (rule.name, rule.rule_type, rule.pattern, rule.risk_weight, rule.description, int(rule.enabled), rule.created_at, rule.updated_at))
                    rule.rule_id = cursor.lastrowid

            conn.commit()
            conn.close()
            return True
        except (OSError, sqlite3.Error):
            return False

    def get_rules(self, rule_type: Optional[str] = None, enabled_only: bool = False) -> List[CustomRule]:
        """获取规则列表"""
        if not self._loaded:
            self.load_rules()

        rules = self._rules
        if rule_type:
            rules = [r for r in rules if r.rule_type == rule_type]
        if enabled_only:
            rules = [r for r in rules if r.enabled]
        return rules

    def add_rule(self, rule: CustomRule) -> Tuple[bool, str]:
        """添加新规则"""
        valid, error = rule.validate()
        if not valid:
            return False, error

        if not self._loaded:
            self.load_rules()

        rule.created_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        rule.updated_at = rule.created_at
        self._rules.append(rule)
        return self.save_rules(), ''

    def update_rule(self, rule: CustomRule) -> Tuple[bool, str]:
        """更新规则"""
        valid, error = rule.validate()
        if not valid:
            return False, error

        if not self._loaded:
            self.load_rules()

        rule.updated_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        return self.save_rules(), ''

    def delete_rule(self, rule_id: int) -> bool:
        """删除规则"""
        if not self._loaded:
            self.load_rules()

        self._rules = [r for r in self._rules if r.rule_id != rule_id]

        try:
            conn = sqlite3.connect(DB_PATH)
            cursor = conn.cursor()
            cursor.execute('DELETE FROM custom_rules WHERE id=?', (rule_id,))
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass

        return self.save_rules()

    def toggle_rule(self, rule_id: int, enabled: bool) -> bool:
        """启用/禁用规则"""
        if not self._loaded:
            self.load_rules()

        rule = next((r for r in self._rules if r.rule_id == rule_id), None)
        if rule:
            rule.enabled = enabled
            rule.updated_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            return self.save_rules()
        return False

    def match_url(self, url: str) -> List[Tuple[CustomRule, float]]:
        """匹配URL并返回匹配的规则及其权重"""
        if not self._loaded:
            self.load_rules()

        matches = []
        for rule in self._rules:
            if rule.enabled and rule.match(url):
                matches.append((rule, rule.risk_weight))
        return matches


_rule_manager: Optional[RuleManager] = None


def get_rule_manager() -> RuleManager:
    """获取规则管理器单例"""
    global _rule_manager
    if _rule_manager is None:
        _rule_manager = RuleManager()
        _rule_manager.load_rules()
    return _rule_manager
