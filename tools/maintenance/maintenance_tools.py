"""备份、配置导入导出与系统健康检查工具"""

from __future__ import annotations

import configparser
import importlib.util
import json
import os
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from auth_utils import export_audit_logs
from performance_monitor import export_metrics_report, summarize_metrics, summarize_metrics_by_name
from security_utils import ENCRYPTED_CONFIG_FILE, SECRET_KEY_FILE

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
DB_PATH = os.path.join(BASE_DIR, 'phishing.db')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.ini')


def backup_database(target_path: str) -> str:
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    with sqlite3.connect(DB_PATH) as source, sqlite3.connect(target_path) as destination:
        source.backup(destination)
    return target_path


def restore_database(source_path: str) -> str:
    if not os.path.exists(source_path):
        raise FileNotFoundError('备份文件不存在')
    with sqlite3.connect(source_path) as source, sqlite3.connect(DB_PATH) as destination:
        source.backup(destination)
    return DB_PATH


def export_config_bundle(target_path: str) -> str:
    payload = {
        'exported_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'config_ini': _read_text_file(CONFIG_PATH),
        'encrypted_config': _read_text_file(ENCRYPTED_CONFIG_FILE),
        'has_secret_key': os.path.exists(SECRET_KEY_FILE),
    }
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    with open(target_path, 'w', encoding='utf-8') as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
    return target_path


def import_config_bundle(source_path: str) -> str:
    with open(source_path, 'r', encoding='utf-8') as handle:
        payload = json.load(handle)
    config_text = str(payload.get('config_ini') or '')
    encrypted_text = str(payload.get('encrypted_config') or '')
    if config_text:
        with open(CONFIG_PATH, 'w', encoding='utf-8') as handle:
            handle.write(config_text)
    if encrypted_text:
        os.makedirs(os.path.dirname(ENCRYPTED_CONFIG_FILE), exist_ok=True)
        with open(ENCRYPTED_CONFIG_FILE, 'w', encoding='utf-8') as handle:
            handle.write(encrypted_text)
    return CONFIG_PATH


def run_system_health_check() -> List[Dict[str, str]]:
    checks = []
    checks.append(
        _status(
            'Python',
            '正常',
            sys.executable,
            impact='影响基础使用',
            advice='确认正式环境也使用同一解释器路径，避免出现依赖版本不一致',
        )
    )
    checks.append(
        _status(
            '数据',
            '正常' if os.path.exists(DB_PATH) else '异常',
            DB_PATH,
            impact='影响基础使用与历史数',
            advice='若数据库缺失，请先恢复备份或重新初始化本地数据库',
        )
    )
    checks.append(
        _status(
            '配置文件',
            '正常' if os.path.exists(CONFIG_PATH) else '异常',
            CONFIG_PATH,
            impact='影响检测参数与界面配置',
            advice='若配置文件缺失，可通过导入配置包恢复默认参数',
        )
    )
    checks.append(
        _status(
            '密钥文件',
            '正常' if os.path.exists(SECRET_KEY_FILE) else '警告',
            SECRET_KEY_FILE,
            impact='影响在线 API 密钥解密',
            advice='若需要在线检测，请重新生成或导入密钥文件',
        )
    )
    checks.append(
        _status(
            '加密配置',
            '正常' if os.path.exists(ENCRYPTED_CONFIG_FILE) else '警告',
            ENCRYPTED_CONFIG_FILE,
            impact='影响第三API 配置加载',
            advice='Re-save API keys in system settings to rebuild encrypted config.',
        )
    )
    checks.append(
        _status(
            'QtWebEngine',
            '正常' if _detect_webengine() else '异常',
            _webengine_process_path(),
            impact='影响安全沙箱真实浏览器渲染',
            advice='若异常，请检查 QtWebEngine 运行时和 QtWebEngineProcess.exe 路径',
        )
    )
    metrics_summary = summarize_metrics()
    checks.append(
        _status(
            '性能指标',
            '正常' if metrics_summary else '警告',
            json.dumps(metrics_summary, ensure_ascii=False),
            impact='影响启动、切页和检测体',
            advice='若没有性能指标，请先运行一次全量巡检或实际检测流程后再导出报告',
        )
    )
    online_health = summarize_metrics_by_name('online_engine')
    if online_health:
        degraded = []
        for name, payload in online_health.items():
            states = payload.get('states') or {}
            problem_count = int(states.get('timeout', 0)) + int(states.get('failed', 0))
            if problem_count > 0:
                degraded.append(f'{name}: timeout={states.get("timeout", 0)}, failed={states.get("failed", 0)}')
        checks.append(
            _status(
                '在线源健',
                '警告' if degraded else '正常',
                ''.join(degraded) if degraded else json.dumps(online_health, ensure_ascii=False),
                impact='影响检测准确率与在线情报完整',
                advice='若某个在线源连续超时，可优先检查网络连通性、API Key 或在设置中临时降级该来源',
            )
        )
    return checks


def export_health_report(target_path: str) -> str:
    checks = run_system_health_check()
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    with open(target_path, 'w', encoding='utf-8') as handle:
        handle.write('系统健康检查报告\n\n')
        for item in checks:
            handle.write(f'{item["name"]}: {item["status"]}\n')
            handle.write(f'影响范围：{item.get("impact", "-")}\n')
            handle.write(f'详情：{item["detail"]}\n')
            handle.write(f'建议动作：{item.get("advice", "-")}\n\n')
    return target_path


def export_operations_bundle(target_dir: str) -> Dict[str, str]:
    os.makedirs(target_dir, exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    audit_path = os.path.join(target_dir, f'audit-log-{timestamp}.txt')
    metrics_path = os.path.join(target_dir, f'performance-{timestamp}.txt')
    health_path = os.path.join(target_dir, f'health-{timestamp}.txt')
    export_audit_logs(audit_path)
    export_metrics_report(metrics_path)
    export_health_report(health_path)
    return {'audit': audit_path, 'metrics': metrics_path, 'health': health_path}


def _read_text_file(path: str) -> str:
    if not os.path.exists(path):
        return ''
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError):
        return ''


def _status(name: str, status: str, detail: str, impact: str = '', advice: str = '') -> Dict[str, str]:
    return {
        'name': name,
        'status': status,
        'detail': detail,
        'impact': impact,
        'advice': advice,
    }


def _detect_webengine() -> bool:
    return bool(importlib.util.find_spec('PySide6.QtWebEngineWidgets') or importlib.util.find_spec('PyQt5.QtWebEngineWidgets'))


def _webengine_process_path() -> str:
    python_dir = Path(sys.executable).resolve().parent
    candidates = [
        python_dir / 'QtWebEngineProcess.exe',
        python_dir / 'Lib' / 'site-packages' / 'PySide6' / 'Qt' / 'libexec' / 'QtWebEngineProcess.exe',
        python_dir / 'Lib' / 'site-packages' / 'PyQt5' / 'Qt5' / 'bin' / 'QtWebEngineProcess.exe',
    ]
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return '未找QtWebEngineProcess.exe'
