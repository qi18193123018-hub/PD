"""轻量性能指标记录工具"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
CACHE_DIR = os.path.join(BASE_DIR, 'cache')
METRICS_PATH = os.path.join(CACHE_DIR, 'metrics_latest.json')
SNAPSHOT_PATH = os.path.join(CACHE_DIR, 'metrics_snapshots.json')
_LOCK = threading.Lock()
_MAX_SAMPLES = 240
_MAX_SNAPSHOTS = 64


def _load_metrics() -> Dict[str, List[dict]]:
    if not os.path.exists(METRICS_PATH):
        return {}
    try:
        with open(METRICS_PATH, 'r', encoding='utf-8') as handle:
            return json.load(handle)
    except (json.JSONDecodeError, OSError):
        return {}


def record_metric(category: str, name: str, duration: float, meta: Optional[dict] = None) -> None:
    os.makedirs(CACHE_DIR, exist_ok=True)
    entry = {
        'name': str(name or ''),
        'duration': round(float(duration or 0.0), 4),
        'timestamp': round(time.time(), 3),
        'meta': dict(meta or {}),
    }
    with _LOCK:
        payload = _load_metrics()
        bucket = payload.setdefault(category, [])
        bucket.append(entry)
        if len(bucket) > _MAX_SAMPLES:
            del bucket[:-_MAX_SAMPLES]
        with open(METRICS_PATH, 'w', encoding='utf-8') as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)


def summarize_metrics() -> Dict[str, dict]:
    with _LOCK:
        payload = _load_metrics()
    summary = {}
    for category, items in payload.items():
        durations = _extract_durations(items)
        if not durations:
            continue
        summary[category] = {
            'count': len(durations),
            'avg': round(sum(durations) / len(durations), 4),
            'max': round(max(durations), 4),
            'latest': round(durations[-1], 4),
        }
    return summary


def summarize_metrics_by_name(category: Optional[str] = None) -> Dict[str, dict]:
    with _LOCK:
        payload = _load_metrics()
    categories = [category] if category else list(payload.keys())
    summary: Dict[str, dict] = {}
    for current in categories:
        raw_items = payload.get(current)
        if isinstance(raw_items, list):
            items = raw_items
        else:
            items = []
        grouped: Dict[str, dict] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get('name') or 'unknown')
            bucket = grouped.setdefault(
                name,
                {
                    'count': 0,
                    'durations': [],
                    'states': {},
                    'latest_meta': {},
                },
            )
            bucket['count'] += 1
            try:
                bucket['durations'].append(float(item.get('duration', 0.0) or 0.0))
            except (TypeError, ValueError):
                bucket['durations'].append(0.0)
            meta = item.get('meta') or {}
            state = str(meta.get('state') or '').strip()
            if state:
                bucket['states'][state] = bucket['states'].get(state, 0) + 1
            bucket['latest_meta'] = dict(meta)
        normalized = {}
        for name, bucket in grouped.items():
            durations = bucket.get('durations') or [0.0]
            normalized[name] = {
                'count': int(bucket.get('count', 0)),
                'avg': round(sum(durations) / len(durations), 4),
                'max': round(max(durations), 4),
                'latest': round(durations[-1], 4),
                'states': dict(bucket.get('states') or {}),
                'latest_meta': dict(bucket.get('latest_meta') or {}),
            }
        if category:
            return normalized
        summary[current] = normalized
    return summary


def export_metrics_report(path: str) -> None:
    summary = summarize_metrics()
    by_name = summarize_metrics_by_name()
    previous_snapshot = _load_previous_snapshot()
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write('性能诊断报告\n\n')
        if not summary:
            handle.write('暂无可用指标。\n')
            return
        for category, payload in summary.items():
            delta_text = _format_delta(payload, (previous_snapshot.get(category) or {}) if previous_snapshot else None)
            handle.write(
                f'{category}: count={payload["count"]}, avg={payload["avg"]}s, '
                f'max={payload["max"]}s, latest={payload["latest"]}s{delta_text}\n'
            )
            named = by_name.get(category) or {}
            if named:
                handle.write('  子项统计：\n')
                for name, item in sorted(named.items(), key=lambda current: current[1].get('avg', 0.0), reverse=True)[:12]:
                    states = item.get('states') or {}
                    state_text = ''
                    if states:
                        state_text = ' | 状' + ', '.join(f'{key}:{value}' for key, value in states.items())
                    handle.write(
                        f'  - {name}: count={item["count"]}, avg={item["avg"]}s, '
                        f'max={item["max"]}s, latest={item["latest"]}s{state_text}\n'
                    )
            handle.write('\n')
    _persist_snapshot(summary)


def _extract_durations(items) -> List[float]:
    if isinstance(items, (int, float)):
        return [float(items)]
    durations: List[float] = []
    if isinstance(items, dict):
        for value in items.values():
            if isinstance(value, (int, float)):
                durations.append(float(value))
    elif isinstance(items, list):
        for item in items:
            if isinstance(item, dict):
                durations.append(float(item.get('duration', 0.0) or 0.0))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                try:
                    durations.append(float(item[1]))
                except (TypeError, ValueError):
                    continue
            elif isinstance(item, (int, float)):
                durations.append(float(item))
    return durations


def _load_snapshots() -> List[dict]:
    if not os.path.exists(SNAPSHOT_PATH):
        return []
    try:
        with open(SNAPSHOT_PATH, 'r', encoding='utf-8') as handle:
            payload = json.load(handle)
            return payload if isinstance(payload, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def _persist_snapshot(summary: Dict[str, dict]) -> None:
    os.makedirs(CACHE_DIR, exist_ok=True)
    snapshots = _load_snapshots()
    snapshots.append(
        {
            'timestamp': round(time.time(), 3),
            'summary': dict(summary or {}),
        }
    )
    if len(snapshots) > _MAX_SNAPSHOTS:
        del snapshots[:-_MAX_SNAPSHOTS]
    with open(SNAPSHOT_PATH, 'w', encoding='utf-8') as handle:
        json.dump(snapshots, handle, ensure_ascii=False, indent=2)


def _load_previous_snapshot() -> Dict[str, dict]:
    snapshots = _load_snapshots()
    if not snapshots:
        return {}
    latest = snapshots[-1]
    payload = latest.get('summary') if isinstance(latest, dict) else {}
    return payload if isinstance(payload, dict) else {}


def _format_delta(current: dict, previous: Optional[dict]) -> str:
    if not previous:
        return ''
    try:
        avg_delta = round(float(current.get('avg', 0.0)) - float(previous.get('avg', 0.0)), 4)
        latest_delta = round(float(current.get('latest', 0.0)) - float(previous.get('latest', 0.0)), 4)
    except (TypeError, ValueError):
        return ''
    if abs(avg_delta) < 0.0001 and abs(latest_delta) < 0.0001:
        return ' | 对比上次持平'
    return f' | 对比上次 avg {avg_delta:+.4f}s, latest {latest_delta:+.4f}s'
