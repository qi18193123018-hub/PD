"""Browser extension API key policy, request, and assignment helpers."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional

from api_key_service import create_api_key, ensure_api_key_schema, revoke_api_key
from auth_utils import ensure_auth_schema, log_audit_event

try:
    from config.key_manager import get_key_manager
    _key_manager = get_key_manager()
except ImportError:  # pragma: no cover - environment specific
    _key_manager = None

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "phishing.db")
EXTENSION_DIR = os.path.join(BASE_DIR, "browser_extension", "phishing_detector_extension")
MANAGED_CONFIG_FILE = os.path.join(EXTENSION_DIR, "managed_config.json")

DEFAULT_POLICY = {
    "auto_issue_enabled": True,
    "validity_value": 30,
    "validity_unit": "days",
    "api_base_url": "http://127.0.0.1:8787",
    "test_url": "https://example.com/",
}
MANAGED_EXTENSION_DEFAULTS = {
    "autoScanLinks": True,
    "pageToastEnabled": True,
    "showSafePageToast": True,
    "sensitiveMonitorEnabled": True,
    "monitorDangerAlertEnabled": True,
    "monitorGeolocationEnabled": True,
    "monitorMediaEnabled": True,
    "monitorNotificationEnabled": True,
    "monitorClipboardEnabled": True,
    "monitorSmsEnabled": True,
    "monitorIpProbeEnabled": True,
    "monitorWebRTCEnabled": True,
    "markSafeLinks": False,
    "reportUrl": "",
}
VALIDITY_UNITS = {"hours", "days", "years", "permanent"}
STATUS_NONE = "none"
STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_REJECTED = "rejected"
STATUS_REVOKED = "revoked"
STATUS_EXPIRED = "expired"


def _connect_db() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH)


def _parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(text, fmt)
            except ValueError:
                continue
    return None


def _iso_now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _normalize_validity_unit(value: str) -> str:
    unit = str(value or DEFAULT_POLICY["validity_unit"]).strip().lower()
    return unit if unit in VALIDITY_UNITS else DEFAULT_POLICY["validity_unit"]


def _normalize_validity_value(value: object) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = int(DEFAULT_POLICY["validity_value"])
    return max(1, number)


def _compute_expires_at(value: int, unit: str) -> str:
    duration = _normalize_validity_value(value)
    normalized_unit = _normalize_validity_unit(unit)
    if normalized_unit == "permanent":
        return ""
    if normalized_unit == "hours":
        target = datetime.now() + timedelta(hours=duration)
    elif normalized_unit == "years":
        target = datetime.now() + timedelta(days=duration * 365)
    else:
        target = datetime.now() + timedelta(days=duration)
    return target.strftime("%Y-%m-%d %H:%M:%S")


def _format_remaining_lifetime(expires_at: Optional[str]) -> str:
    expires_dt = _parse_timestamp(expires_at)
    if not expires_dt:
        return "永久有效"
    now = datetime.now()
    if expires_dt <= now:
        return "已过"
    delta = expires_dt - now
    total_seconds = max(0, int(delta.total_seconds()))
    days, rem = divmod(total_seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _seconds = divmod(rem, 60)
    parts: List[str] = []
    if days:
        parts.append(f"{days}")
    if hours:
        parts.append(f"{hours}小时")
    if minutes or not parts:
        parts.append(f"{minutes}分钟")
    return "剩余 " + " ".join(parts[:2])


def _sanitize_key_name(username: str) -> str:
    sanitized = re.sub(r"[^a-zA-Z0-9_-]+", "_", str(username or "").strip())
    return sanitized.strip("_") or "user"


def _mask_api_key(raw_key: Optional[str]) -> str:
    text = str(raw_key or "").strip()
    if not text:
        return "未发"
    if len(text) <= 10:
        return "*" * len(text)
    return f"{text[:6]}******{text[-4:]}"


def _load_managed_extension_config() -> Dict[str, object]:
    try:
        if os.path.exists(MANAGED_CONFIG_FILE):
            with open(MANAGED_CONFIG_FILE, "r", encoding="utf-8") as handle:
                payload = json.load(handle) or {}
            if isinstance(payload, dict):
                return payload
    except Exception:
        pass
    return {}


def _extract_managed_extension_preferences(source: Optional[Dict[str, object]]) -> Dict[str, object]:
    payload = dict(MANAGED_EXTENSION_DEFAULTS)
    raw = dict(source or {})
    for key, default_value in MANAGED_EXTENSION_DEFAULTS.items():
        if isinstance(default_value, bool):
            payload[key] = bool(raw.get(key, default_value))
        else:
            payload[key] = str(raw.get(key, default_value) or "").strip()
    pending_test_url = str(raw.get("pendingTestUrl") or "").strip()
    if pending_test_url:
        payload["pendingTestUrl"] = pending_test_url
    return payload


def ensure_browser_extension_schema(conn: Optional[sqlite3.Connection] = None) -> None:
    close_conn = False
    if conn is None:
        conn = _connect_db()
        close_conn = True
    try:
        ensure_auth_schema(conn)
        ensure_api_key_schema(conn)
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS extension_api_policy (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                auto_issue_enabled INTEGER DEFAULT 1,
                validity_value INTEGER DEFAULT 30,
                validity_unit TEXT DEFAULT 'days',
                api_base_url TEXT DEFAULT 'http://127.0.0.1:8787',
                test_url TEXT DEFAULT 'https://example.com/',
                updated_by TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            """
            INSERT OR IGNORE INTO extension_api_policy
                (id, auto_issue_enabled, validity_value, validity_unit, api_base_url, test_url, updated_by)
            VALUES
                (1, ?, ?, ?, ?, ?, 'system')
            """,
            (
                1 if DEFAULT_POLICY["auto_issue_enabled"] else 0,
                DEFAULT_POLICY["validity_value"],
                DEFAULT_POLICY["validity_unit"],
                DEFAULT_POLICY["api_base_url"],
                DEFAULT_POLICY["test_url"],
            ),
        )
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS extension_api_assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                role TEXT,
                status TEXT DEFAULT 'none',
                request_note TEXT,
                request_source TEXT,
                requested_at TIMESTAMP,
                reviewed_by TEXT,
                reviewed_at TIMESTAMP,
                review_note TEXT,
                key_name TEXT,
                encrypted_api_key TEXT,
                auto_issued INTEGER DEFAULT 0,
                expires_at TIMESTAMP,
                issued_at TIMESTAMP,
                is_active INTEGER DEFAULT 0,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        columns = {row[1] for row in cursor.execute("PRAGMA table_info(extension_api_assignments)").fetchall()}
        migrations = {
            "request_source": "ALTER TABLE extension_api_assignments ADD COLUMN request_source TEXT",
            "review_note": "ALTER TABLE extension_api_assignments ADD COLUMN review_note TEXT",
            "auto_issued": "ALTER TABLE extension_api_assignments ADD COLUMN auto_issued INTEGER DEFAULT 0",
            "expires_at": "ALTER TABLE extension_api_assignments ADD COLUMN expires_at TIMESTAMP",
            "issued_at": "ALTER TABLE extension_api_assignments ADD COLUMN issued_at TIMESTAMP",
            "is_active": "ALTER TABLE extension_api_assignments ADD COLUMN is_active INTEGER DEFAULT 0",
            "updated_at": "ALTER TABLE extension_api_assignments ADD COLUMN updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP",
        }
        for column_name, statement in migrations.items():
            if column_name not in columns:
                cursor.execute(statement)
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_extension_api_assignments_status "
            "ON extension_api_assignments(status)"
        )
        conn.commit()
    finally:
        if close_conn:
            conn.close()


def get_extension_policy() -> Dict[str, object]:
    ensure_browser_extension_schema()
    with _connect_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT auto_issue_enabled, validity_value, validity_unit, api_base_url, test_url, updated_by, updated_at
            FROM extension_api_policy
            WHERE id = 1
            """
        )
        row = cursor.fetchone()
    if not row:
        return dict(DEFAULT_POLICY)
    return {
        "auto_issue_enabled": bool(row[0]),
        "validity_value": _normalize_validity_value(row[1]),
        "validity_unit": _normalize_validity_unit(row[2]),
        "validity_display": "永久有效" if _normalize_validity_unit(row[2]) == "permanent" else f"{_normalize_validity_value(row[1])} {_normalize_validity_unit(row[2])}",
        "api_base_url": str(row[3] or DEFAULT_POLICY["api_base_url"]).strip() or DEFAULT_POLICY["api_base_url"],
        "test_url": str(row[4] or DEFAULT_POLICY["test_url"]).strip() or DEFAULT_POLICY["test_url"],
        "updated_by": row[5] or "",
        "updated_at": row[6] or "",
    }


def save_extension_policy(
    *,
    auto_issue_enabled: bool,
    validity_value: int,
    validity_unit: str,
    api_base_url: str,
    test_url: str,
    updated_by: str,
) -> Dict[str, object]:
    ensure_browser_extension_schema()
    payload = {
        "auto_issue_enabled": bool(auto_issue_enabled),
        "validity_value": _normalize_validity_value(validity_value),
        "validity_unit": _normalize_validity_unit(validity_unit),
        "api_base_url": str(api_base_url or DEFAULT_POLICY["api_base_url"]).strip() or DEFAULT_POLICY["api_base_url"],
        "test_url": str(test_url or DEFAULT_POLICY["test_url"]).strip() or DEFAULT_POLICY["test_url"],
        "updated_by": str(updated_by or "").strip(),
        "updated_at": _iso_now(),
    }
    with _connect_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE extension_api_policy
            SET auto_issue_enabled = ?,
                validity_value = ?,
                validity_unit = ?,
                api_base_url = ?,
                test_url = ?,
                updated_by = ?,
                updated_at = ?
            WHERE id = 1
            """,
            (
                1 if payload["auto_issue_enabled"] else 0,
                payload["validity_value"],
                payload["validity_unit"],
                payload["api_base_url"],
                payload["test_url"],
                payload["updated_by"],
                payload["updated_at"],
            ),
        )
        conn.commit()
    log_audit_event(
        updated_by,
        "extension_policy_update",
        (
            f"自动发放={'开' if payload['auto_issue_enabled'] else '关闭'}"
            f"；有效期={payload['validity_value']} {payload['validity_unit']}；"
            f"API={payload['api_base_url']}；测试链接={payload['test_url']}"
        ),
        success=True,
    )
    payload["validity_display"] = "永久有效" if payload["validity_unit"] == "permanent" else f"{payload['validity_value']} {payload['validity_unit']}"
    return payload


def _get_user_role(conn: sqlite3.Connection, username: str) -> str:
    cursor = conn.cursor()
    cursor.execute("SELECT role FROM users WHERE username=?", (username,))
    row = cursor.fetchone()
    return str(row[0]).strip() if row and row[0] else "user"


def _fetch_assignment_row(conn: sqlite3.Connection, username: str) -> Optional[sqlite3.Row]:
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT *
        FROM extension_api_assignments
        WHERE username=?
        """,
        (username,),
    )
    return cursor.fetchone()


def _linked_key_is_active(conn: sqlite3.Connection, key_name: str) -> bool:
    if not key_name:
        return False
    cursor = conn.cursor()
    cursor.execute(
        "SELECT is_active, expires_at FROM api_access_keys WHERE name=?",
        (key_name,),
    )
    row = cursor.fetchone()
    if not row:
        return False
    is_active = bool(row[0])
    expires_at = _parse_timestamp(row[1])
    return is_active and not (expires_at and expires_at <= datetime.now())


def _normalize_assignment(conn: sqlite3.Connection, row: Optional[sqlite3.Row]) -> Optional[Dict[str, object]]:
    if row is None:
        return None
    status = str(row["status"] or STATUS_NONE).strip() or STATUS_NONE
    expires_at = row["expires_at"] or ""
    if status == STATUS_APPROVED:
        linked_active = _linked_key_is_active(conn, str(row["key_name"] or ""))
        expires_dt = _parse_timestamp(expires_at)
        if (expires_dt and expires_dt <= datetime.now()) or not linked_active:
            status = STATUS_EXPIRED if expires_dt and expires_dt <= datetime.now() else STATUS_REVOKED
            cursor = conn.cursor()
            cursor.execute(
                """
                UPDATE extension_api_assignments
                SET status=?, is_active=0, updated_at=?
                WHERE username=?
                """,
                (status, _iso_now(), row["username"]),
            )
            conn.commit()
    api_key = ""
    encrypted = str(row["encrypted_api_key"] or "").strip()
    if encrypted and status == STATUS_APPROVED and _key_manager is not None:
        try:
            api_key = _key_manager.decrypt(encrypted)
        except Exception:
            api_key = ""
    remaining_lifetime_text = _format_remaining_lifetime(expires_at)
    is_permanent = not bool(str(expires_at or "").strip())
    return {
        "username": row["username"],
        "role": row["role"] or "user",
        "status": status,
        "request_note": row["request_note"] or "",
        "request_source": row["request_source"] or "",
        "requested_at": row["requested_at"] or "",
        "reviewed_by": row["reviewed_by"] or "",
        "reviewed_at": row["reviewed_at"] or "",
        "review_note": row["review_note"] or "",
        "key_name": row["key_name"] or "",
        "api_key": api_key,
        "masked_api_key": _mask_api_key(api_key),
        "auto_issued": bool(row["auto_issued"]),
        "expires_at": expires_at,
        "expires_at_display": "永久有效" if is_permanent else (expires_at or ""),
        "issued_at": row["issued_at"] or "",
        "is_active": bool(row["is_active"]) and status == STATUS_APPROVED,
        "is_permanent": is_permanent,
        "remaining_lifetime_text": remaining_lifetime_text,
    }


def get_extension_assignment(username: str) -> Optional[Dict[str, object]]:
    ensure_browser_extension_schema()
    with _connect_db() as conn:
        row = _fetch_assignment_row(conn, username)
        return _normalize_assignment(conn, row)


def _upsert_assignment(
    conn: sqlite3.Connection,
    *,
    username: str,
    role: str,
    status: str,
    request_note: str = "",
    request_source: str = "",
    requested_at: str = "",
    reviewed_by: str = "",
    reviewed_at: str = "",
    review_note: str = "",
    key_name: str = "",
    encrypted_api_key: str = "",
    auto_issued: bool = False,
    expires_at: str = "",
    issued_at: str = "",
    is_active: bool = False,
) -> None:
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO extension_api_assignments (
            username, role, status, request_note, request_source, requested_at,
            reviewed_by, reviewed_at, review_note, key_name, encrypted_api_key,
            auto_issued, expires_at, issued_at, is_active, updated_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
            role=excluded.role,
            status=excluded.status,
            request_note=excluded.request_note,
            request_source=excluded.request_source,
            requested_at=excluded.requested_at,
            reviewed_by=excluded.reviewed_by,
            reviewed_at=excluded.reviewed_at,
            review_note=excluded.review_note,
            key_name=excluded.key_name,
            encrypted_api_key=excluded.encrypted_api_key,
            auto_issued=excluded.auto_issued,
            expires_at=excluded.expires_at,
            issued_at=excluded.issued_at,
            is_active=excluded.is_active,
            updated_at=excluded.updated_at
        """,
        (
            username,
            role,
            status,
            request_note,
            request_source,
            requested_at,
            reviewed_by,
            reviewed_at,
            review_note,
            key_name,
            encrypted_api_key,
            1 if auto_issued else 0,
            expires_at,
            issued_at,
            1 if is_active else 0,
            _iso_now(),
        ),
    )


def request_extension_api_key(
    username: str,
    *,
    request_note: str = "",
    request_source: str = "system_settings",
) -> Dict[str, object]:
    ensure_browser_extension_schema()
    normalized_username = str(username or "").strip()
    if not normalized_username:
        raise ValueError("用户名不能为")
    with _connect_db() as conn:
        role = _get_user_role(conn, normalized_username)
        existing = _normalize_assignment(conn, _fetch_assignment_row(conn, normalized_username))
        if existing and existing["status"] == STATUS_APPROVED and existing["is_active"]:
            return {**existing, "message": "当前账号已经有可用的 API Key"}
        if existing and existing["status"] == STATUS_PENDING:
            return {**existing, "message": "你的 API Key 申请正在审核中"}
        _upsert_assignment(
            conn,
            username=normalized_username,
            role=role,
            status=STATUS_PENDING,
            request_note=str(request_note or "").strip(),
            request_source=str(request_source or "system_settings").strip(),
            requested_at=_iso_now(),
            is_active=False,
        )
        conn.commit()
    log_audit_event(
        normalized_username,
        "extension_api_request",
        f"提交浏览器扩API Key 申请，来源：{request_source}",
        success=True,
    )
    return {
        "username": normalized_username,
        "role": role,
        "status": STATUS_PENDING,
        "message": "申请已提交，等待管理员审核",
    }


def _viewer_can_manage(viewer_role: str, target_role: str) -> bool:
    role = str(viewer_role or "").strip()
    target = str(target_role or "user").strip() or "user"
    if role == "super_admin":
        return True
    if role == "admin":
        return target == "user"
    return False


def _can_issue_for_target(
    reviewer_role: str,
    reviewer_username: str,
    target_username: str,
    target_role: str,
) -> bool:
    normalized_reviewer = str(reviewer_username or "").strip()
    normalized_target = str(target_username or "").strip()
    normalized_reviewer_role = str(reviewer_role or "").strip()
    normalized_target_role = str(target_role or "user").strip() or "user"
    if normalized_reviewer and normalized_reviewer == normalized_target:
        return normalized_reviewer_role in {"admin", "super_admin"}
    return _viewer_can_manage(normalized_reviewer_role, normalized_target_role)


def issue_extension_api_key(
    username: str,
    *,
    reviewer_username: str,
    reviewer_role: str,
    auto_issued: bool = False,
    review_note: str = "",
    allow_reuse: bool = True,
) -> Dict[str, object]:
    if _key_manager is None:
        import secrets as _secrets
        ensure_browser_extension_schema()
        normalized_username = str(username or "").strip()
        if not normalized_username:
            raise ValueError("用户名不能为空")
        with _connect_db() as conn:
            role = _get_user_role(conn, normalized_username)
            existing = _normalize_assignment(conn, _fetch_assignment_row(conn, normalized_username))
            if existing and existing["status"] == STATUS_APPROVED and existing["is_active"] and allow_reuse:
                return {**existing, "message": "当前账号已经有可用的 API Key（明文模式）"}
            policy = get_extension_policy()
            expires_at = _compute_expires_at(policy["validity_value"], policy["validity_unit"])
            raw_key = _secrets.token_urlsafe(32)
            key_name = f"ext_{_sanitize_key_name(normalized_username)}_{int(time.time())}"
            now_text = _iso_now()
            _upsert_assignment(
                conn,
                username=normalized_username,
                role=role,
                status=STATUS_APPROVED,
                request_note=(existing or {}).get("request_note", ""),
                request_source=(existing or {}).get("request_source", ""),
                requested_at=(existing or {}).get("requested_at", now_text),
                reviewed_by=reviewer_username,
                reviewed_at=now_text,
                review_note=str(review_note or "").strip() + " [密钥模块不可用-明文模式]",
                key_name=key_name,
                encrypted_api_key=raw_key,
                auto_issued=auto_issued,
                expires_at=expires_at,
                issued_at=now_text,
                is_active=True,
            )
            conn.commit()
        action = "extension_api_auto_issue" if auto_issued else "extension_api_issue"
        log_audit_event(
            reviewer_username,
            action,
            f"为用户{normalized_username} 发放浏览器扩展API Key（明文兜底），有效期{expires_at}",
            success=True,
            actor_role=reviewer_role,
        )
        return {
            "username": normalized_username,
            "role": role,
            "status": STATUS_APPROVED,
            "masked_api_key": raw_key[:8] + "****" + raw_key[-4:],
            "api_key": raw_key,
            "is_active": True,
            "expires_at": expires_at,
            "key_name": key_name,
            "auto_issued": auto_issued,
        }
    ensure_browser_extension_schema()
    normalized_username = str(username or "").strip()
    if not normalized_username:
        raise ValueError("用户名不能为")
    with _connect_db() as conn:
        role = _get_user_role(conn, normalized_username)
        if not _can_issue_for_target(reviewer_role, reviewer_username, normalized_username, role):
            raise PermissionError("当前账号没有权限发放该用户的浏览器扩展 API Key")
        existing = _normalize_assignment(conn, _fetch_assignment_row(conn, normalized_username))
        if existing and existing["status"] == STATUS_APPROVED and existing["is_active"] and allow_reuse:
            return {**existing, "message": "当前账号已经有可用的 API Key"}
        if existing and existing.get("key_name"):
            revoke_api_key(existing["key_name"])
        policy = get_extension_policy()
        expires_at = _compute_expires_at(policy["validity_value"], policy["validity_unit"])
        key_name = f"ext_{_sanitize_key_name(normalized_username)}_{int(time.time())}"
        created = create_api_key(
            key_name,
            created_by=reviewer_username,
            expires_at=expires_at,
            scope="browser_extension",
        )
        encrypted_key = _key_manager.encrypt(created["api_key"])
        now_text = _iso_now()
        _upsert_assignment(
            conn,
            username=normalized_username,
            role=role,
            status=STATUS_APPROVED,
            request_note=(existing or {}).get("request_note", ""),
            request_source=(existing or {}).get("request_source", ""),
            requested_at=(existing or {}).get("requested_at", now_text),
            reviewed_by=reviewer_username,
            reviewed_at=now_text,
            review_note=str(review_note or "").strip(),
            key_name=created["name"],
            encrypted_api_key=encrypted_key,
            auto_issued=auto_issued,
            expires_at=expires_at,
            issued_at=now_text,
            is_active=True,
        )
        conn.commit()
    action = "extension_api_auto_issue" if auto_issued else "extension_api_issue"
    log_audit_event(
        reviewer_username,
        action,
        f"为用{normalized_username} 发放浏览器扩API Key，有效期{expires_at}",
        success=True,
        actor_role=reviewer_role,
    )
    return get_extension_assignment(normalized_username) or {
        "username": normalized_username,
        "role": role,
        "status": STATUS_APPROVED,
        "api_key": created["api_key"],
        "masked_api_key": _mask_api_key(created["api_key"]),
        "expires_at": expires_at,
        "key_name": created["name"],
        "is_active": True,
    }


def reject_extension_api_key(username: str, *, reviewer_username: str, reviewer_role: str, review_note: str = "") -> Dict[str, object]:
    ensure_browser_extension_schema()
    normalized_username = str(username or "").strip()
    if not normalized_username:
        raise ValueError("用户名不能为")
    with _connect_db() as conn:
        role = _get_user_role(conn, normalized_username)
        if not _viewer_can_manage(reviewer_role, role):
            raise PermissionError("当前账号没有权限审核该用户的申请")
        _upsert_assignment(
            conn,
            username=normalized_username,
            role=role,
            status=STATUS_REJECTED,
            reviewed_by=reviewer_username,
            reviewed_at=_iso_now(),
            review_note=str(review_note or "").strip(),
            is_active=False,
        )
        conn.commit()
    log_audit_event(
        reviewer_username,
        "extension_api_reject",
        f"拒绝用户 {normalized_username} 的浏览器扩展 API Key 申请",
        success=True,
        actor_role=reviewer_role,
    )
    return get_extension_assignment(normalized_username) or {
        "username": normalized_username,
        "role": role,
        "status": STATUS_REJECTED,
    }


def revoke_extension_api_key(username: str, *, reviewer_username: str, reviewer_role: str, review_note: str = "") -> Dict[str, object]:
    ensure_browser_extension_schema()
    normalized_username = str(username or "").strip()
    if not normalized_username:
        raise ValueError("用户名不能为")
    with _connect_db() as conn:
        role = _get_user_role(conn, normalized_username)
        if not _can_issue_for_target(reviewer_role, reviewer_username, normalized_username, role):
            raise PermissionError("当前账号没有权限撤销该用户的 API Key")
        raw_row = _fetch_assignment_row(conn, normalized_username)
        existing = _normalize_assignment(conn, raw_row)
        if existing and existing.get("key_name"):
            revoke_api_key(existing["key_name"])
        _upsert_assignment(
            conn,
            username=normalized_username,
            role=role,
            status=STATUS_REVOKED,
            request_note=(existing or {}).get("request_note", ""),
            request_source=(existing or {}).get("request_source", ""),
            requested_at=(existing or {}).get("requested_at", ""),
            reviewed_by=reviewer_username,
            reviewed_at=_iso_now(),
            review_note=str(review_note or "").strip(),
            key_name=(existing or {}).get("key_name", ""),
            encrypted_api_key=str(raw_row["encrypted_api_key"] or "") if raw_row is not None else "",
            auto_issued=bool((existing or {}).get("auto_issued")),
            expires_at="",
            issued_at=(existing or {}).get("issued_at", ""),
            is_active=False,
        )
        conn.commit()
    log_audit_event(
        reviewer_username,
        "extension_api_revoke",
        f"撤销用户 {normalized_username} 的浏览器扩展 API Key",
        success=True,
        actor_role=reviewer_role,
    )
    return get_extension_assignment(normalized_username) or {
        "username": normalized_username,
        "role": role,
        "status": STATUS_REVOKED,
    }


def update_extension_key_validity(
    username: str,
    *,
    reviewer_username: str,
    reviewer_role: str,
    validity_value: int,
    validity_unit: str,
) -> Dict[str, object]:
    ensure_browser_extension_schema()
    normalized_username = str(username or "").strip()
    if not normalized_username:
        raise ValueError("用户不能为空")
    normalized_unit = _normalize_validity_unit(validity_unit)
    normalized_value = _normalize_validity_value(validity_value)
    next_expires_at = _compute_expires_at(normalized_value, normalized_unit)
    with _connect_db() as conn:
        role = _get_user_role(conn, normalized_username)
        if not _viewer_can_manage(reviewer_role, role):
            raise PermissionError("当前账号没有权限修改该用户的浏览器扩展 API Key 有效期")
        raw_row = _fetch_assignment_row(conn, normalized_username)
        existing = _normalize_assignment(conn, raw_row)
        if not existing or not existing.get("key_name"):
            raise ValueError("该用户还没有可调整有效期的浏览器扩展 API Key")
        if existing.get("status") == STATUS_REVOKED:
            raise ValueError("已撤销的浏览器扩展 API Key 不能直接修改有效期，请重新申请或重新发放")
        encrypted_api_key = str(raw_row["encrypted_api_key"] or "") if raw_row is not None else ""
        if not encrypted_api_key:
            raise ValueError("Extension API Key cannot be recovered, so its validity period cannot be changed directly.")
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE api_access_keys
            SET expires_at=?, is_active=1
            WHERE name=?
            """,
            (next_expires_at or None, existing["key_name"]),
        )
        _upsert_assignment(
            conn,
            username=normalized_username,
            role=role,
            status=STATUS_APPROVED,
            request_note=existing.get("request_note", ""),
            request_source=existing.get("request_source", ""),
            requested_at=existing.get("requested_at", ""),
            reviewed_by=reviewer_username,
            reviewed_at=_iso_now(),
            review_note=existing.get("review_note", ""),
            key_name=existing.get("key_name", ""),
            encrypted_api_key=encrypted_api_key,
            auto_issued=bool(existing.get("auto_issued")),
            expires_at=next_expires_at,
            issued_at=existing.get("issued_at", "") or _iso_now(),
            is_active=True,
        )
        conn.commit()
    lifetime_text = "永久有效" if normalized_unit == "permanent" else f"{normalized_value} {normalized_unit}"
    log_audit_event(
        reviewer_username,
        "extension_api_issue",
        f"更新用户 {normalized_username} 的浏览器扩展 API Key 有效期为 {lifetime_text}",
        success=True,
        actor_role=reviewer_role,
    )
    return get_extension_assignment(normalized_username) or {
        "username": normalized_username,
        "role": role,
        "status": STATUS_APPROVED,
        "expires_at": next_expires_at,
        "expires_at_display": "永久有效" if normalized_unit == "permanent" else next_expires_at,
        "is_permanent": normalized_unit == "permanent",
        "remaining_lifetime_text": "永久有效" if normalized_unit == "permanent" else _format_remaining_lifetime(next_expires_at),
    }


def list_extension_api_requests(viewer_role: str, viewer_username: str) -> List[Dict[str, object]]:
    ensure_browser_extension_schema()
    viewer_role_text = str(viewer_role or "").strip()
    with _connect_db() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT a.*, COALESCE(u.role, a.role, 'user') AS current_role
            FROM extension_api_assignments a
            LEFT JOIN users u ON u.username = a.username
            ORDER BY
                CASE a.status
                    WHEN 'pending' THEN 0
                    WHEN 'approved' THEN 1
                    WHEN 'expired' THEN 2
                    WHEN 'rejected' THEN 3
                    WHEN 'revoked' THEN 4
                    ELSE 5
                END,
                COALESCE(a.requested_at, a.updated_at, '') DESC,
                a.username ASC
            """
        )
        rows = []
        for row in cursor.fetchall():
            normalized = _normalize_assignment(conn, row)
            if not normalized:
                continue
            target_role = str(row["current_role"] or normalized["role"] or "user").strip() or "user"
            if viewer_role_text == "admin" and target_role != "user":
                continue
            rows.append(
                {
                    **normalized,
                    "role": target_role,
                }
            )
        return rows


def ensure_extension_api_key_for_user(username: str, role: str) -> Dict[str, object]:
    normalized_username = str(username or "").strip()
    normalized_role = str(role or "user").strip() or "user"
    assignment = get_extension_assignment(normalized_username)
    if assignment and assignment["status"] == STATUS_APPROVED and assignment["is_active"]:
        return assignment
    policy = get_extension_policy()
    if normalized_role in {"admin", "super_admin"}:
        return issue_extension_api_key(
            normalized_username,
            reviewer_username=normalized_username,
            reviewer_role=normalized_role,
            auto_issued=True,
        )
    if policy["auto_issue_enabled"]:
        return issue_extension_api_key(
            normalized_username,
            reviewer_username="system",
            reviewer_role="super_admin",
            auto_issued=True,
        )
    if assignment and assignment["status"] == STATUS_PENDING:
        return assignment
    if assignment:
        return assignment
    return {
        "username": normalized_username,
        "role": normalized_role,
        "status": STATUS_NONE,
        "masked_api_key": "暂未申请 API Key",
        "api_key": "",
        "is_active": False,
        "expires_at": "",
        "expires_at_display": "未发",
        "is_permanent": False,
        "remaining_lifetime_text": "暂未申请",
    }


def get_extension_status_payload(username: str, role: str) -> Dict[str, object]:
    assignment = ensure_extension_api_key_for_user(username, role) if str(role) in {"admin", "super_admin"} else (get_extension_assignment(username) or {
        "username": username,
        "role": role,
        "status": STATUS_NONE,
        "masked_api_key": "暂未申请 API Key",
        "api_key": "",
        "is_active": False,
        "expires_at": "",
        "expires_at_display": "未发",
        "is_permanent": False,
        "remaining_lifetime_text": "暂未申请",
    })
    policy = get_extension_policy()
    return {
        "assignment": assignment,
        "policy": policy,
    }


def build_extension_cloud_payload(username: str, role: str) -> Dict[str, object]:
    """构造可同步到云端的浏览器扩展状态快照"""
    normalized_username = str(username or "").strip()
    normalized_role = str(role or "user").strip() or "user"
    status_payload = get_extension_status_payload(normalized_username, normalized_role)
    assignment = dict(status_payload.get("assignment") or {})
    policy = dict(status_payload.get("policy") or {})

    safe_assignment = {
        "status": assignment.get("status") or STATUS_NONE,
        "request_note": assignment.get("request_note") or "",
        "request_source": assignment.get("request_source") or "",
        "requested_at": assignment.get("requested_at") or "",
        "reviewed_by": assignment.get("reviewed_by") or "",
        "reviewed_at": assignment.get("reviewed_at") or "",
        "review_note": assignment.get("review_note") or "",
        "auto_issued": bool(assignment.get("auto_issued")),
        "expires_at": assignment.get("expires_at") or "",
        "issued_at": assignment.get("issued_at") or "",
        "is_active": bool(assignment.get("is_active")),
        "is_permanent": bool(assignment.get("is_permanent")),
        "remaining_lifetime_text": assignment.get("remaining_lifetime_text") or "",
        "masked_api_key": assignment.get("masked_api_key") or "未发",
    }

    safe_policy = {
        "api_base_url": policy.get("api_base_url") or DEFAULT_POLICY["api_base_url"],
        "test_url": policy.get("test_url") or DEFAULT_POLICY["test_url"],
    }
    if normalized_role in {"admin", "super_admin"}:
        safe_policy.update({
            "auto_issue_enabled": bool(policy.get("auto_issue_enabled")),
            "validity_value": _normalize_validity_value(policy.get("validity_value")),
            "validity_unit": _normalize_validity_unit(policy.get("validity_unit")),
            "validity_display": policy.get("validity_display") or "",
        })

    managed_payload = _extract_managed_extension_preferences(_load_managed_extension_config())
    managed_payload["pendingTestUrl"] = (
        str(managed_payload.get("pendingTestUrl") or safe_policy["test_url"]).strip()
        or safe_policy["test_url"]
    )

    return {
        "username": normalized_username,
        "role": normalized_role,
        "synced_at": datetime.now().isoformat(timespec="seconds"),
        "assignment": safe_assignment,
        "policy": safe_policy,
        "managed_config": managed_payload,
    }


def restore_extension_cloud_payload(
    username: str,
    role: str,
    payload: Optional[Dict[str, object]],
    *,
    restored_by: str = "cloud_sync",
) -> Dict[str, object]:
    """根据云端快照恢复浏览器扩展策略和当前账号状态"""
    ensure_browser_extension_schema()
    normalized_username = str(username or "").strip()
    normalized_role = str(role or "user").strip() or "user"
    snapshot = dict(payload or {})
    policy_data = dict(snapshot.get("policy") or {})
    assignment_data = dict(snapshot.get("assignment") or {})
    managed_data = dict(snapshot.get("managed_config") or {})

    if not normalized_username:
        return {"success": False, "message": "当前未找到有效账号，无法恢复浏览器扩展配置"}

    restored_parts: List[str] = []

    if policy_data and normalized_role in {"admin", "super_admin"}:
        save_extension_policy(
            auto_issue_enabled=bool(policy_data.get("auto_issue_enabled", DEFAULT_POLICY["auto_issue_enabled"])),
            validity_value=_normalize_validity_value(policy_data.get("validity_value", DEFAULT_POLICY["validity_value"])),
            validity_unit=_normalize_validity_unit(policy_data.get("validity_unit", DEFAULT_POLICY["validity_unit"])),
            api_base_url=str(policy_data.get("api_base_url") or DEFAULT_POLICY["api_base_url"]).strip() or DEFAULT_POLICY["api_base_url"],
            test_url=str(policy_data.get("test_url") or DEFAULT_POLICY["test_url"]).strip() or DEFAULT_POLICY["test_url"],
            updated_by=restored_by,
        )
        restored_parts.append("浏览器扩展策")

    status = str(assignment_data.get("status") or STATUS_NONE).strip() or STATUS_NONE
    expires_at = str(assignment_data.get("expires_at") or "").strip()
    with _connect_db() as conn:
        role_in_db = _get_user_role(conn, normalized_username)
        existing = _normalize_assignment(conn, _fetch_assignment_row(conn, normalized_username))
        if existing and existing.get("key_name") and status != STATUS_APPROVED:
            revoke_api_key(existing["key_name"])

        if status == STATUS_APPROVED:
            if _key_manager is None:
                raise RuntimeError("密钥加密模块不可用，无法从云端恢复浏览器扩展 API Key")
            if existing and existing.get("key_name"):
                revoke_api_key(existing["key_name"])
            key_name = f"ext_{_sanitize_key_name(normalized_username)}_cloud_{int(time.time())}"
            created = create_api_key(
                key_name,
                created_by=restored_by,
                expires_at=expires_at or None,
                scope="browser_extension",
            )
            encrypted_key = _key_manager.encrypt(created["api_key"])
            _upsert_assignment(
                conn,
                username=normalized_username,
                role=role_in_db,
                status=STATUS_APPROVED,
                request_note=str(assignment_data.get("request_note") or ""),
                request_source=str(assignment_data.get("request_source") or "cloud_sync_restore"),
                requested_at=str(assignment_data.get("requested_at") or _iso_now()),
                reviewed_by=str(assignment_data.get("reviewed_by") or restored_by),
                reviewed_at=str(assignment_data.get("reviewed_at") or _iso_now()),
                review_note=str(assignment_data.get("review_note") or "从云端恢复浏览器扩展配置"),
                key_name=created["name"],
                encrypted_api_key=encrypted_key,
                auto_issued=bool(assignment_data.get("auto_issued")),
                expires_at=expires_at,
                issued_at=str(assignment_data.get("issued_at") or _iso_now()),
                is_active=True,
            )
            restored_parts.append("浏览器扩API Key")
        else:
            _upsert_assignment(
                conn,
                username=normalized_username,
                role=role_in_db,
                status=status,
                request_note=str(assignment_data.get("request_note") or ""),
                request_source=str(assignment_data.get("request_source") or ""),
                requested_at=str(assignment_data.get("requested_at") or ""),
                reviewed_by=str(assignment_data.get("reviewed_by") or ""),
                reviewed_at=str(assignment_data.get("reviewed_at") or ""),
                review_note=str(assignment_data.get("review_note") or ""),
                key_name="",
                encrypted_api_key="",
                auto_issued=bool(assignment_data.get("auto_issued")),
                expires_at=expires_at,
                issued_at=str(assignment_data.get("issued_at") or ""),
                is_active=False,
            )
            restored_parts.append("浏览器扩展状")
        conn.commit()

    assignment = get_extension_assignment(normalized_username) or {}
    policy = get_extension_policy()
    write_managed_extension_config(
        normalized_username,
        api_key=assignment.get("api_key") or "",
        masked_api_key=assignment.get("masked_api_key") or assignment_data.get("masked_api_key") or "",
        api_base_url=str(policy.get("api_base_url") or policy_data.get("api_base_url") or DEFAULT_POLICY["api_base_url"]),
        test_url=str(
            managed_data.get("pendingTestUrl")
            or policy.get("test_url")
            or policy_data.get("test_url")
            or DEFAULT_POLICY["test_url"]
        ),
        assignment_status=assignment.get("status") or status,
        status_message="已从云端恢复浏览器扩展配置",
        expires_at=assignment.get("expires_at") or expires_at,
        remaining_lifetime_text=assignment.get("remaining_lifetime_text") or assignment_data.get("remaining_lifetime_text") or "",
        is_permanent=bool(assignment.get("is_permanent")) if assignment else bool(assignment_data.get("is_permanent")),
        managed_preferences=managed_data,
    )
    restored_parts.append("扩展托管配置")
    log_audit_event(
        restored_by,
        "extension_cloud_restore",
        f"为用{normalized_username} 从云端恢复浏览器扩展配置",
        success=True,
        actor_role=normalized_role,
    )
    return {
        "success": True,
        "message": f"已恢复：{''.join(restored_parts)}",
        "assignment_status": status,
    }


def write_managed_extension_config(
    username: str,
    *,
    api_key: str,
    masked_api_key: str = "",
    api_base_url: str,
    test_url: str,
    assignment_status: str = STATUS_APPROVED,
    status_message: str = "",
    expires_at: str = "",
    remaining_lifetime_text: str = "",
    is_permanent: bool = False,
    managed_preferences: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    os.makedirs(EXTENSION_DIR, exist_ok=True)
    existing_payload = _load_managed_extension_config()
    preference_payload = _extract_managed_extension_preferences(existing_payload)
    if managed_preferences is not None:
        preference_payload.update(_extract_managed_extension_preferences(managed_preferences))
    payload = {
        "managed": True,
        "managedUsername": str(username or "").strip(),
        "apiBaseUrl": str(api_base_url or DEFAULT_POLICY["api_base_url"]).strip() or DEFAULT_POLICY["api_base_url"],
        "apiKey": str(api_key or "").strip(),
        "maskedApiKey": str(masked_api_key or "").strip() or _mask_api_key(api_key),
        "assignmentStatus": str(assignment_status or STATUS_NONE).strip() or STATUS_NONE,
        "statusMessage": str(status_message or "").strip(),
        "expiresAt": str(expires_at or "").strip(),
        "expiresAtDisplay": "永久有效" if is_permanent else (str(expires_at or "").strip() or "未发"),
        "remainingLifetimeText": str(remaining_lifetime_text or "").strip() or _format_remaining_lifetime(expires_at),
        "isPermanent": bool(is_permanent),
        **preference_payload,
        "pendingTestUrl": str(
            preference_payload.get("pendingTestUrl")
            or test_url
            or DEFAULT_POLICY["test_url"]
        ).strip() or DEFAULT_POLICY["test_url"],
        "updatedAt": datetime.now().isoformat(timespec="seconds"),
    }
    with open(MANAGED_CONFIG_FILE, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)
    return payload
