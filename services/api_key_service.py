"""Local API key storage and authentication helpers."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
from datetime import datetime
from typing import Dict, Optional

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "phishing.db")
DEFAULT_RATE_LIMIT = 60


def _connect_db() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH)


def ensure_api_key_schema(conn: Optional[sqlite3.Connection] = None) -> None:
    close_conn = False
    if conn is None:
        conn = _connect_db()
        close_conn = True
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS api_access_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                key_hash TEXT NOT NULL UNIQUE,
                created_by TEXT,
                rate_limit_per_minute INTEGER DEFAULT 60,
                usage_count INTEGER DEFAULT 0,
                is_active INTEGER DEFAULT 1,
                last_used TIMESTAMP,
                expires_at TIMESTAMP,
                scope TEXT DEFAULT 'general',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        columns = {row[1] for row in cursor.execute("PRAGMA table_info(api_access_keys)").fetchall()}
        if "expires_at" not in columns:
            cursor.execute("ALTER TABLE api_access_keys ADD COLUMN expires_at TIMESTAMP")
        if "scope" not in columns:
            cursor.execute("ALTER TABLE api_access_keys ADD COLUMN scope TEXT DEFAULT 'general'")
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_api_access_keys_active "
            "ON api_access_keys(is_active)"
        )
        conn.commit()
    finally:
        if close_conn:
            conn.close()


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(str(raw_key or "").encode("utf-8")).hexdigest()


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


def create_api_key(
    name: str,
    created_by: str = "system",
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT,
    *,
    expires_at: Optional[str] = None,
    scope: str = "general",
) -> Dict[str, object]:
    ensure_api_key_schema()
    plain_key = "pd_" + secrets.token_urlsafe(24)
    key_hash = _hash_key(plain_key)
    normalized_scope = str(scope or "general").strip() or "general"
    normalized_expires_at = str(expires_at or "").strip() or None
    with _connect_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO api_access_keys (
                name, key_hash, created_by, rate_limit_per_minute, expires_at, scope
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                name,
                key_hash,
                created_by,
                max(1, int(rate_limit_per_minute or DEFAULT_RATE_LIMIT)),
                normalized_expires_at,
                normalized_scope,
            ),
        )
        conn.commit()
    return {
        "name": name,
        "api_key": plain_key,
        "created_by": created_by,
        "rate_limit_per_minute": max(1, int(rate_limit_per_minute or DEFAULT_RATE_LIMIT)),
        "expires_at": normalized_expires_at,
        "scope": normalized_scope,
    }


def list_api_keys(scope: Optional[str] = None) -> list[dict]:
    ensure_api_key_schema()
    with _connect_db() as conn:
        cursor = conn.cursor()
        params = []
        where_sql = ""
        if scope:
            where_sql = "WHERE scope = ?"
            params.append(str(scope))
        cursor.execute(
            f"""
            SELECT name, created_by, rate_limit_per_minute, usage_count, is_active,
                   last_used, expires_at, scope, created_at
            FROM api_access_keys
            {where_sql}
            ORDER BY created_at DESC, id DESC
            """,
            params,
        )
        rows = cursor.fetchall()
    return [
        {
            "name": row[0],
            "created_by": row[1],
            "rate_limit_per_minute": int(row[2] or DEFAULT_RATE_LIMIT),
            "usage_count": int(row[3] or 0),
            "is_active": bool(row[4]),
            "last_used": row[5],
            "expires_at": row[6],
            "scope": row[7] or "general",
            "created_at": row[8],
        }
        for row in rows
    ]


def revoke_api_key(name: str) -> bool:
    ensure_api_key_schema()
    with _connect_db() as conn:
        cursor = conn.cursor()
        cursor.execute("UPDATE api_access_keys SET is_active=0 WHERE name=?", (name,))
        conn.commit()
        return cursor.rowcount > 0


def authenticate_api_key(raw_key: str) -> Optional[dict]:
    ensure_api_key_schema()
    key_hash = _hash_key(raw_key)
    with _connect_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT name, created_by, rate_limit_per_minute, usage_count, expires_at, scope
            FROM api_access_keys
            WHERE key_hash=? AND is_active=1
            """,
            (key_hash,),
        )
        row = cursor.fetchone()
        if not row:
            return None
        expires_at = _parse_timestamp(row[4])
        if expires_at and expires_at <= datetime.now():
            cursor.execute(
                "UPDATE api_access_keys SET is_active=0 WHERE key_hash=?",
                (key_hash,),
            )
            conn.commit()
            return None
        cursor.execute(
            """
            UPDATE api_access_keys
            SET usage_count=usage_count+1, last_used=datetime('now')
            WHERE key_hash=?
            """,
            (key_hash,),
        )
        conn.commit()
    return {
        "name": row[0],
        "created_by": row[1],
        "rate_limit_per_minute": int(row[2] or DEFAULT_RATE_LIMIT),
        "usage_count": int(row[3] or 0) + 1,
        "expires_at": row[4],
        "scope": row[5] or "general",
        "key_hash": key_hash,
    }
