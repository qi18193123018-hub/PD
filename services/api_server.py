"""Lightweight local REST API for the phishing detector."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import threading
import time
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional
from urllib.parse import parse_qs, urlparse

_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _BASE_DIR not in sys.path:
    sys.path.insert(0, _BASE_DIR)
    sys.path.insert(0, os.path.join(_BASE_DIR, 'detection'))
    sys.path.insert(0, os.path.join(_BASE_DIR, 'services'))
    sys.path.insert(0, os.path.join(_BASE_DIR, 'core'))

from hybrid_detector import HybridDetector
from url_utils import normalize_user_url
from api_key_service import (
    DEFAULT_RATE_LIMIT,
    authenticate_api_key,
    create_api_key,
    ensure_api_key_schema,
    list_api_keys,
    revoke_api_key,
)

BASE_DIR = _BASE_DIR
DB_PATH = os.path.join(BASE_DIR, 'phishing.db')
def _connect_db() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH)


def ensure_api_schema() -> None:
    ensure_api_key_schema()


def annotate_latest_history(url: str, username: str, metadata: Optional[dict] = None) -> bool:
    if not url or not username:
        return False
    metadata = metadata or {}
    with _connect_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, detail
            FROM detection_history
            WHERE url = ? AND username = ? AND datetime(detection_time) > datetime('now', '-10 minutes')
            ORDER BY detection_time DESC, id DESC
            LIMIT 1
            """,
            (url, username),
        )
        row = cursor.fetchone()
        if not row:
            return False

        detail_payload: dict = {}
        try:
            if row[1]:
                loaded = json.loads(row[1])
                if isinstance(loaded, dict):
                    detail_payload = loaded
        except (TypeError, ValueError, json.JSONDecodeError):
            detail_payload = {}

        meta_payload = detail_payload.get("meta")
        if not isinstance(meta_payload, dict):
            meta_payload = {}

        meta_payload.update(
            {
                "source": metadata.get("source") or "api",
                "page_title": metadata.get("page_title") or "",
                "saved_from": metadata.get("saved_from") or "",
                "saved_at": datetime.now().isoformat(timespec="seconds"),
            }
        )
        detail_payload["meta"] = meta_payload

        cursor.execute(
            "UPDATE detection_history SET detail = ? WHERE id = ?",
            (json.dumps(detail_payload, ensure_ascii=False), row[0]),
        )
        conn.commit()
        return True


class RateLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, list[float]] = {}

    def allow(self, key: str, limit: int) -> bool:
        now = time.time()
        window_start = now - 60.0
        limit = max(1, int(limit or DEFAULT_RATE_LIMIT))
        with self._lock:
            bucket = self._buckets.setdefault(key, [])
            bucket[:] = [value for value in bucket if value >= window_start]
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


class DetectorProvider:
    def __init__(self) -> None:
        self._detector: Optional[HybridDetector] = None
        self._lock = threading.Lock()

    def get(self) -> HybridDetector:
        with self._lock:
            if self._detector is None:
                self._detector = HybridDetector(mode="auto")
            return self._detector


class ApiApplication:
    def __init__(self) -> None:
        self.detectors = DetectorProvider()
        self.rate_limiter = RateLimiter()

    def fetch_history(self, limit: int = 20, *, history_scope: str = "", identity: Optional[dict] = None) -> list[dict]:
        limit = max(1, min(int(limit or 20), 100))
        history_scope = str(history_scope or "").strip().lower()
        where_sql = ""
        parameters: list[object] = []
        if history_scope == "current_extension" and identity:
            identity_name = str(identity.get("name") or "").strip()
            if identity_name:
                where_sql = "WHERE username LIKE ?"
                parameters.append(f"%:{identity_name}")
        with _connect_db() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"""
                SELECT id, url, result, risk_level, detection_time, final_score, username, detail
                FROM detection_history
                {where_sql}
                ORDER BY detection_time DESC
                LIMIT ?
                """,
                (*parameters, limit),
            )
            rows = cursor.fetchall()
        items = []
        for row in rows:
            detail_payload = {}
            try:
                if row[7]:
                    loaded = json.loads(row[7])
                    if isinstance(loaded, dict):
                        detail_payload = loaded
            except (TypeError, ValueError, json.JSONDecodeError):
                detail_payload = {}

            meta_payload = detail_payload.get("meta") if isinstance(detail_payload.get("meta"), dict) else {}
            items.append(
                {
                    "id": row[0],
                    "url": row[1],
                    "result": row[2],
                    "risk_level": row[3],
                    "detection_time": row[4],
                    "final_score": row[5],
                    "username": row[6],
                    "detail": detail_payload,
                    "source": meta_payload.get("source") or "",
                    "page_title": meta_payload.get("page_title") or "",
                    "saved_from": meta_payload.get("saved_from") or "",
                }
            )
        return items


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "PhishingDetectorAPI/1.0"

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._write_json(HTTPStatus.OK, {"status": "ok", "time": datetime.now().isoformat(timespec="seconds")})
            return

        if parsed.path == "/api/v1/history":
            identity = self._require_key()
            if identity is None:
                return
            query = parse_qs(parsed.query)
            items = self.server.app.fetch_history(
                query.get("limit", ["20"])[0],
                history_scope=query.get("history_scope", [""])[0],
                identity=identity,
            )
            self._write_json(HTTPStatus.OK, {"items": items, "count": len(items)})
            return

        if parsed.path == "/api/v1/keys":
            identity = self._require_key(manage_only=True)
            if identity is None:
                return
            self._write_json(HTTPStatus.OK, {"items": list_api_keys()})
            return

        self._write_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        body = self._read_json_body()
        if parsed.path == "/api/v1/detect":
            identity = self._require_key()
            if identity is None:
                return
            url = body.get("url", "")
            save_history = bool(body.get("save_history", True))
            client_source = str(body.get("client_source") or "api").strip() or "api"
            page_title = str(body.get("page_title") or "").strip()
            normalized_url, error = normalize_user_url(url)
            if error:
                self._write_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_url", "detail": error})
                return
            detector = self.server.app.detectors.get()
            history_username = f"{client_source}:{identity['name']}" if save_history else f"api:{identity['name']}"
            try:
                result = detector.detect(
                    normalized_url,
                    username=history_username,
                    save_history=save_history,
                    analysis_profile=body.get("analysis_profile") or "full",
                )
            except Exception as exc:  # pragma: no cover - surfaced to API caller
                self._write_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "detect_failed", "detail": str(exc)})
                return
            if save_history:
                annotate_latest_history(
                    normalized_url,
                    history_username,
                    {
                        "source": client_source,
                        "page_title": page_title,
                        "saved_from": "browser_extension" if client_source.startswith("browser_extension") else "api",
                    },
                )
            self._write_json(HTTPStatus.OK, {"url": normalized_url, "result": result})
            return

        if parsed.path == "/api/v1/keys":
            identity = self._require_key(manage_only=True)
            if identity is None:
                return
            name = str(body.get("name") or "").strip()
            if not name:
                self._write_json(HTTPStatus.BAD_REQUEST, {"error": "missing_name"})
                return
            rate_limit = int(body.get("rate_limit_per_minute") or DEFAULT_RATE_LIMIT)
            try:
                created = create_api_key(name, created_by=identity["name"], rate_limit_per_minute=rate_limit)
            except sqlite3.IntegrityError:
                self._write_json(HTTPStatus.CONFLICT, {"error": "duplicate_name"})
                return
            self._write_json(HTTPStatus.CREATED, created)
            return

        self._write_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/v1/keys/"):
            self._write_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return
        identity = self._require_key(manage_only=True)
        if identity is None:
            return
        name = parsed.path.rsplit("/", 1)[-1]
        if not name:
            self._write_json(HTTPStatus.BAD_REQUEST, {"error": "missing_name"})
            return
        if revoke_api_key(name):
            self._write_json(HTTPStatus.OK, {"revoked": name})
            return
        self._write_json(HTTPStatus.NOT_FOUND, {"error": "unknown_key"})

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return {}

    def _require_key(self, manage_only: bool = False) -> Optional[dict]:
        raw_key = self.headers.get("X-API-Key", "").strip()
        if not raw_key:
            self._write_json(HTTPStatus.UNAUTHORIZED, {"error": "missing_api_key"})
            return None
        identity = authenticate_api_key(raw_key)
        if identity is None:
            self._write_json(HTTPStatus.UNAUTHORIZED, {"error": "invalid_api_key"})
            return None
        limit = identity["rate_limit_per_minute"] if not manage_only else max(10, identity["rate_limit_per_minute"])
        if not self.server.app.rate_limiter.allow(identity["key_hash"], limit):
            self._write_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate_limited"})
            return None
        return identity

    def _write_json(self, status: HTTPStatus, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(int(status))
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            return


class ApiServer(ThreadingHTTPServer):
    def __init__(self, server_address: tuple[str, int]) -> None:
        self.app = ApiApplication()
        super().__init__(server_address, ApiHandler)


def start_server(host: str = "127.0.0.1", port: int = 8787) -> ApiServer:
    ensure_api_schema()
    return ApiServer((host, int(port)))


def run_server(host: str = "127.0.0.1", port: int = 8787) -> None:
    server = start_server(host, port)
    print(f"API server listening on http://{host}:{port}")
    server.serve_forever()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Phishing detector local API server")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve = subparsers.add_parser("serve", help="Start the local API server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", default=8787, type=int)

    create = subparsers.add_parser("create-key", help="Create an API key")
    create.add_argument("--name", required=True)
    create.add_argument("--created-by", default="system")
    create.add_argument("--rate-limit", default=DEFAULT_RATE_LIMIT, type=int)

    subparsers.add_parser("list-keys", help="List API keys")

    revoke = subparsers.add_parser("revoke-key", help="Disable an API key")
    revoke.add_argument("--name", required=True)
    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()
    ensure_api_schema()
    if args.command == "serve":
        run_server(args.host, args.port)
        return 0
    if args.command == "create-key":
        created = create_api_key(args.name, created_by=args.created_by, rate_limit_per_minute=args.rate_limit)
        print(json.dumps(created, ensure_ascii=False, indent=2))
        return 0
    if args.command == "list-keys":
        print(json.dumps(list_api_keys(), ensure_ascii=False, indent=2))
        return 0
    if args.command == "revoke-key":
        print(json.dumps({"revoked": revoke_api_key(args.name)}, ensure_ascii=False))
        return 0
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
