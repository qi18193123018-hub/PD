"""训练样本导入与管理"""

from __future__ import annotations

import csv
import json
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path

from url_utils import normalize_user_url

try:
    import pandas as pd
except ImportError:  # pragma: no cover - optional dependency
    pd = None

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "phishing.db"
AI_DATA_DIR = BASE_DIR / "ai_training" / "data"
DATASET_DIR = BASE_DIR / "ai_training" / "datasets"
TRAINING_SCOPE_DIR = BASE_DIR / "cache" / "training_scopes"
AI_DATA_DIR.mkdir(parents=True, exist_ok=True)
DATASET_DIR.mkdir(parents=True, exist_ok=True)
TRAINING_SCOPE_DIR.mkdir(parents=True, exist_ok=True)

IMPORTED_DATA_PATH = AI_DATA_DIR / "imported_training_samples.csv"
MANIFEST_PATH = DATASET_DIR / "imported_training_manifest.json"

URL_COLUMNS = ("url", "网址", "链接", "link", "uri", "href", "site", "website")
LABEL_COLUMNS = ("label", "标签", "risk_level", "风险等级", "result", "结果", "class", "classlabel", "status", "is_phishing")

HIGH_LABELS = {
    "1", "true", "yes", "y", "bad", "phish", "phishing", "fraud", "malicious",
    "danger", "dangerous", "high", "high-risk", "高", "高风险",
}
MEDIUM_LABELS = {"medium", "mid", "warning", "warn", "suspicious", "中", "中风险", "可疑", "疑似"}
LOW_RISK_LABELS = {"low", "low-risk", "低", "低风险"}
BENIGN_LABELS = {
    "0", "false", "no", "n", "good", "benign", "normal", "safe", "legit",
    "legitimate", "clean", "正常", "安全", "", "whitelist",
}
TEMPLATE_ROWS = [
    {
        "url": "https://secure-login-example.com/verify",
        "label": "phishing",
        "risk_level": "",
        "note": "典型钓鱼样本，支phishing / / 高风/ 1 这类写法",
    },
    {
        "url": "http://bank-alert-demo.net/update",
        "label": "中风",
        "risk_level": "",
        "note": "疑似风险样本，可/ 中风/ suspicious",
    },
    {
        "url": "https://www.example.com/",
        "label": "normal",
        "risk_level": "正常",
        "note": "正常样本，可normal / 正常 / safe / 0",
    },
]


def ensure_training_sample_schema() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS training_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                label INTEGER NOT NULL,
                result TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                source TEXT DEFAULT 'imported_file',
                imported_by TEXT,
                origin_file TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_training_samples_url ON training_samples(url)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_training_samples_label ON training_samples(label)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_training_samples_created_at ON training_samples(created_at)"
        )
        conn.commit()


def write_training_sample_template(target_path: str) -> str:
    path = Path(target_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    suffix = path.suffix.lower()
    if suffix not in (".csv", ".json"):
        raise ValueError("模板导出目前支持 CSV 或 JSON")
    if suffix == ".csv":
        with path.open("w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["url", "label", "risk_level", "note"])
            writer.writeheader()
            writer.writerows(TEMPLATE_ROWS)
    else:
        path.write_text(json.dumps(TEMPLATE_ROWS, ensure_ascii=False, indent=2), encoding="utf-8")
    return str(path)


def _find_column(columns, candidates):
    lowered = {str(col).strip().lower(): col for col in columns}
    for candidate in candidates:
        hit = lowered.get(str(candidate).strip().lower())
        if hit is not None:
            return hit
    return None


def _normalize_label(raw_value):
    text = str(raw_value or "").strip()
    lowered = text.lower()
    if lowered in HIGH_LABELS:
        return 1, "钓鱼", ""
    if lowered in MEDIUM_LABELS:
        return 1, "钓鱼", ""
    if lowered in LOW_RISK_LABELS:
        return 1, "钓鱼", ""
    if lowered in BENIGN_LABELS:
        return 0, "正常", "正常"
    if text in {"高", "高风", "高风险"}:
        return 1, "钓鱼", ""
    if text in {"中", "中风", "中风险", "可疑", "疑似"}:
        return 1, "钓鱼", ""
    if text in {"低", "低风", "低风险"}:
        return 1, "钓鱼", ""
    if text in {"正常", "安全"}:
        return 0, "正常", "正常"
    return None


def _load_raw_rows(file_path: str):
    suffix = Path(file_path).suffix.lower()
    if suffix == ".csv":
        with open(file_path, "r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            return list(reader)
    if suffix == ".json":
        with open(file_path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        if isinstance(payload, dict):
            for key in ("rows", "data", "items", "samples"):
                value = payload.get(key)
                if isinstance(value, list):
                    return [item for item in value if isinstance(item, dict)]
        raise ValueError("JSON 文件中没有找到可用的样本数组")
    if suffix in (".xlsx", ".xls"):
        if pd is None:
            raise RuntimeError("pandas is not installed, so Excel files cannot be read.")
        frame = pd.read_excel(file_path)
        return frame.fillna("").to_dict(orient="records")
    raise ValueError("仅支持 CSV、JSON、XLSX、XLS 格式")


def _canonicalize_rows(rows, file_path: str, username: str, require_valid: bool = True):
    if not rows:
        raise ValueError("导入文件中没有可用数据")
    first = rows[0]
    url_column = _find_column(first.keys(), URL_COLUMNS)
    label_column = _find_column(first.keys(), LABEL_COLUMNS)
    if url_column is None:
        raise ValueError("未找到 URL 列。请至少包含 url / URL / 链接 / 网址 之一")
    if label_column is None:
        raise ValueError("未找到标签列。请至少包含 label / risk_level / result / class 之一")

    imported_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    canonical_rows = []
    skipped_rows = []
    seen = set()
    for index, row in enumerate(rows, start=1):
        raw_url = row.get(url_column)
        raw_label = row.get(label_column)
        normalized_url, error = normalize_user_url(raw_url, default_scheme="http")
        if error:
            skipped_rows.append({"row": index, "reason": error, "url": str(raw_url or "")})
            continue
        mapped = _normalize_label(raw_label)
        if mapped is None:
            skipped_rows.append({"row": index, "reason": "标签无法识别", "label": str(raw_label or "")})
            continue
        label, result, risk_level = mapped
        key = (normalized_url, label)
        if key in seen:
            skipped_rows.append({"row": index, "reason": "文件内重复样", "url": normalized_url, "label": str(raw_label or "")})
            continue
        seen.add(key)
        canonical_rows.append(
            {
                "url": normalized_url,
                "label": label,
                "result": result,
                "risk_level": risk_level,
                "source": "imported_file",
                "imported_by": str(username or "").strip(),
                "origin_file": os.path.basename(file_path),
                "created_at": imported_at,
            }
        )
    if require_valid and not canonical_rows:
        raise ValueError("导入失败：没有识别出有效的 URL 与标签样本")
    return canonical_rows, skipped_rows


def _load_existing_csv_rows():
    if not IMPORTED_DATA_PATH.exists():
        return []
    with open(IMPORTED_DATA_PATH, "r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        rows = []
        for row in reader:
            rows.append(
                {
                    "url": str(row.get("url") or "").strip(),
                    "label": int(row.get("label") or 0),
                    "result": str(row.get("result") or "").strip(),
                    "risk_level": str(row.get("risk_level") or "").strip(),
                    "source": str(row.get("source") or "imported_file").strip(),
                    "imported_by": str(row.get("imported_by") or "").strip(),
                    "origin_file": str(row.get("origin_file") or "").strip(),
                    "created_at": str(row.get("created_at") or "").strip(),
                }
            )
        return rows


def _write_imported_csv(rows) -> None:
    with open(IMPORTED_DATA_PATH, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["url", "label", "result", "risk_level", "source", "imported_by", "origin_file", "created_at"],
        )
        writer.writeheader()
        writer.writerows(rows)


def write_training_sample_subset(rows, scope_name: str = "filtered_scope"):
    normalized_rows = []
    for row in rows or []:
        item = dict(row or {})
        normalized_rows.append(
            {
                "url": str(item.get("url") or "").strip(),
                "label": int(item.get("label") or 0),
                "result": str(item.get("result") or "").strip(),
                "risk_level": str(item.get("risk_level") or "").strip(),
                "source": str(item.get("source") or "filtered_scope").strip() or "filtered_scope",
                "imported_by": str(item.get("imported_by") or "").strip(),
                "origin_file": str(item.get("origin_file") or "").strip(),
                "created_at": str(item.get("created_at") or "").strip() or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
        )
    if not normalized_rows:
        raise ValueError("当前没有可导出的训练样本")
    safe_name = re.sub(r"[^0-9A-Za-z_\-\u4e00-\u9fff]+", "_", str(scope_name or "filtered_scope")).strip("_") or "filtered_scope"
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = TRAINING_SCOPE_DIR / f"{safe_name}_{stamp}.csv"
    manifest_path = TRAINING_SCOPE_DIR / f"{safe_name}_{stamp}.json"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["url", "label", "result", "risk_level", "source", "imported_by", "origin_file", "created_at"],
        )
        writer.writeheader()
        writer.writerows(normalized_rows)
    summary = {
        "scope_name": str(scope_name or "filtered_scope"),
        "csv_path": str(csv_path),
        "manifest_path": str(manifest_path),
        "total_rows": len(normalized_rows),
        "positive_rows": sum(int(item.get("label") or 0) for item in normalized_rows),
    }
    summary["benign_rows"] = max(0, int(summary["total_rows"]) - int(summary["positive_rows"]))
    manifest_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    return summary


def _upsert_training_samples(rows) -> tuple[int, int]:
    ensure_training_sample_schema()
    inserted = 0
    updated = 0
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        for row in rows:
            cursor.execute(
                """
                SELECT id FROM training_samples
                WHERE url = ? AND label = ?
                """,
                (row["url"], int(row["label"])),
            )
            existing = cursor.fetchone()
            if existing:
                cursor.execute(
                    """
                    UPDATE training_samples
                    SET result = ?, risk_level = ?, source = ?, imported_by = ?, origin_file = ?, created_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (row["result"], row["risk_level"], row["source"], row["imported_by"], row["origin_file"], existing[0]),
                )
                updated += 1
            else:
                cursor.execute(
                    """
                    INSERT INTO training_samples
                    (url, label, result, risk_level, source, imported_by, origin_file, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row["url"],
                        int(row["label"]),
                        row["result"],
                        row["risk_level"],
                        row["source"],
                        row["imported_by"],
                        row["origin_file"],
                        row["created_at"],
                    ),
                )
                inserted += 1
        conn.commit()
    return inserted, updated


def training_sample_summary():
    ensure_training_sample_schema()
    summary = {
        "total_rows": 0,
        "positive_rows": 0,
        "benign_rows": 0,
        "latest_import_time": "",
        "csv_path": str(IMPORTED_DATA_PATH),
        "manifest_path": str(MANIFEST_PATH),
    }
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*), COALESCE(SUM(label), 0), COALESCE(MAX(created_at), '') FROM training_samples")
        total_rows, positive_rows, latest_time = cursor.fetchone() or (0, 0, "")
    total_rows = int(total_rows or 0)
    positive_rows = int(positive_rows or 0)
    summary["total_rows"] = total_rows
    summary["positive_rows"] = positive_rows
    summary["benign_rows"] = max(0, total_rows - positive_rows)
    summary["latest_import_time"] = str(latest_time or "")
    return summary


def list_training_samples(limit: int = 200):
    ensure_training_sample_schema()
    limit = max(1, int(limit or 200))
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT url, label, result, risk_level, source, imported_by, origin_file, created_at
            FROM training_samples
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = []
        for url, label, result, risk_level, source, imported_by, origin_file, created_at in cursor.fetchall():
            rows.append(
                {
                    "url": str(url or ""),
                    "label": int(label or 0),
                    "result": str(result or ""),
                    "risk_level": str(risk_level or ""),
                    "source": str(source or ""),
                    "imported_by": str(imported_by or ""),
                    "origin_file": str(origin_file or ""),
                    "created_at": str(created_at or ""),
                }
            )
        return rows


def clear_training_samples():
    ensure_training_sample_schema()
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM training_samples")
        total_rows = int(cursor.fetchone()[0] or 0)
        cursor.execute("DELETE FROM training_samples")
        conn.commit()
    IMPORTED_DATA_PATH.unlink(missing_ok=True)
    MANIFEST_PATH.unlink(missing_ok=True)
    return {"deleted_rows": total_rows}


def preview_training_samples(file_path: str, username: str = ""):
    rows = _load_raw_rows(file_path)
    canonical_rows, skipped_rows = _canonicalize_rows(rows, file_path, username, require_valid=False)
    return {
        "file_path": os.path.abspath(file_path),
        "file_name": os.path.basename(file_path),
        "total_rows": len(rows),
        "valid_rows": len(canonical_rows),
        "skipped_rows": len(skipped_rows),
        "preview_rows": canonical_rows[:120],
        "skipped_preview": skipped_rows[:120],
    }


def import_training_samples(file_path: str, username: str = ""):
    ensure_training_sample_schema()
    rows = _load_raw_rows(file_path)
    imported_rows, skipped_rows = _canonicalize_rows(rows, file_path, username)

    merged_rows = _load_existing_csv_rows()
    merged_map = {(row["url"], int(row["label"])): row for row in merged_rows}
    before_count = len(merged_map)
    for row in imported_rows:
        merged_map[(row["url"], int(row["label"]))] = row
    merged_rows = sorted(merged_map.values(), key=lambda item: (item["created_at"], item["url"], item["label"]))
    _write_imported_csv(merged_rows)

    inserted_db, updated_db = _upsert_training_samples(imported_rows)
    summary = training_sample_summary()
    manifest = {
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "last_file": os.path.abspath(file_path),
        "last_file_name": os.path.basename(file_path),
        "imported_rows": len(imported_rows),
        "skipped_rows": len(skipped_rows),
        "db_inserted": inserted_db,
        "db_updated": updated_db,
        "total_rows": summary["total_rows"],
        "positive_rows": summary["positive_rows"],
        "benign_rows": summary["benign_rows"],
        "csv_path": str(IMPORTED_DATA_PATH),
        "skipped_preview": skipped_rows[:12],
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "imported_rows": len(imported_rows),
        "skipped_rows": skipped_rows,
        "db_inserted": inserted_db,
        "db_updated": updated_db,
        "new_csv_rows": max(0, len(merged_map) - before_count),
        "csv_path": str(IMPORTED_DATA_PATH),
        "manifest_path": str(MANIFEST_PATH),
        "summary": summary,
    }
