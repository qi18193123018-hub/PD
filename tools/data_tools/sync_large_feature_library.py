#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import re
import sqlite3
from collections import Counter
from datetime import datetime
from html import unescape
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd
import requests

BASE_DIR = Path(__file__).resolve().parents[2]
DB_PATH = BASE_DIR / "phishing.db"
CACHE_DIR = BASE_DIR / "cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

GAMA_URL = "https://raw.githubusercontent.com/PhuyalGaurav/gama/main/backend/Datasets/phishing_site_urls.csv"
PHISHING_DATABASE_URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"
PHISHING_DATABASE_DOMAIN_URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt"
MAJESTIC_MILLION_URL = "https://raw.githubusercontent.com/kyle-w-brown/majestic_million/master/majestic_million.csv"

TARGET_WHITELIST = 50_000
TARGET_BLACKLIST_URL = 80_000
TARGET_BLACKLIST_DOMAIN = 50_000
TARGET_KEYWORD_TOTAL = 65_000
KEYWORD_MIN_FREQUENCY = 8
KEYWORD_DOMAIN_MIN_FREQUENCY = 6
KEYWORD_COMBO_MIN_FREQUENCY = 4

PHISHING_DATASET_PATH = CACHE_DIR / "feature_sync_phishing_database_active.txt"
PHISHING_DOMAIN_PATH = CACHE_DIR / "feature_sync_phishing_domains_active.txt"
GAMA_PATH = CACHE_DIR / "feature_sync_gama.csv"
MAJESTIC_PATH = CACHE_DIR / "feature_sync_majestic.csv"
REPORT_PATH = CACHE_DIR / "large_feature_library_sync_report.json"

COMMON_TLDS = {
    "com", "net", "org", "cn", "co", "uk", "jp", "de", "fr", "ru", "br", "it",
    "xyz", "top", "site", "online", "info", "biz", "dev", "app", "io", "gov",
}
NOISY_TOKENS = {
    "www", "http", "https", "html", "htm", "php", "index", "home", "main", "page",
    "pages", "assets", "static", "css", "js", "img", "images", "image", "cdn",
    "content", "media", "cloud", "service", "services", "api", "app", "apps",
    "prod", "test", "data", "site", "sites", "domain", "redirect", "redirects",
    "token", "user", "users", "mail", "news", "help", "support", "docs", "doc",
    "login.html", "login.htm",
}
VARIANT_TRANSLATION = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "@": "a",
    "$": "s",
    "!": "i",
})


def _serialize_meta(title: str = "", reason: str = "") -> str | None:
    payload = {}
    if str(title or "").strip():
        payload["title"] = str(title).strip()
    if str(reason or "").strip():
        payload["reason"] = str(reason).strip()
    if not payload:
        return None
    return json.dumps(payload, ensure_ascii=False)


def normalize_url(raw: str) -> str:
    value = unescape(str(raw or "").strip())
    if not value:
        return ""
    value = value.replace("\\", "").strip("'\"")
    if not value.startswith(("http://", "https://", "ftp://")):
        value = "http://" + value
    value = value.replace(" ", "%20").replace("'", "")
    try:
        parsed = urlparse(value)
        _ = parsed.port
    except Exception:
        return ""
    if not parsed.netloc:
        return ""
    return parsed._replace(netloc=parsed.netloc.lower()).geturl().rstrip("/")


def base_domain(domain: str) -> str:
    value = str(domain or "").lower().strip(".")
    parts = [part for part in value.split(".") if part]
    if len(parts) >= 3 and ".".join(parts[-2:]) in {
        "co.uk", "com.au", "com.br", "com.cn", "com.tw", "co.jp", "co.kr", "co.nz",
    }:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return value


def tokenize_text(text: str) -> list[str]:
    text = unescape(str(text or "").lower()).translate(VARIANT_TRANSLATION)
    tokens = re.split(r"[^a-z0-9]+", text)
    result = []
    for token in tokens:
        token = token.strip("-_.")
        if len(token) < 4 or token.isdigit():
            continue
        if token in COMMON_TLDS or token in NOISY_TOKENS:
            continue
        if re.fullmatch(r"[a-z]{1,2}\d{4,}", token):
            continue
        result.append(token)
    return result


def download_if_needed(url: str, path: Path) -> Path:
    if path.exists() and path.stat().st_size > 0:
        return path
    response = requests.get(url, timeout=180)
    response.raise_for_status()
    path.write_bytes(response.content)
    return path


def load_gama() -> tuple[list[str], list[str]]:
    frame = pd.read_csv(GAMA_PATH, usecols=["URL", "Label"], dtype=str).dropna(subset=["URL", "Label"]).copy()
    frame["url"] = frame["URL"].map(normalize_url)
    frame = frame.dropna(subset=["url"]).copy()
    frame["label"] = frame["Label"].astype(str).str.lower()
    phishing = frame.loc[frame["label"] == "bad", "url"].drop_duplicates().tolist()
    benign = frame.loc[frame["label"] == "good", "url"].drop_duplicates().tolist()
    return phishing, benign


def load_txt_urls(path: Path) -> list[str]:
    rows = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            url = normalize_url(line)
            if url:
                rows.append(url)
    return list(dict.fromkeys(rows))


def load_txt_domains(path: Path) -> list[str]:
    rows = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            domain = str(line or "").strip().lower().strip(".")
            if domain and "." in domain:
                rows.append(domain)
    return list(dict.fromkeys(rows))


def load_majestic_domains(limit: int) -> list[str]:
    frame = pd.read_csv(MAJESTIC_PATH, usecols=["Domain"], dtype=str).dropna(subset=["Domain"]).copy()
    rows = []
    for domain in frame["Domain"].astype(str).tolist():
        value = domain.strip().lower()
        if not value or "." not in value:
            continue
        rows.append(value)
        if len(rows) >= limit:
            break
    return list(dict.fromkeys(rows))


def build_keyword_candidates(
    phishing_urls: list[str],
    phishing_domains: list[str],
    benign_urls: list[str],
    target_extra: int,
) -> list[tuple[str, float, str]]:
    phish_counter = Counter()
    phish_domain_counter = Counter()
    phish_combo_counter = Counter()
    benign_counter = Counter()

    for url in phishing_urls[:260_000]:
        parsed = urlparse(url)
        text = " ".join(part for part in [parsed.netloc, parsed.path, parsed.query, parsed.fragment] if part)
        tokens = tokenize_text(text)
        phish_counter.update(tokens)
        combo_tokens = []
        for left, right in zip(tokens, tokens[1:]):
            if left == right or len(left) < 4 or len(right) < 4:
                continue
            combo_tokens.append(f"{left}-{right}")
        phish_combo_counter.update(combo_tokens[:6])

    for domain in phishing_domains[:220_000]:
        tokens = tokenize_text(domain.replace(".", " ").replace("-", " "))
        phish_domain_counter.update(tokens)
        combo_tokens = []
        for left, right in zip(tokens, tokens[1:]):
            if left == right or len(left) < 4 or len(right) < 4:
                continue
            combo_tokens.append(f"{left}-{right}")
        phish_combo_counter.update(combo_tokens[:4])

    for url in benign_urls[:150_000]:
        parsed = urlparse(url)
        text = " ".join(part for part in [parsed.netloc, parsed.path, parsed.query, parsed.fragment] if part)
        benign_counter.update(tokenize_text(text))

    candidates = []
    for token, freq in phish_counter.most_common():
        domain_freq = phish_domain_counter.get(token, 0)
        total_freq = freq + (domain_freq * 2)
        if freq < KEYWORD_MIN_FREQUENCY and domain_freq < KEYWORD_DOMAIN_MIN_FREQUENCY:
            continue
        benign_freq = benign_counter.get(token, 0)
        if benign_freq and benign_freq * 4 >= total_freq:
            continue
        if token in NOISY_TOKENS:
            continue
        if token.startswith(("img", "cdn", "api", "app")) and freq < 80:
            continue
        weight = min(0.72 + (math.log(total_freq + 1, 10) * 0.08), 0.92)
        reason = f"大规模钓鱼样本高频词，URL频次 {freq}，域名频{domain_freq}"
        candidates.append((token, round(weight, 3), reason))
        if len(candidates) >= target_extra * 2:
            break

    for combo, freq in phish_combo_counter.most_common():
        if freq < KEYWORD_COMBO_MIN_FREQUENCY:
            continue
        left, _, right = combo.partition('-')
        if not left or not right:
            continue
        benign_penalty = max(benign_counter.get(left, 0), benign_counter.get(right, 0))
        if benign_penalty and benign_penalty * 3 >= freq * 4:
            continue
        weight = min(0.78 + (math.log(freq + 1, 10) * 0.07), 0.94)
        reason = f"大规模钓鱼样本组合词，命中频{freq}"
        candidates.append((combo, round(weight, 3), reason))
        if len(candidates) >= target_extra * 4:
            break

    deduped = []
    seen = set()
    for token, weight, reason in candidates:
        if token in seen:
            continue
        seen.add(token)
        deduped.append((token, weight, reason))
        if len(deduped) >= target_extra:
            break
    return deduped


def chunked(sequence, size):
    for index in range(0, len(sequence), size):
        yield sequence[index:index + size]


def upsert_feature_rows(conn: sqlite3.Connection, rows: list[tuple[str, str, str | None, float, str]]) -> int:
    inserted = 0
    cur = conn.cursor()
    for batch in chunked(rows, 2000):
        cur.executemany(
            """
            INSERT OR IGNORE INTO feature_library (feature_type, feature_value, description, risk_weight, source)
            VALUES (?, ?, ?, ?, ?)
            """,
            batch,
        )
        inserted += int(cur.rowcount or 0)
    conn.commit()
    return inserted


def sync_large_feature_library(
    whitelist_target: int = TARGET_WHITELIST,
    blacklist_url_target: int = TARGET_BLACKLIST_URL,
    blacklist_domain_target: int = TARGET_BLACKLIST_DOMAIN,
    keyword_total_target: int = TARGET_KEYWORD_TOTAL,
) -> dict[str, object]:
    download_if_needed(GAMA_URL, GAMA_PATH)
    download_if_needed(PHISHING_DATABASE_URL, PHISHING_DATASET_PATH)
    download_if_needed(PHISHING_DATABASE_DOMAIN_URL, PHISHING_DOMAIN_PATH)
    download_if_needed(MAJESTIC_MILLION_URL, MAJESTIC_PATH)

    gama_phishing, gama_benign = load_gama()
    phishing_urls = list(dict.fromkeys(load_txt_urls(PHISHING_DATASET_PATH) + gama_phishing))
    phishing_domains = list(dict.fromkeys(load_txt_domains(PHISHING_DOMAIN_PATH) + [base_domain(urlparse(url).hostname or "") for url in phishing_urls]))
    whitelist_domains = load_majestic_domains(whitelist_target)
    benign_urls = [f"https://{domain}/" for domain in whitelist_domains] + gama_benign[:50_000]

    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='keyword'")
        current_keyword_total = int(cur.fetchone()[0])

    keyword_candidates_needed = max(keyword_total_target - current_keyword_total, 0)
    keyword_candidates = build_keyword_candidates(phishing_urls, phishing_domains, benign_urls, keyword_candidates_needed)

    whitelist_rows = [
        (
            "domain",
            domain,
            _serialize_meta(reason="公开主流正常网站白名单（Majestic Million 基线"),
            -0.9,
            "majestic-top-whitelist",
        )
        for domain in whitelist_domains[:whitelist_target]
    ]
    blacklist_url_rows = [
        (
            "blacklist_url",
            url,
            _serialize_meta(reason="Public phishing URL blacklist"),
            1.0,
            "github:phishing-bulk",
        )
        for url in phishing_urls[:blacklist_url_target]
    ]
    blacklist_domain_rows = [
        (
            "blacklist_domain",
            domain,
            _serialize_meta(reason="公开钓鱼数据集域名黑名单"),
            1.0,
            "github:phishing-domain-bulk",
        )
        for domain in phishing_domains[:blacklist_domain_target]
        if domain
    ]
    keyword_rows = [
        (
            "keyword",
            keyword,
            _serialize_meta(reason=reason),
            weight,
            "github:phishing-highfreq-keywords",
        )
        for keyword, weight, reason in keyword_candidates
    ]

    with sqlite3.connect(DB_PATH) as conn:
        inserted_whitelist = upsert_feature_rows(conn, whitelist_rows)
        inserted_blacklist_url = upsert_feature_rows(conn, blacklist_url_rows)
        inserted_blacklist_domain = upsert_feature_rows(conn, blacklist_domain_rows)
        inserted_keywords = upsert_feature_rows(conn, keyword_rows)

        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='keyword'")
        keyword_total = int(cur.fetchone()[0])
        cur.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='domain' AND risk_weight < 0")
        whitelist_total = int(cur.fetchone()[0])
        cur.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='blacklist_url'")
        blacklist_url_total = int(cur.fetchone()[0])
        cur.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='blacklist_domain'")
        blacklist_domain_total = int(cur.fetchone()[0])

    payload = {
        "created_at": datetime.now().isoformat(),
        "sources": {
            "gama": GAMA_URL,
            "phishing_database_urls": PHISHING_DATABASE_URL,
            "phishing_database_domains": PHISHING_DATABASE_DOMAIN_URL,
            "majestic_million": MAJESTIC_MILLION_URL,
        },
        "source_counts": {
            "gama_phishing": len(gama_phishing),
            "gama_benign": len(gama_benign),
            "phishing_urls": len(phishing_urls),
            "phishing_domains": len(phishing_domains),
            "majestic_domains_loaded": len(whitelist_domains),
            "keyword_candidates": len(keyword_candidates),
        },
        "inserted": {
            "whitelist": inserted_whitelist,
            "blacklist_url": inserted_blacklist_url,
            "blacklist_domain": inserted_blacklist_domain,
            "keywords": inserted_keywords,
        },
        "totals": {
            "keywords": keyword_total,
            "whitelist": whitelist_total,
            "blacklist_url": blacklist_url_total,
            "blacklist_domain": blacklist_domain_total,
        },
        "targets": {
            "keywords": keyword_total_target,
            "whitelist": whitelist_target,
            "blacklist_url": blacklist_url_target,
            "blacklist_domain": blacklist_domain_target,
        },
    }
    REPORT_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="批量扩充黑白名单与关键词")
    parser.add_argument("--whitelist-target", type=int, default=TARGET_WHITELIST)
    parser.add_argument("--blacklist-url-target", type=int, default=TARGET_BLACKLIST_URL)
    parser.add_argument("--blacklist-domain-target", type=int, default=TARGET_BLACKLIST_DOMAIN)
    parser.add_argument("--keyword-total-target", type=int, default=TARGET_KEYWORD_TOTAL)
    args = parser.parse_args()
    payload = sync_large_feature_library(
        whitelist_target=max(1000, int(args.whitelist_target)),
        blacklist_url_target=max(5000, int(args.blacklist_url_target)),
        blacklist_domain_target=max(1000, int(args.blacklist_domain_target)),
        keyword_total_target=max(50_000, int(args.keyword_total_target)),
    )
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
