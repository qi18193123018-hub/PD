import sqlite3
import csv
import io
import json
import os
import re
import time
import warnings
import zipfile
from datetime import datetime
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from bs4 import XMLParsedAsHTMLWarning

from brand_templates import BrandTemplateLibrary

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
OUTPUT_DIR = os.path.join(BASE_DIR, 'cache', 'brand_crawler')
os.makedirs(OUTPUT_DIR, exist_ok=True)
STATE_PATH = os.path.join(OUTPUT_DIR, 'crawler-state.json')
warnings.filterwarnings('ignore', category=XMLParsedAsHTMLWarning)

TOP_DOMAIN_SOURCES = (
    ('tranco', 'https://tranco-list.eu/top-1m.csv.zip'),
    ('umbrella', 'https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip'),
    ('majestic', 'https://downloads.majestic.com/majestic_million.csv'),
)


class BrandAssetCrawler:
    """品牌资产爬虫模块

    自动爬取品牌资产和Logo图片
    支持增量更新和本地缓
    """

    def __init__(self, interval_seconds=86400, min_seed_count=5000, crawl_batch_size=180):
        self.interval_seconds = max(3600, int(interval_seconds))
        self.min_seed_count = max(100, int(min_seed_count))
        self.crawl_batch_size = max(20, int(crawl_batch_size))
        self.template_library = BrandTemplateLibrary()
        self._running = False
        self._session = requests.Session()
        self._session.headers.update({'User-Agent': 'Mozilla/5.0 PhishingDetector BrandCrawler/2.0'})
        self._cursor = self._load_cursor()

    def __enter__(self):
        """上下文管理器入口"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """上下文管理器出口，确保资源释放"""
        self.close()
        return False

    def close(self):
        """关闭爬虫，释放所有资源"""
        self._running = False
        if hasattr(self, '_session') and self._session is not None:
            try:
                self._session.close()
            except Exception:
                pass
            self._session = None
        if hasattr(self, 'template_library') and self.template_library is not None:
            close_method = getattr(self.template_library, 'close', None)
            if callable(close_method):
                try:
                    close_method()
                except Exception:
                    pass

    def ensure_seed_templates(self, limit=None):
        target = max(100, int(limit or self.min_seed_count))
        current = len(self.template_library.templates)
        if current >= target:
            return 0
        rows = self._fetch_top_domain_rows(target)
        inserted = self.template_library.bulk_seed_from_rows(rows, limit=target)
        self.template_library = BrandTemplateLibrary()
        return inserted

    def crawl_once(self):
        seeded = self.ensure_seed_templates(self.min_seed_count)
        records = []
        failures = []
        crawl_targets = self._slice_targets()
        for item in crawl_targets:
            official_url = (item.get('official_url') or '').strip()
            if not official_url:
                continue
            try:
                payload = self._fetch_brand_payload(item)
                if payload:
                    self.template_library.update_asset_metadata(item['brand'], payload)
                    records.append(payload)
            except Exception as exc:
                failure = {
                    'brand': item.get('brand', ''),
                    'name': item.get('name', item.get('brand', '')),
                    'official_url': official_url,
                    'title': '',
                    'description': '',
                    'logo_path': item.get('logo_path') or self.template_library.logo_path(item.get('brand', '')),
                    'fetched_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'status': 'failed',
                    'reason': str(exc)[:180],
                }
                failures.append(failure)
                self.template_library.update_asset_metadata(item['brand'], failure)
        rows = records + failures
        report = {
            'generated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'seeded_count': seeded,
            'batch_count': len(crawl_targets),
            'success_count': len(records),
            'failure_count': len(failures),
            'rows': rows,
        }
        report_path = os.path.join(OUTPUT_DIR, f'brand-assets-{datetime.now().strftime("%Y%m%d-%H%M%S")}.json')
        with open(report_path, 'w', encoding='utf-8') as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
        return report_path, rows

    def _slice_targets(self):
        templates = self.template_library.templates[: self.min_seed_count]
        if not templates:
            return []
        start = self._cursor % len(templates)
        batch = []
        for step in range(min(self.crawl_batch_size, len(templates))):
            batch.append(templates[(start + step) % len(templates)])
        self._cursor = (start + len(batch)) % len(templates)
        self._save_cursor(self._cursor)
        return batch

    def _load_cursor(self):
        try:
            with open(STATE_PATH, 'r', encoding='utf-8') as handle:
                payload = json.load(handle)
                return int(payload.get('cursor', 0))
        except (sqlite3.Error, OSError):
            return 0

    def _save_cursor(self, cursor):
        try:
            with open(STATE_PATH, 'w', encoding='utf-8') as handle:
                json.dump({'cursor': int(cursor), 'updated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')}, handle, ensure_ascii=False, indent=2)
        except (sqlite3.Error, OSError):
            pass

    def run_forever(self):
        self._running = True
        while self._running:
            try:
                self.crawl_once()
            except Exception as exc:
                error_path = os.path.join(OUTPUT_DIR, 'crawler-errors.log')
                with open(error_path, 'a', encoding='utf-8') as handle:
                    handle.write(f'[{datetime.now():%Y-%m-%d %H:%M:%S}] {exc}\\n')
            slept = 0
            while self._running and slept < self.interval_seconds:
                time.sleep(min(60, self.interval_seconds - slept))
                slept += 60

    def stop(self):
        self._running = False

    def _fetch_brand_payload(self, item):
        response = self._session.get(item['official_url'], timeout=18)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, 'html.parser')
        title = (soup.title.string or '').strip() if soup.title and soup.title.string else ''
        description = ''
        meta = soup.find('meta', attrs={'name': 'description'}) or soup.find('meta', attrs={'property': 'og:description'})
        if meta:
            description = (meta.get('content') or '').strip()
        logo_path = self.template_library.fetch_remote_logo(item['brand']) or self.template_library.ensure_logo(item['brand'], item.get('name'))
        return {
            'brand': item['brand'],
            'name': item.get('name', item['brand']),
            'official_url': item['official_url'],
            'title': title,
            'description': description,
            'logo_path': logo_path,
            'fetched_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'status': 'ok',
            'reason': '',
        }

    def _fetch_top_domain_rows(self, limit):
        collected = []
        seen = set()
        for source_name, source_url in TOP_DOMAIN_SOURCES:
            try:
                for domain in self._stream_domains_from_source(source_name, source_url):
                    normalized = self._normalize_domain(domain)
                    if not normalized or normalized in seen:
                        continue
                    seen.add(normalized)
                    row = self._domain_to_template(normalized, source_name)
                    if not row:
                        continue
                    collected.append(row)
                    if len(collected) >= limit:
                        return collected
            except Exception as exc:
                error_path = os.path.join(OUTPUT_DIR, 'crawler-errors.log')
                with open(error_path, 'a', encoding='utf-8') as handle:
                    handle.write(f'[{datetime.now():%Y-%m-%d %H:%M:%S}] seed:{source_name} {exc}\\n')
        return collected

    def _stream_domains_from_source(self, source_name, source_url):
        response = self._session.get(source_url, timeout=30)
        response.raise_for_status()
        if source_url.endswith('.zip'):
            with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
                first_name = next((name for name in zf.namelist() if name.lower().endswith('.csv')), zf.namelist()[0])
                with zf.open(first_name) as handle:
                    text = io.TextIOWrapper(handle, encoding='utf-8', errors='replace')
                    yield from self._parse_csv_domains(text, source_name)
        else:
            text = io.StringIO(response.text)
            yield from self._parse_csv_domains(text, source_name)

    def _parse_csv_domains(self, handle, source_name):
        reader = csv.reader(handle)
        for row in reader:
            if not row:
                continue
            values = [str(cell).strip() for cell in row if str(cell).strip()]
            if not values:
                continue
            domain = ''
            if source_name == 'majestic' and len(values) > 2:
                domain = values[2]
            elif len(values) > 1 and '.' in values[1]:
                domain = values[1]
            elif '.' in values[0]:
                domain = values[0]
            if domain and domain.lower() != 'domain':
                yield domain

    def _normalize_domain(self, domain):
        domain = str(domain or '').strip().lower()
        domain = re.sub(r'^https?://', '', domain)
        domain = domain.split('/', 1)[0].strip('.')
        if not domain or '.' not in domain:
            return ''
        return domain

    def _domain_to_template(self, domain, source_name):
        host = urlparse(f'https://{domain}').netloc or domain
        parts = [part for part in host.split('.') if part]
        if len(parts) < 2:
            return None
        brand_key = re.sub(r'[^a-z0-9]+', '-', parts[-2].lower()).strip('-') or parts[-2].lower()
        name = parts[-2].replace('-', ' ').replace('_', ' ').title()
        keywords = [parts[-2], name, host]
        return {
            'brand': brand_key,
            'name': name,
            'official_url': f'https://{host}/',
            'keywords': keywords,
            'seed_source': source_name,
        }


if __name__ == '__main__':
    crawler = BrandAssetCrawler(interval_seconds=86400, min_seed_count=5000, crawl_batch_size=180)
    report, rows = crawler.crawl_once()
    print(f'完成: {len(rows)}-> {report}')
