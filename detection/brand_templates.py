"""
品牌模板库模块

本模块实现钓鱼网站常模仿的品牌信息管理，包括
- 品牌模板的增删改
- 品牌Logo自动获取
- 官方URL验证
- 模板版本管理

用于支持视觉相似度检测和品牌冒充识别
"""

import json
import os
import shutil
import sqlite3
import time
from glob import glob
from urllib.parse import urljoin, urlparse

import requests

try:
    from PIL import Image, ImageDraw, ImageFont
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    from playwright.sync_api import sync_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

PLAYWRIGHT_RUNTIME_READY = False
if HAS_PLAYWRIGHT:
    _pw_root = os.path.join(os.path.expanduser('~'), 'AppData', 'Local', 'ms-playwright')
    _pw_patterns = [
        os.path.join(_pw_root, 'chromium-*', 'chrome-win', 'chrome.exe'),
        os.path.join(_pw_root, 'chromium-*', 'chrome-headless-shell-win64', 'chrome-headless-shell.exe'),
    ]
    PLAYWRIGHT_RUNTIME_READY = any(glob(pattern) for pattern in _pw_patterns)

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'phishing.db')
MANIFEST_PATH = os.path.join(BASE_DIR, 'brand_templates.json')
CACHE_DIR = os.path.join(BASE_DIR, 'cache', 'brand_templates')
LOGO_DIR = os.path.join(CACHE_DIR, 'logos')
VERSION_CACHE_DIR = os.path.join(CACHE_DIR, 'versions')
os.makedirs(CACHE_DIR, exist_ok=True)
os.makedirs(LOGO_DIR, exist_ok=True)
os.makedirs(VERSION_CACHE_DIR, exist_ok=True)


class BrandTemplateLibrary:
    def __init__(self, manifest_path=MANIFEST_PATH):
        self.manifest_path = manifest_path
        self._ensure_tables()
        self.templates = self._load_manifest()

    def _ensure_tables(self):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS template_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    brand TEXT NOT NULL,
                    action TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()

    def _load_manifest(self):
        if not os.path.exists(self.manifest_path):
            return []
        try:
            with open(self.manifest_path, 'r', encoding='utf-8-sig') as handle:
                rows = json.load(handle)
        except (json.JSONDecodeError, ValueError, OSError) as e:
            print(f'[WARN] brand_templates manifest parse error: {e}')
            return []
        normalized = []
        for item in rows:
            if not isinstance(item, dict):
                continue
            item['brand'] = str(item.get('brand', '')).strip().lower()
            item['name'] = str(item.get('name', item['brand'])).strip() or item['brand']
            item['official_url'] = str(item.get('official_url', '')).strip()
            item['keywords'] = [str(word).strip() for word in item.get('keywords', []) if str(word).strip()]
            if item.get('logo_path'):
                item['logo_path'] = str(item['logo_path']).strip()
            item['title'] = str(item.get('title', '')).strip()
            item['description'] = str(item.get('description', '')).strip()
            item['last_sync'] = str(item.get('last_sync', '')).strip()
            item['status'] = str(item.get('status', '')).strip()
            item['reason'] = str(item.get('reason', '')).strip()
            item['seed_source'] = str(item.get('seed_source', '')).strip()
            normalized.append(item)
        return normalized

    def save_manifest(self):
        with open(self.manifest_path, 'w', encoding='utf-8') as handle:
            json.dump(self.templates, handle, ensure_ascii=False, indent=2)

    def resolve_brand(self, text):
        haystack = (text or '').lower()
        for item in self.templates:
            for keyword in item.get('keywords', []):
                if keyword.lower() in haystack:
                    return item
        return None

    def list_templates(self):
        rows = []
        for item in self.templates:
            shot_path = self.get_cached_template_path(item['brand'])
            logo_path = self.logo_path(item['brand'])
            if not logo_path:
                custom_logo = str(item.get('logo_path', '')).strip()
                logo_path = custom_logo if custom_logo and os.path.exists(custom_logo) else None
            cache_exists = bool(shot_path and os.path.exists(shot_path))
            logo_exists = bool(logo_path and os.path.exists(logo_path))
            logo_source_label = '自定义图' if item.get('logo_path') else ('远程抓取' if logo_exists else '本地生成')
            rows.append({
                'brand': item['brand'],
                'name': item.get('name', item['brand']),
                'official_url': item['official_url'],
                'keywords': ', '.join(item.get('keywords', [])),
                'cache_path': shot_path,
                'cache_exists': cache_exists,
                'cache_status': 'cached screenshot' if cache_exists else 'pending screenshot',
                'playwright_ready': HAS_PLAYWRIGHT and PLAYWRIGHT_RUNTIME_READY,
                'logo_path': logo_path,
                'logo_exists': logo_exists,
                'logo_source_label': logo_source_label,
                'title': item.get('title', ''),
                'description': item.get('description', ''),
                'last_sync': item.get('last_sync', ''),
                'status': item.get('status', ''),
                'reason': item.get('reason', ''),
                'template_status': self._build_template_status(item, cache_exists, logo_exists),
            })
        return rows

    def get_cached_template_path(self, brand):
        return os.path.join(CACHE_DIR, f'{brand}.png')

    def preview_path(self, brand):
        path = self.get_cached_template_path(brand)
        return path if os.path.exists(path) else None

    def logo_path(self, brand):
        path = os.path.join(LOGO_DIR, f'{brand}.png')
        return path if os.path.exists(path) else None

    def ensure_logo(self, brand, label=None):
        path = os.path.join(LOGO_DIR, f'{brand}.png')
        if os.path.exists(path):
            return path
        item = next((tpl for tpl in self.templates if tpl['brand'] == brand), None)
        custom_logo = (item or {}).get('logo_path')
        if custom_logo and os.path.exists(custom_logo):
            if os.path.abspath(custom_logo) != os.path.abspath(path):
                shutil.copyfile(custom_logo, path)
            return path
        remote_logo = self.fetch_remote_logo(brand)
        if remote_logo and os.path.exists(remote_logo):
            return remote_logo
        if not HAS_PIL:
            return None
        label = (label or brand or '?').strip()
        badge = ''.join(ch for ch in label.upper() if ch.isalnum())[:2] or 'PK'
        image = Image.new('RGBA', (160, 160), (9, 26, 47, 255))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((8, 8, 152, 152), radius=34, fill=(21, 68, 117, 255), outline=(83, 224, 255, 255), width=4)
        try:
            font = ImageFont.truetype('arial.ttf', 64)
        except ImportError:
            font = ImageFont.load_default()
        bbox = draw.textbbox((0, 0), badge, font=font)
        text_w = bbox[2] - bbox[0]
        text_h = bbox[3] - bbox[1]
        draw.text(((160 - text_w) / 2, (160 - text_h) / 2 - 4), badge, font=font, fill=(233, 248, 255, 255))
        image.save(path)
        return path

    def fetch_remote_logo(self, brand):
        item = next((tpl for tpl in self.templates if tpl['brand'] == brand), None)
        if not item:
            return None
        target = os.path.join(LOGO_DIR, f'{brand}.png')
        official_url = (item.get('official_url') or '').strip()
        if not official_url:
            return None
        parsed = urlparse(official_url)
        root = f'{parsed.scheme}://{parsed.netloc}'
        candidates = [
            urljoin(root, '/favicon.ico'),
            urljoin(root, '/apple-touch-icon.png'),
            f'https://www.google.com/s2/favicons?domain={parsed.netloc}&sz=128',
        ]
        headers = {'User-Agent': 'Mozilla/5.0 PhishingDetector/1.0'}
        for candidate in candidates:
            try:
                response = requests.get(candidate, headers=headers, timeout=8)
                response.raise_for_status()
                if not response.content:
                    continue
                with open(target, 'wb') as handle:
                    handle.write(response.content)
                return target
            except requests.RequestException:
                continue
        return None

    def _generate_placeholder_screenshot(self, item, cache_path):
        if not HAS_PIL:
            return
        try:
            from PIL import Image, ImageDraw, ImageFont
            W, H = 1440, 900
            img = Image.new('RGB', (W, H), (12, 24, 42))
            draw = ImageDraw.Draw(img)
            draw.rectangle([(0, 0), (W, 56)], fill=(8, 18, 34))
            name = item.get('name', item['brand'])
            url = item.get('official_url', '')
            keywords = item.get('keywords', [])
            try:
                ft_title = ImageFont.truetype('msyh.ttc', 22)
                ft_url = ImageFont.truetype('arial.ttf', 13)
                ft_big = ImageFont.truetype('arial.ttf', 52)
                ft_tag = ImageFont.truetype('arial.ttf', 11)
                ft_hint = ImageFont.truetype('msyh.ttc', 12)
            except Exception:
                dft = ImageFont.load_default()
                ft_title = ft_url = ft_big = ft_tag = ft_hint = dft
            draw.text((24, 16), name, fill=(232, 244, 255), font=ft_title)
            display_url = url[:55] + ('...' if len(url) > 55 else '')
            draw.text((W - 320, 20), display_url, fill=(100, 160, 200), font=ft_url)
            draw.line([(0, 56), (W, 56)], fill=(30, 60, 100), width=1)
            badge_text = ''.join(c for c in name.upper() if ord(c) < 128 and c.isalnum())[:4] or item['brand'].upper()[:3]
            bbox = draw.textbbox((0, 0), badge_text, font=ft_big)
            tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
            card_w, card_h = max(tw + 80, 240), max(th + 70, 150)
            cx, cy = W // 2 - card_w // 2, H // 2 - 50 - card_h // 2
            for i in range(3):
                r = 22 - i * 2
                color = (20 + i*8, 70 + i*20, 130 + i*25)
                off = i * 3
                draw.rounded_rectangle([(cx-off, cy-off), (cx+card_w+off, cy+card_h+off)], radius=r, outline=color, width=1)
            draw.rounded_rectangle([(cx, cy), (cx+card_w, cy+card_h)], radius=20, fill=(14, 32, 58), outline=(50, 130, 200), width=2)
            draw.text((cx+(card_w-tw)//2, cy+30), badge_text, fill=(83, 224, 255), font=ft_big)
            sub_y = cy + card_h + 14
            draw.text((W//2-180, sub_y), f'Official: {url[:60]}', fill=(110, 170, 210), font=ft_hint)
            kw_str = ' | '.join(keywords[:6]) if keywords else ''
            if kw_str:
                draw.text((W//2-140, sub_y+26), f'Keywords: {kw_str[:65]}', fill=(90, 145, 185), font=ft_hint)
            tag_y = H - 85
            tags = [('PHISHING DETECTOR', (40, 180, 255)), ('TEMPLATE PREVIEW', (80, 220, 160)), ('BRAND REFERENCE', (255, 160, 80))]
            tx = 24
            for tag, clr in tags:
                tb = draw.textbbox((0, 0), tag, font=ft_tag)
                twt = tb[2] - tb[0]
                bg = (clr[0]//7, clr[1]//7, clr[2]//7)
                draw.rounded_rectangle([(tx, tag_y), (tx+twt+18, tag_y+28)], radius=6, fill=bg, outline=(*clr,), width=1)
                draw.text((tx+9, tag_y+6), tag, fill=clr, font=ft_tag)
                tx += twt + 24
            draw.text((24, H-44), f'Brand: {name} | Code: {item["brand"]} | Template Screenshot Preview', fill=(70, 115, 155), font=ft_hint)
            draw.line([(0, H-2), (W, H-2)], fill=(30, 60, 100), width=1)
            img.save(cache_path, quality=93)
        except Exception:
            pass

    def ensure_template(self, brand):
        item = next((tpl for tpl in self.templates if tpl['brand'] == brand), None)
        if not item:
            raise ValueError(f'unknown brand: {brand}')
        cache_path = self.get_cached_template_path(brand)
        if os.path.exists(cache_path) and (time.time() - os.path.getmtime(cache_path)) < 86400:
            return cache_path
        if not HAS_PLAYWRIGHT:
            if not os.path.exists(cache_path):
                self._generate_placeholder_screenshot(item, cache_path)
            return cache_path if os.path.exists(cache_path) else None
        try:
            with sync_playwright() as p:
                ctx = p.chromium.launch_persistent_context(
                    '',
                    channel='msedge',
                    headless=True,
                    viewport={'width': 1440, 'height': 900},
                    accept_downloads=False,
                    ignore_default_args=['--enable-automation'],
                )
                page = ctx.new_page()
                page.goto(item['official_url'], wait_until='domcontentloaded', timeout=25000)
                time.sleep(2)
                page.screenshot(path=cache_path, full_page=False)
                ctx.close()
        except Exception:
            if not os.path.exists(cache_path):
                self._generate_placeholder_screenshot(item, cache_path)
        version_copy = self._archive_version_image(item['brand'], cache_path)
        self._record_version(item['brand'], 'cache_refresh', {'cache_path': cache_path, 'version_cache_path': version_copy, 'name': item.get('name', brand), 'official_url': item.get('official_url', ''), 'keywords': item.get('keywords', [])})
        return cache_path

    def refresh_all(self, progress_callback=None):
        refreshed = []
        total = len(self.templates)
        if total <= 0:
            return refreshed

        timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
        touched = False
        for index, item in enumerate(self.templates, start=1):
            brand = item.get('brand', '')
            try:
                logo_path = self.ensure_logo(brand, item.get('name', brand))
                cache_path = self.ensure_template(brand)
                item['last_sync'] = timestamp
                item['status'] = 'ok'
                item['reason'] = ''
                if logo_path and not item.get('logo_path'):
                    item['logo_path'] = logo_path
                row = {'brand': brand, 'path': cache_path, 'logo_path': logo_path, 'status': 'ok'}
            except Exception as exc:
                item['last_sync'] = timestamp
                item['status'] = 'error'
                item['reason'] = str(exc)[:200]
                row = {'brand': brand, 'error': str(exc)[:200], 'status': 'error'}
            refreshed.append(row)
            touched = True
            if callable(progress_callback):
                try:
                    progress_callback(index, total, row)
                except TypeError:
                    progress_callback(index, total)

        if touched:
            self.save_manifest()
        return refreshed

    def add_template(self, brand, name, official_url, keywords, logo_source=None):
        brand = str(brand).strip().lower()
        if not brand:
            raise ValueError('品牌标识不能为空')
        if any(item['brand'] == brand for item in self.templates):
            raise ValueError('该品牌已经存')
        item = {
            'brand': brand,
            'name': str(name).strip() or brand,
            'official_url': str(official_url).strip(),
            'keywords': [kw.strip() for kw in keywords if kw.strip()],
        }
        self.templates.append(item)
        self.templates.sort(key=lambda row: row['brand'])
        if logo_source:
            item['logo_path'] = self.set_logo(brand, logo_source)
        self.save_manifest()
        self.ensure_logo(brand, item['name'])
        self._record_version(brand, 'create', item)
        return item

    def update_template(self, brand, name, official_url, keywords, logo_source=None):
        brand = str(brand).strip().lower()
        for item in self.templates:
            if item['brand'] == brand:
                item['name'] = str(name).strip() or brand
                item['official_url'] = str(official_url).strip()
                item['keywords'] = [kw.strip() for kw in keywords if kw.strip()]
                if logo_source:
                    item['logo_path'] = self.set_logo(brand, logo_source)
                self.save_manifest()
                self.ensure_logo(brand, item['name'])
                self._record_version(brand, 'update', item)
                return item
        raise ValueError('未找到要更新的品牌模')

    def set_logo(self, brand, source_path):
        source_path = str(source_path or '').strip()
        if not source_path or not os.path.exists(source_path):
            raise ValueError('Logo 文件不存')
        target = os.path.join(LOGO_DIR, f'{brand}.png')
        shutil.copyfile(source_path, target)
        for item in self.templates:
            if item['brand'] == brand:
                item['logo_path'] = target
                break
        self.save_manifest()
        return target

    def upsert_template(self, brand, name, official_url, keywords, logo_source=None):
        brand = str(brand).strip().lower()
        existing = next((item for item in self.templates if item['brand'] == brand), None)
        if existing:
            return self.update_template(brand, name, official_url, keywords, logo_source=logo_source)
        return self.add_template(brand, name, official_url, keywords, logo_source=logo_source)

    def bulk_seed_from_rows(self, rows, limit=5000):
        inserted = 0
        for row in rows[: max(0, int(limit))]:
            brand = str(row.get('brand', '')).strip().lower()
            if not brand:
                continue
            name = str(row.get('name', brand)).strip() or brand
            official_url = str(row.get('official_url', '')).strip()
            keywords = row.get('keywords', []) or [name, brand]
            if any(item['brand'] == brand for item in self.templates):
                continue
            self.templates.append({
                'brand': brand,
                'name': name,
                'official_url': official_url,
                'keywords': [str(word).strip() for word in keywords if str(word).strip()],
                'seed_source': str(row.get('seed_source', '')).strip(),
                'status': 'seeded',
            })
            inserted += 1
        if inserted:
            self.templates.sort(key=lambda row: row['brand'])
            self.save_manifest()
        return inserted

    def update_asset_metadata(self, brand, payload):
        brand = str(brand).strip().lower()
        for item in self.templates:
            if item['brand'] != brand:
                continue
            item['title'] = str(payload.get('title', item.get('title', ''))).strip()
            item['description'] = str(payload.get('description', item.get('description', ''))).strip()
            item['last_sync'] = str(payload.get('fetched_at', item.get('last_sync', ''))).strip()
            item['status'] = str(payload.get('status', item.get('status', ''))).strip()
            item['reason'] = str(payload.get('reason', item.get('reason', ''))).strip()
            logo_path = str(payload.get('logo_path', '')).strip()
            if logo_path:
                item['logo_path'] = logo_path
            self.save_manifest()
            return item
        raise ValueError('未找到要更新的品牌模')

    def delete_template(self, brand):
        brand = str(brand).strip().lower()
        matched = next((item for item in self.templates if item['brand'] == brand), None)
        if not matched:
            raise ValueError('未找到要删除的品牌模')
        self.templates = [item for item in self.templates if item['brand'] != brand]
        self.save_manifest()
        self._record_version(brand, 'delete', matched)
        return True

    def version_history(self, brand=None, limit=50):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            if brand:
                cursor.execute(
                    'SELECT id, brand, action, payload_json, created_at FROM template_versions WHERE brand=? ORDER BY id DESC LIMIT ?',
                    (brand, limit),
                )
            else:
                cursor.execute(
                    'SELECT id, brand, action, payload_json, created_at FROM template_versions ORDER BY id DESC LIMIT ?',
                    (limit,),
                )
            return cursor.fetchall()

    def restore_version(self, version_id):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT brand, payload_json FROM template_versions WHERE id=?', (version_id,))
            row = cursor.fetchone()
        if not row:
            raise ValueError('未找到指定版')
        brand, payload_json = row
        payload = json.loads(payload_json)
        current = next((item for item in self.templates if item['brand'] == brand), None)
        if not current:
            raise ValueError('当前模板库中不存在该品牌，无法回')
        current['name'] = payload.get('name', current.get('name', brand))
        current['official_url'] = payload.get('official_url', current.get('official_url', ''))
        current['keywords'] = payload.get('keywords', current.get('keywords', []))
        self.save_manifest()
        version_cache = payload.get('version_cache_path')
        if version_cache and os.path.exists(version_cache):
            shutil.copyfile(version_cache, self.get_cached_template_path(brand))
        self._record_version(brand, 'rollback', {'restored_from': version_id, 'name': current['name'], 'official_url': current['official_url'], 'keywords': current['keywords'], 'cache_path': self.preview_path(brand)})
        return current

    def _archive_version_image(self, brand, cache_path):
        if not cache_path or not os.path.exists(cache_path):
            return None
        timestamp = time.strftime('%Y%m%d-%H%M%S')
        target = os.path.join(VERSION_CACHE_DIR, f'{brand}-{timestamp}.png')
        try:
            shutil.copyfile(cache_path, target)
            return target
        except (OSError, IOError, ValueError):
            return None


    def refresh_brand(self, brand):
        cache_path = self.get_cached_template_path(brand)
        if os.path.exists(cache_path):
            try:
                os.remove(cache_path)
            except (OSError, IOError, PermissionError):
                pass
        return self.ensure_template(brand)

    def generate_diff_heatmap(self, brand):
        current_path = self.preview_path(brand)
        current_copy = None
        if current_path and os.path.exists(current_path):
            current_copy = os.path.join(VERSION_CACHE_DIR, f'{brand}-baseline-{time.strftime("%Y%m%d-%H%M%S")}.png')
            try:
                shutil.copyfile(current_path, current_copy)
            except (OSError, IOError, PermissionError):
                current_copy = current_path
        fresh_path = self.refresh_brand(brand)
        if not (current_copy and fresh_path and HAS_PIL):
            return None
        try:
            from PIL import Image, ImageChops, ImageOps
            left = Image.open(current_copy).convert('RGB').resize((960, 600))
            right = Image.open(fresh_path).convert('RGB').resize((960, 600))
            diff = ImageChops.difference(left, right).convert('L')
            heat = ImageOps.colorize(diff, black='#04111f', white='#ff6b5a')
            overlay = Image.blend(right, heat.convert('RGB'), 0.45)
            out_path = os.path.join(VERSION_CACHE_DIR, f'{brand}-diff-{time.strftime("%Y%m%d-%H%M%S")}.png')
            overlay.save(out_path)
            self._record_version(brand, 'diff_heatmap', {'heatmap_path': out_path, 'current_path': current_copy, 'fresh_path': fresh_path})
            return out_path
        except (OSError, IOError, ValueError):
            return None

    def _record_version(self, brand, action, payload):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                'INSERT INTO template_versions (brand, action, payload_json) VALUES (?, ?, ?)',
                (brand, action, json.dumps(payload, ensure_ascii=False)),
            )
            conn.commit()

    def _build_template_status(self, item, cache_exists, logo_exists):
        parts = []
        parts.append('Logo已就' if logo_exists else '缺少Logo')
        parts.append('截图已缓存' if cache_exists else '截图待抓取')
        if HAS_PLAYWRIGHT and PLAYWRIGHT_RUNTIME_READY:
            parts.append('Playwright可用')
        elif HAS_PLAYWRIGHT:
            parts.append('Playwright已安装，待装浏览')
        else:
            parts.append('Playwright未安')
        if item.get('official_url'):
            parts.append('官方地址可用')
        if item.get('title'):
            parts.append('标题已抓')
        if item.get('last_sync'):
            parts.append(f'最近同{item["last_sync"]}')
        if item.get('status') and item.get('status') not in ('ok', 'seeded'):
            parts.append(f'状{item["status"]}')
        return ' | '.join(parts)
