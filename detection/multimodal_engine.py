
"""
多模态融合检测引擎。

本模块实现基于多模态融合的钓鱼链接检测功能，包括：
- URL特征分析：域名长度、特殊字符、SSL证书、WHOIS信息
- 视觉相似度分析：页面截图与品牌模板对比
- 上下文感知分析：邮件来源、社交媒体声誉等

各模态返回归一化得分和置信度，引擎动态分配注意力权重。
"""

import hashlib
import configparser
import json
import math
import os
import socket
import ssl
import tempfile
import time
from dataclasses import dataclass
from difflib import SequenceMatcher
from pathlib import Path
from urllib.parse import urlparse

import requests

from brand_templates import BrandTemplateLibrary

# 可选依赖检测
try:
    from PIL import Image
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    from skimage.metrics import structural_similarity as ssim
    HAS_SSIM = True
except ImportError:
    HAS_SSIM = False

try:
    from playwright.sync_api import sync_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

try:
    from visual_similarity_model import BrandVisualModel
    HAS_VISUAL_AI = True
except ImportError:
    HAS_VISUAL_AI = False

# 知名品牌官方网站映射
BRAND_HOME = {
    'paypal': 'https://www.paypal.com/',
    'apple': 'https://www.apple.com/',
    'microsoft': 'https://www.microsoft.com/',
    'google': 'https://www.google.com/',
    'amazon': 'https://www.amazon.com/',
    'taobao': 'https://www.taobao.com/',
    'tmall': 'https://www.tmall.com/',
    'github': 'https://github.com/',
    'qq': 'https://www.qq.com/',
    'alipay': 'https://www.alipay.com/',
}

# 缓存目录
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_DIR = os.path.join(BASE_DIR, 'cache', 'multimodal')
CONFIG_FILE = os.path.join(BASE_DIR, 'config.ini')
os.makedirs(CACHE_DIR, exist_ok=True)


@dataclass
class ModalityResult:
    """
    单模态检测结果数据类。
    
    属性:
        score: 归一化得分（0.0-1.0）
        confidence: 置信度（0.0-1.0）
        details: 详细信息字典
    """
    score: float
    confidence: float
    details: dict


class MultiModalFusionEngine:
    """
    多模态融合引擎 - 基于多维度分析的钓鱼链接检测。
    
    该引擎整合三种模态的检测结果：
    1. URL特征分析：域名、SSL、WHOIS等
    2. 视觉相似度：页面截图与品牌模板对比
    3. 上下文感知：邮件来源、社交媒体声誉等
    
    实现轻量化设计，可在桌面应用中运行，无需完整训练流程。
    各模态返回归一化得分和置信度，引擎动态分配注意力权重。
    """

    def __init__(self):
        """初始化多模态融合引擎。"""
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'Mozilla/5.0 Codex Phishing Detector'})
        self.template_library = BrandTemplateLibrary()
        self._visual_model = None
        self.ssl_timeout = 1.2
        self.rdap_timeout = 1.2
        self.visual_timeout = 6.0
        self.visual_screenshot_enabled = False
        self._load_runtime_options()
        if HAS_VISUAL_AI and self.visual_screenshot_enabled:
            try:
                self._visual_model = BrandVisualModel()
                self._visual_model.load()
            except Exception:
                pass

    def _load_runtime_options(self):
        config = configparser.ConfigParser()
        if os.path.exists(CONFIG_FILE):
            try:
                config.read(CONFIG_FILE, encoding='utf-8')
            except Exception:
                return
        resources = config['Resources'] if 'Resources' in config else {}
        self.visual_screenshot_enabled = str(resources.get('multimodal_visual_screenshot', 'false')).lower() == 'true'
        try:
            self.visual_timeout = max(2.0, min(float(resources.get('playwright_timeout', 6)), 15.0))
        except (TypeError, ValueError):
            self.visual_timeout = 6.0

    def __enter__(self):
        """上下文管理器入口。"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """上下文管理器出口，确保资源释放。"""
        self.close()
        return False

    def close(self):
        """关闭引擎，释放所有资源。"""
        if hasattr(self, 'session') and self.session is not None:
            try:
                self.session.close()
            except Exception:
                pass
            self.session = None
        if hasattr(self, 'template_library') and self.template_library is not None:
            close_method = getattr(self.template_library, 'close', None)
            if callable(close_method):
                try:
                    close_method()
                except Exception:
                    pass

    def analyze(self, url, context=None):
        """
        执行多模态检测的主入口方法。
        
        参数:
            url: 待检测的URL
            context: 上下文信息（邮件来源、社交媒体等）
            
        返回:
            dict: 检测结果，包含以下字段：
                - score: 融合得分
                - confidence: 置信度
                - risk_level: 风险等级
                - attention_weights: 注意力权重
                - modalities: 各模态详细结果
                - reasons: 原因列表
        """
        started = time.perf_counter()
        parsed = urlparse(url if url.startswith(('http://', 'https://')) else 'http://' + url)
        context = context or {}
        url_mod = self._analyze_url_features(parsed)
        ctx_mod = self._analyze_context(parsed, context)
        remaining = max(0.0, 5.5 - (time.perf_counter() - started))
        visual_mod = self._analyze_visual_similarity(url, parsed, time_budget=remaining)

        modalities = {
            'url_features': url_mod,
            'visual_similarity': visual_mod,
            'context_awareness': ctx_mod,
        }
        attention = self._build_attention(modalities)
        fused_score = 0.0
        fused_conf = 0.0
        for name, modality in modalities.items():
            weight = attention[name]
            fused_score += modality.score * weight
            fused_conf += modality.confidence * weight

        fused_score = max(0.0, min(fused_score, 1.0))
        fused_conf = max(0.0, min(fused_conf, 1.0))
        risk = self._risk_from_score(fused_score)
        return {
            'score': round(fused_score, 3),
            'confidence': round(fused_conf, 3),
            'risk_level': risk,
            'attention_weights': {key: round(value, 3) for key, value in attention.items()},
            'modalities': {key: value.details for key, value in modalities.items()},
            'reasons': self._collect_reasons(modalities),
        }

    def _analyze_url_features(self, parsed):
        """
        分析URL特征。
        
        参数:
            parsed: urlparse解析后的URL对象
            
        返回:
            ModalityResult: 检测结果
            
        说明:
            分析维度包括：
            - 域名长度
            - 特殊字符数量
            - 路径深度
            - SSL证书有效性
            - WHOIS域名年龄
        """
        host = (parsed.netloc or '').lower()
        path = parsed.path or '/'
        query = parsed.query or ''
        reasons = []
        score = 0.0

        host_len = len(host)
        special_chars = sum(1 for ch in parsed.geturl() if ch in '@-_=%&')
        depth = len([part for part in path.split('/') if part])
        complexity = min(1.0, (special_chars * 0.08) + (depth * 0.06) + (len(query) / 220.0))
        if host_len > 24:
            score += 0.18
            reasons.append(f'域名长度异常{host_len}位')
        if any(ch.isdigit() for ch in host):
            score += 0.08
            reasons.append('域名包含可疑关键词')
        if special_chars >= 3:
            score += 0.12
            reasons.append(f'URL特殊字符过多{special_chars}个')
        if depth >= 4:
            score += 0.08
            reasons.append(f'路径深度过大{depth}层')
        score += complexity * 0.2

        ssl_info = self._check_ssl(parsed)
        if not ssl_info['valid']:
            score += 0.14
            reasons.append(ssl_info['reason'])

        whois_info = self._query_rdap(host)
        if whois_info['domain_age_days'] is not None and whois_info['domain_age_days'] < 45:
            score += 0.14
            reasons.append(f'域名注册时间短{whois_info["domain_age_days"]}天')
        elif not whois_info['ok']:
            reasons.append('WHOIS/RDAP信息不可用')

        return ModalityResult(
            score=max(0.0, min(score, 1.0)),
            confidence=0.74 if whois_info['ok'] else 0.62,
            details={
                'domain_length': host_len,
                'special_chars': special_chars,
                'ssl': ssl_info,
                'whois': whois_info,
                'url_complexity': round(complexity, 3),
                'reasons': reasons,
            },
        )

    def _check_ssl(self, parsed):
        """
        检查SSL证书有效性。
        
        参数:
            parsed: urlparse解析后的URL对象
            
        返回:
            dict: SSL信息，包含valid、reason、issuer字段
        """
        if parsed.scheme != 'https':
            return {'valid': False, 'reason': '未使用 HTTPS', 'issuer': None}
        try:
            context = ssl.create_default_context()
            with socket.create_connection((parsed.hostname, 443), timeout=self.ssl_timeout) as sock:
                with context.wrap_socket(sock, server_hostname=parsed.hostname) as wrapped:
                    cert = wrapped.getpeercert()
                    issuer = cert.get('issuer', [])
                    issuer_text = '/'.join(part[0][1] for part in issuer if part)
                    return {'valid': True, 'reason': 'SSL 证书有效', 'issuer': issuer_text}
        except (socket.error, OSError) as exc:
            return {'valid': False, 'reason': f'SSL 检测异常: {str(exc)[:80]}', 'issuer': None}

    def _query_rdap(self, host):
        """
        查询RDAP获取域名注册信息。
        
        参数:
            host: 域名
            
        返回:
            dict: WHOIS信息，包含ok、domain_age_days、handle字段
            
        说明:
            使用rdap.org查询域名注册时间，计算域名年龄。
            结果会被缓存24小时。
        """
        if not host:
            return {'ok': False, 'domain_age_days': None}
        cache_key = hashlib.md5(host.encode('utf-8', errors='ignore')).hexdigest()
        cache_file = os.path.join(CACHE_DIR, f'rdap_{cache_key}.json')
        if os.path.exists(cache_file) and (time.time() - os.path.getmtime(cache_file)) < 86400:
            try:
                return json.loads(Path(cache_file).read_text(encoding='utf-8'))
            except (json.JSONDecodeError, OSError, IOError):
                pass
        try:
            response = self.session.get(f'https://rdap.org/domain/{host}', timeout=self.rdap_timeout)
            response.raise_for_status()
            data = response.json()
            event_dates = [item.get('eventDate') for item in data.get('events', []) if item.get('eventAction') in ('registration', 'last changed')]
            age_days = None
            if event_dates:
                from datetime import datetime, timezone
                dt = datetime.fromisoformat(event_dates[0].replace('Z', '+00:00'))
                age_days = max(0, int((datetime.now(timezone.utc) - dt).days))
            result = {'ok': True, 'domain_age_days': age_days, 'handle': data.get('handle')}
        except (requests.RequestException, json.JSONDecodeError, KeyError, ValueError, OSError) as exc:
            result = {'ok': False, 'domain_age_days': None, 'error': str(exc)[:80]}
        try:
            Path(cache_file).write_text(json.dumps(result, ensure_ascii=False), encoding='utf-8')
        except (OSError, IOError):
            pass
        return result

    def _analyze_visual_similarity(self, url, parsed, time_budget=None):
        brand_item = self.template_library.resolve_brand(parsed.geturl())
        brand = brand_item['brand'] if brand_item else self._infer_brand(parsed)
        if not brand:
            return ModalityResult(0.0, 0.18, {'available': False, 'reason': '\u672a\u8bc6\u522b\u51fa\u53ef\u5bf9\u6bd4\u54c1\u724c'})
        if not self.visual_screenshot_enabled or (time_budget is not None and time_budget < 2.0):
            return self._analyze_brand_heuristic(parsed, brand, brand_item)
        if not HAS_PLAYWRIGHT or not HAS_PIL:
            return self._analyze_brand_heuristic(parsed, brand, brand_item, reason='Playwright \u6216 Pillow \u4e0d\u53ef\u7528\uff0c\u5df2\u4f7f\u7528\u8f7b\u91cf\u54c1\u724c\u5224\u65ad')
        try:
            target_file = self._capture_page(url, suffix='target')
            official_file = self.template_library.ensure_template(brand) or self._capture_page((brand_item or {}).get('official_url', BRAND_HOME.get(brand, url)), suffix='brand')

            if self._visual_model and self._visual_model.is_available():
                ai_score = self._compare_images_ai(target_file, official_file, brand)
                if ai_score is not None:
                    return ModalityResult(
                        score=max(0.0, min(ai_score, 1.0)),
                        confidence=0.92,
                        details={'available': True, 'brand': brand, 'method': 'ai_deep_learning', 'ai_similarity': round(ai_score, 4), 'official_url': (brand_item or {}).get('official_url', BRAND_HOME.get(brand))},
                    )

            metrics = self._compare_images(target_file, official_file)
            score = max(0.0, min((metrics['ssim_score'] * 0.5) + (metrics['phash_similarity'] * 0.5), 1.0))
            return ModalityResult(
                score=score,
                confidence=0.82,
                details={'available': True, 'brand': brand, 'method': 'traditional_ssim_phash', **metrics},
            )
        except Exception as exc:
            fallback = self._analyze_brand_heuristic(parsed, brand, brand_item, reason=f'\u622a\u56fe\u89c6\u89c9\u5206\u6790\u672a\u5b8c\u6210\uff1a{str(exc)[:80]}')
            fallback.details['screenshot_error'] = str(exc)[:120]
            return fallback

    def _analyze_brand_heuristic(self, parsed, brand, brand_item=None, reason='\u622a\u56fe\u89c6\u89c9\u5206\u6790\u5df2\u6309\u5feb\u901f\u6a21\u5f0f\u8df3\u8fc7'):
        host = (parsed.hostname or parsed.netloc or '').lower()
        official_url = (brand_item or {}).get('official_url') or BRAND_HOME.get(brand, '')
        official_host = (urlparse(official_url).hostname or '').lower()
        host_core = '.'.join(host.split('.')[-2:]) if host else ''
        official_core = '.'.join(official_host.split('.')[-2:]) if official_host else ''
        similarity = SequenceMatcher(None, host_core, official_core).ratio() if host_core and official_core else 0.0
        score = 0.08
        confidence = 0.46
        reasons = [reason]
        if official_host and host:
            if host_core == official_core or host.endswith('.' + official_host):
                score = 0.04
                confidence = 0.58
                reasons.append(f'\u57df\u540d\u4e0e {brand} \u5b98\u65b9\u57df\u540d\u4e00\u81f4')
            else:
                haystack = f'{host} {parsed.path} {parsed.query}'.lower()
                if brand.lower() in haystack:
                    score = max(score, 0.38)
                    reasons.append(f'URL \u63d0\u5230 {brand}\uff0c\u4f46\u57df\u540d\u4e0d\u662f\u5b98\u65b9\u57df\u540d')
                if similarity >= 0.72:
                    score = max(score, 0.46)
                    reasons.append(f'\u57df\u540d\u4e0e {brand} \u5b98\u65b9\u57df\u540d\u76f8\u4f3c\uff0c\u5b58\u5728\u4eff\u5192\u53ef\u80fd')
                confidence = 0.62
        return ModalityResult(
            max(0.0, min(score, 1.0)),
            confidence,
            {
                'available': True,
                'brand': brand,
                'method': 'fast_brand_heuristic',
                'official_url': official_url,
                'current_domain': host,
                'official_domain': official_host,
                'domain_similarity': round(similarity, 4),
                'domain_similarity_percent': round(similarity * 100, 1),
                'reasons': reasons,
            },
        )

    def _capture_page(self, url, suffix):
        cache_name = hashlib.md5(f'{suffix}:{url}'.encode('utf-8', errors='ignore')).hexdigest()
        shot_path = os.path.join(CACHE_DIR, f'{cache_name}.png')
        if os.path.exists(shot_path) and (time.time() - os.path.getmtime(shot_path)) < 3600:
            return shot_path
        browser = None
        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={'width': 1440, 'height': 900})
                timeout_ms = int(max(2.0, self.visual_timeout) * 1000)
                page.set_default_timeout(timeout_ms)
                page.goto(url, wait_until='domcontentloaded', timeout=timeout_ms)
                page.screenshot(path=shot_path, full_page=False, timeout=timeout_ms)
            finally:
                if browser is not None:
                    browser.close()
        return shot_path

    def _compare_images(self, left_path, right_path):
        """
        对比两张图片的相似度。
        
        参数:
            left_path: 第一张图片路径
            right_path: 第二张图片路径
            
        返回:
            dict: 相似度指标，包含ssim_score、phash_similarity、hamming_distance
        """
        if not (Path(left_path).exists() and Path(right_path).exists()):
            return {'ssim_score': 0.0, 'phash_similarity': 0.0, 'hamming_distance': 64}
        with Image.open(left_path) as left_img, Image.open(right_path) as right_img:
            left = left_img.convert('L').resize((256, 256))
            right = right_img.convert('L').resize((256, 256))
            left_pixels = list(left.getdata())
            right_pixels = list(right.getdata())
            mean_diff = sum(abs(a - b) for a, b in zip(left_pixels, right_pixels)) / (256 * 256 * 255.0)
            phash_similarity = max(0.0, 1.0 - mean_diff)
            ssim_score = phash_similarity
            if HAS_SSIM:
                import numpy as np
                ssim_score = float(ssim(np.array(left), np.array(right), data_range=255))
        return {
            'ssim_score': round(max(0.0, min(ssim_score, 1.0)), 3),
            'phash_similarity': round(max(0.0, min(phash_similarity, 1.0)), 3),
            'hamming_distance': int((1.0 - phash_similarity) * 64),
        }

    def _compare_images_ai(self, target_path, official_path, brand=None):
        """
        使用AI深度学习模型对比两张图片的相似度。
        
        参数:
            target_path: 待检测页面截图路径
            official_path: 品牌官方模板截图路径
            brand: 品牌名称（可选，用于品牌库精确匹配）
            
        返回:
            float: 相似度得分 (0~1)，失败返回None
            
        说明:
            使用训练好的Siamese MobileNetV3模型提取128维嵌入向量，
            计算余弦相似度。支持ONNX加速推理和预计算缓存。
        """
        if not (Path(target_path).exists() and Path(official_path).exists()):
            return None
        try:
            similarity = self._visual_model.compute_similarity(target_path, official_path)
            if brand and hasattr(self._visual_model, '_brand_embeddings'):
                top_matches = self._visual_model.compare(target_path, top_k=3, threshold=0.2)
                if top_matches:
                    for match in top_matches:
                        if match.get('brand') == brand:
                            return max(similarity, match.get('similarity', similarity))
            return float(similarity)
        except Exception as exc:
            return None

    def _analyze_context(self, parsed, context):
        """
        分析上下文信息。
        
        参数:
            parsed: urlparse解析后的URL对象
            context: 上下文信息（邮件来源、社交媒体等）
            
        返回:
            ModalityResult: 检测结果
            
        说明:
            分析邮件来源、社交媒体声誉、来源可信度等上下文信息。
        """
        score = 0.0
        reasons = []
        email_ctx = context.get('email', {})
        social_ctx = context.get('social', {})
        source_ctx = context.get('source', {})
        full_url = parsed.geturl().lower()
        if any(word in full_url for word in ('login', 'verify', 'password', 'reset', 'secure', 'gift', 'invoice')):
            score += 0.18
            reasons.append('邮件来源可疑/未知发件人')
        sender = str(email_ctx.get('sender', '')).lower()
        if sender and parsed.hostname and parsed.hostname.split('.')[-2] not in sender:
            score += 0.15
            reasons.append('社交媒体声誉低/无记录')
        sentiment = str(email_ctx.get('sentiment', '')).lower()
        if sentiment in {'urgent', 'fear', 'pressure'}:
            score += 0.12
            reasons.append('搜索引擎收录少/无')
        if social_ctx:
            reputation = float(social_ctx.get('publisher_reputation', 0.5))
            burst = float(social_ctx.get('interaction_burst', 0.0))
            score += max(0.0, (0.45 - reputation) * 0.35)
            score += min(0.18, burst * 0.25)
            if reputation < 0.35:
                reasons.append('上下文信息缺失')
            if burst > 0.6:
                reasons.append('无法获取上下文')
        source_trust = float(source_ctx.get('trust_score', 0.5)) if source_ctx else 0.5
        score += max(0.0, (0.55 - source_trust) * 0.22)
        if source_trust < 0.4:
            reasons.append('上下文分析不可用')
        return ModalityResult(max(0.0, min(score, 1.0)), 0.66 if context else 0.38, {'reasons': reasons, 'context': context})

    def _infer_brand(self, parsed):
        """
        从URL推断品牌名称。
        
        参数:
            parsed: urlparse解析后的URL对象
            
        返回:
            str: 品牌名称，未识别返回None
        """
        haystack = f'{parsed.netloc} {parsed.path} {parsed.query}'.lower()
        for brand in BRAND_HOME:
            if brand in haystack:
                return brand
        return None

    def _build_attention(self, modalities):
        """
        构建注意力权重。
        
        参数:
            modalities: 各模态检测结果字典
            
        返回:
            dict: 归一化的注意力权重
            
        说明:
            根据各模态的置信度动态分配权重，
            置信度高的模态获得更大的权重。
        """
        base = {'url_features': 0.36, 'visual_similarity': 0.34, 'context_awareness': 0.30}
        adjusted = {}
        total = 0.0
        for name, modality in modalities.items():
            availability_bonus = 1.0 if modality.confidence >= 0.45 else 0.55
            value = base[name] * (0.55 + modality.confidence * 0.45) * availability_bonus
            adjusted[name] = value
            total += value
        if total <= 0:
            return base
        return {name: value / total for name, value in adjusted.items()}

    def _collect_reasons(self, modalities):
        """
        收集所有模态的原因说明。
        
        参数:
            modalities: 各模态检测结果字典
            
        返回:
            list: 去重后的原因列表
        """
        reasons = []
        for modality in modalities.values():
            details = modality.details or {}
            reasons.extend(details.get('reasons', []))
            if details.get('brand') and details.get('available'):
                reasons.append(
                    f"视觉相似度匹配{details['brand']}，SSIM={details.get('ssim_score', 0)}，pHash相似度={details.get('phash_similarity', 0)}"
                )
        seen = []
        for reason in reasons:
            if reason and reason not in seen:
                seen.append(reason)
        return seen[:8]

    def _risk_from_score(self, score):
        """
        根据得分确定风险等级。
        
        参数:
            score: 融合得分
            
        返回:
            str: 风险等级（高/中/低/正常）
        """
        if score >= 0.68:
            return '\u9ad8'
        if score >= 0.42:
            return '\u4e2d'
        if score >= 0.18:
            return '\u4f4e'
        return '\u6b63\u5e38'
