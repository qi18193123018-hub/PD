#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
在线检测器模块。

本模块实现基于网络情报的钓鱼链接检测功能，整合多个第三方安全API：
- Google Safe Browsing：检测恶意软件和社会工程攻击
- Sucuri SiteCheck：黑名单检测
- IP信誉查询：检测代理/VPN和托管服务器
- URLScan.io：页面截图和威胁评分
- VirusTotal：多引擎扫描结果聚合

所有检测结果会被缓存，避免重复请求API。
"""

import os
import json
import time
import hashlib
import socket
import base64
import threading
import logging
import requests
import configparser
from datetime import datetime, timedelta
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError
from requests.adapters import HTTPAdapter

from performance_monitor import record_metric
from url_utils import normalize_user_url

_logger = logging.getLogger(__name__)

# 导入重试机制
try:
    from urllib3.util.retry import Retry
except ImportError:
    Retry = None

# ==================== 全局配置 ====================
CACHE_EXPIRE_SECONDS = 3600    # 缓存过期时间（秒）
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CACHE_DIR = os.path.join(BASE_DIR, 'cache', 'online')
os.makedirs(CACHE_DIR, exist_ok=True)
CACHE_FILE = os.path.join(CACHE_DIR, 'online_cache_v5.json')
CONFIG_FILE = os.path.join(BASE_DIR, 'config.ini')
URLSCAN_POLL_ATTEMPTS = 3      # URLScan轮询尝试次数
URLSCAN_POLL_INTERVAL = 1.2    # URLScan轮询间隔（秒）
ONLINE_CHECK_TIMEOUT_SECONDS = 24  # 在线检测总超时（秒）
ONLINE_ENGINE_LABELS = {
    'google': 'Google Safe Browsing',
    'sucuri': 'Sucuri',
    'ip_reputation': 'IP 信誉',
    'urlscan': 'URLScan',
    'virustotal': 'VirusTotal',
    'ssl_cert': 'SSL证书',
    'dns_security': 'DNS安全',
    'http_headers': 'HTTP安全头',
}
ONLINE_STATE_LABELS = {
    'success': '成功',
    'partial': '部分完成',
    'timeout': '超时',
    'failed': '失败',
    'skipped': '跳过',
}

# API密钥加载 - 使用加密存储
try:
    from config.key_manager import get_key_manager
    km = get_key_manager()
    GOOGLE_API_KEY = km.load_api_key('google_safebrowsing') or ""
    VT_API_KEY = km.load_api_key('virustotal') or ""
    URLSCAN_API_KEY = km.load_api_key('urlscan') or ""
except (ImportError, AttributeError):
    GOOGLE_API_KEY = ""
    VT_API_KEY = ""
    URLSCAN_API_KEY = ""
    _logger.warning("未找到密钥管理器，API密钥功能不可用")


class OnlineDetectorV5:
    """
    在线检测器V5版本 - 整合多个第三方安全API。
    
    该类负责协调多个在线安全服务的检测工作，包括：
    - Google Safe Browsing API
    - Sucuri SiteCheck API
    - IP信誉查询（ip-api.com）
    - URLScan.io API
    - VirusTotal API
    
    使用线程池并发执行检测任务，结果会被缓存以减少API调用。
    """
    
    def __init__(self):
        """
        初始化在线检测器。
        
        初始化过程包括：
        - 加载缓存
        - 创建HTTP会话
        - 创建线程池
        - 加载引擎配置
        """
        # 缓存管理
        self.cache_lock = threading.Lock()
        self.cache = self._load_cache()
        self._cache_dirty = False
        self._last_cache_save = 0.0
        self._cache_flush_interval = 5.0

        # 配置管理
        self._config_mtime = None
        self.performance_mode = False
        self._config_performance_mode = False
        self._config_urlscan_fast_mode = True

        # API密钥（实例属性，每次加载配置时从key_manager刷新）
        self._google_api_key = GOOGLE_API_KEY
        self._vt_api_key = VT_API_KEY
        self._urlscan_api_key = URLSCAN_API_KEY

        # 线程池和超时配置
        self._executor_workers = 10
        self._online_timeout_seconds = 8
        self._vt_min_interval = 0.6    # VirusTotal API调用最小间隔
        
        # 各API超时设置 (缩短以防止卡顿)
        self._timeout_google = 4
        self._timeout_sucuri = 4
        self._timeout_ip = 3
        self._timeout_urlscan_submit = 6
        self._timeout_urlscan_query = 4
        self._timeout_vt = 4

        # 创建HTTP会话和线程池
        self.session = self._build_session()
        self.executor = ThreadPoolExecutor(max_workers=self._executor_workers)
        self.engines = self._load_engine_config(force=True)

        # VirusTotal速率限制
        self._vt_lock = threading.Lock()
        self._last_vt_call = 0.0
        
        # URLScan轮询配置
        self._urlscan_poll_attempts = URLSCAN_POLL_ATTEMPTS
        self._urlscan_poll_interval = URLSCAN_POLL_INTERVAL
        self.urlscan_fast_mode = True
        self._engine_health = {}
        self._engine_health_window = 4
        self._engine_backoff_seconds = 180
        self._engine_backoff_threshold = 2
        self._load_timeout_config()
        self._load_resources_config()
        self.set_performance_mode(False)

    def _build_session(self):
        """
        构建带有重试机制的HTTP会话。
        
        返回:
            requests.Session: 配置好的HTTP会话对象
        """
        pool_size = getattr(self, '_connection_pool', 10)
        session = requests.Session()
        if Retry is not None:
            retry = Retry(
                total=2,
                connect=2,
                read=2,
                backoff_factor=0.35,
                status_forcelist=[429, 500, 502, 503, 504],
                allowed_methods=["HEAD", "GET", "POST"]
            )
            adapter = HTTPAdapter(max_retries=retry, pool_connections=pool_size, pool_maxsize=pool_size)
        else:
            adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        return session

    def reload_config(self, force=False):
        """重新加载配置文件。"""
        self._load_engine_config(force=force)
        self._load_timeout_config()
        self._load_resources_config()
        self.set_performance_mode(False)

    def __enter__(self):
        """上下文管理器入口。"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """上下文管理器出口，确保资源释放。"""
        self.close()
        return False

    def close(self):
        """关闭检测器，释放所有资源。"""
        if hasattr(self, 'session') and self.session is not None:
            try:
                self.session.close()
            except Exception:
                pass
            self.session = None
        if hasattr(self, 'executor') and self.executor is not None:
            try:
                self.executor.shutdown(wait=False)
            except Exception:
                pass
            self.executor = None
        if hasattr(self, 'cache') and self.cache and getattr(self, '_cache_dirty', False):
            try:
                self._save_cache()
            except Exception:
                pass

    def _load_timeout_config(self):
        """从配置文件加载超时设置。"""
        if os.path.exists(CONFIG_FILE):
            config = configparser.ConfigParser()
            config.read(CONFIG_FILE, encoding='utf-8')
            if 'Timeout' in config:
                api_timeout = float(config.get('Timeout', 'api_request', fallback=10))
                self._timeout_google = min(api_timeout, 6)
                self._timeout_sucuri = min(api_timeout, 6)
                self._timeout_ip = min(api_timeout, 4)
                self._timeout_urlscan_submit = api_timeout
                self._timeout_urlscan_query = min(api_timeout, 6)
                self._timeout_vt = min(api_timeout, 7)

    def _load_resources_config(self):
        """从配置文件加载资源配置。"""
        if os.path.exists(CONFIG_FILE):
            config = configparser.ConfigParser()
            config.read(CONFIG_FILE, encoding='utf-8')
            if 'Resources' in config:
                thread_workers = config.getint('Resources', 'thread_workers', fallback=6)
                self._executor_workers = max(2, min(16, thread_workers))
                self._connection_pool = config.getint('Resources', 'connection_pool', fallback=10)
            else:
                self._connection_pool = 10

    def _set_executor_workers(self, workers):
        """
        设置线程池工作线程数。
        
        参数:
            workers: 工作线程数量
        """
        workers = max(2, int(workers))
        if workers == self._executor_workers:
            return

        old_executor = self.executor
        self.executor = ThreadPoolExecutor(max_workers=workers)
        self._executor_workers = workers

        if old_executor is not None:
            try:
                old_executor.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                old_executor.shutdown(wait=False)

    def set_performance_mode(self, enabled):
        """
        设置性能模式。
        
        参数:
            enabled: 是否启用性能模式
            
        返回:
            bool: 当前性能模式状态
            
        说明:
            性能模式会调整超时时间和线程数，
            以加快检测速度但可能降低准确性。
        """
        enabled = bool(enabled)
        self.performance_mode = enabled

        if enabled:
            # 性能模式：更短的超时，更多的线程
            self._set_executor_workers(10)
            self._online_timeout_seconds = 12
            self._urlscan_poll_attempts = 1
            self._urlscan_poll_interval = 0.45
            self._vt_min_interval = 0.25
            self._timeout_google = 5
            self._timeout_sucuri = 5
            self._timeout_ip = 3
            self._timeout_urlscan_submit = 8
            self._timeout_urlscan_query = 5
            self._timeout_vt = 6
            self.urlscan_fast_mode = True
        else:
            # 正常模式
            self._set_executor_workers(6)
            self._online_timeout_seconds = ONLINE_CHECK_TIMEOUT_SECONDS
            self._urlscan_poll_attempts = URLSCAN_POLL_ATTEMPTS
            self._urlscan_poll_interval = URLSCAN_POLL_INTERVAL
            self._vt_min_interval = 0.6
            self._timeout_google = 6
            self._timeout_sucuri = 6
            self._timeout_ip = 4
            self._timeout_urlscan_submit = 10
            self._timeout_urlscan_query = 6
            self._timeout_vt = 7
            self.urlscan_fast_mode = bool(self._config_urlscan_fast_mode)

        return self.performance_mode

    # ------------------ 缓存管理 ------------------
    def _load_cache(self):
        """从文件加载缓存数据。"""
        if os.path.exists(CACHE_FILE):
            try:
                with open(CACHE_FILE, 'r', encoding='utf-8') as f:
                    loaded = json.load(f)
                    return loaded if isinstance(loaded, dict) else {}
            except (json.JSONDecodeError, OSError, IOError):
                return {}
        return {}

    def _save_cache(self, force=False):
        """
        保存缓存到文件。
        
        参数:
            force: 是否强制保存（忽略刷新间隔）
        """
        with self.cache_lock:
            now = time.time()
            if not self._cache_dirty:
                return
            if not force and (now - self._last_cache_save) < self._cache_flush_interval:
                return

            try:
                with open(CACHE_FILE, 'w', encoding='utf-8') as f:
                    json.dump(self.cache, f, indent=2, ensure_ascii=False)
                self._cache_dirty = False
                self._last_cache_save = now
            except (OSError, IOError, PermissionError):
                # 缓存写入失败不影响主流程
                return

    def _get_cache_key(self, url, engine):
        """
        生成缓存键。
        
        参数:
            url: URL字符串
            engine: 引擎名称
            
        返回:
            str: 缓存键
        """
        url_hash = hashlib.md5(url.encode('utf-8', errors='ignore')).hexdigest()
        return f"{engine}_{url_hash}"

    def _get_cached(self, url, engine):
        """
        获取缓存的结果。
        
        参数:
            url: URL字符串
            engine: 引擎名称
            
        返回:
            dict: 缓存的结果，不存在或已过期返回None
        """
        key = self._get_cache_key(url, engine)
        with self.cache_lock:
            entry = self.cache.get(key)
            if not entry:
                return None
            try:
                ts = datetime.fromisoformat(entry['timestamp'])
            except (ValueError, KeyError, TypeError):
                self.cache.pop(key, None)
                self._cache_dirty = True
                return None

            if datetime.now() - ts >= timedelta(seconds=CACHE_EXPIRE_SECONDS):
                self.cache.pop(key, None)
                self._cache_dirty = True
                return None
            return entry.get('result')

    def _set_cache(self, url, engine, result):
        """
        设置缓存结果。
        
        参数:
            url: URL字符串
            engine: 引擎名称
            result: 检测结果
        """
        key = self._get_cache_key(url, engine)
        with self.cache_lock:
            self.cache[key] = {
                'timestamp': datetime.now().isoformat(),
                'result': result
            }
            if len(self.cache) > 5000:
                # 简单裁剪，防止缓存无限增长
                for old_key in list(self.cache.keys())[:1000]:
                    self.cache.pop(old_key, None)
            self._cache_dirty = True


    # ------------------ 配置管理 ------------------
    def _load_engine_config(self, force=False):
        """
        加载引擎配置。
        
        参数:
            force: 是否强制重新加载
            
        返回:
            dict: 引擎配置字典
        """
        current_mtime = os.path.getmtime(CONFIG_FILE) if os.path.exists(CONFIG_FILE) else None
        if not force and current_mtime == self._config_mtime and hasattr(self, 'engines'):
            return self.engines

        # 每次加载配置时重新从key_manager读取最新API密钥
        try:
            from config.key_manager import get_key_manager as _get_km
            _km = _get_km()
            self._google_api_key = _km.load_api_key('google_safebrowsing') or ""
            self._vt_api_key = _km.load_api_key('virustotal') or ""
            self._urlscan_api_key = _km.load_api_key('urlscan') or ""
        except (ImportError, AttributeError):
            pass

        config = configparser.ConfigParser()
        config_urlscan_fast_mode = self._config_urlscan_fast_mode
        config_perf_mode = self._config_performance_mode
        engines = {
            'google': {'enabled': bool(self._google_api_key), 'weight': 0.25},
            'sucuri': {'enabled': True, 'weight': 0.2},
            'ip_reputation': {'enabled': True, 'weight': 0.15},
            'urlscan': {'enabled': bool(self._urlscan_api_key), 'weight': 0.2},
            'virustotal': {'enabled': bool(self._vt_api_key), 'weight': 0.2},
            'ssl_cert': {'enabled': True, 'weight': 0.12},
            'dns_security': {'enabled': True, 'weight': 0.12},
            'http_headers': {'enabled': True, 'weight': 0.1},
        }

        if os.path.exists(CONFIG_FILE):
            config.read(CONFIG_FILE, encoding='utf-8')
            if 'Engines' in config:
                for engine in engines.keys():
                    enabled_key = f"{engine}_enabled"
                    weight_key = f"{engine}_weight"
                    if enabled_key in config['Engines']:
                        engines[engine]['enabled'] = config['Engines'].getboolean(enabled_key)
                    if weight_key in config['Engines']:
                        try:
                            engines[engine]['weight'] = float(config['Engines'][weight_key])
                        except ValueError:
                            pass
                config_urlscan_fast_mode = config['Engines'].getboolean('urlscan_fast_mode', fallback=True)
            if 'Settings' in config:
                config_perf_mode = config['Settings'].getboolean('performance_mode', fallback=False)

        engines['google']['enabled'] = engines['google']['enabled'] and bool(self._google_api_key)
        engines['virustotal']['enabled'] = engines['virustotal']['enabled'] and bool(self._vt_api_key)
        engines['urlscan']['enabled'] = engines['urlscan']['enabled'] and bool(self._urlscan_api_key)

        self._config_mtime = current_mtime
        self._config_urlscan_fast_mode = bool(config_urlscan_fast_mode)
        self._config_performance_mode = bool(config_perf_mode)
        self.engines = engines
        return engines

    # ------------------ 各引擎检测方法 ------------------
    def check_google(self, url):
        """
        使用Google Safe Browsing API检测URL。
        
        参数:
            url: 待检测的URL
            
        返回:
            tuple: (得分, 详细信息列表)
            
        说明:
            检测恶意软件、社会工程攻击等威胁类型。
            得分范围：0.0（安全）- 0.9（威胁）
        """
        if not self.engines['google']['enabled']:
            return 0.0, ["Google Safe Browsing: 已禁用"]

        cached = self._get_cached(url, 'google')
        if cached:
            return cached.get('score', 0.0), cached.get('details', [])

        api_url = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        payload = {
            "client": {"clientId": "phishing-detector", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }

        try:
            resp = self.session.post(f"{api_url}?key={self._google_api_key}", json=payload, timeout=self._timeout_google)
            if resp.status_code == 200:
                data = resp.json()
                if 'matches' in data:
                    threats = [m.get('threatType', 'UNKNOWN') for m in data['matches']]
                    score = 0.9
                    details = [f"Google: 检测到威胁 {', '.join(threats)}"]
                else:
                    score = 0.0
                    details = ["Google: 未发现威胁"]
            else:
                score = 0.0
                details = [f"Google: API 错误 {resp.status_code}"]
        except requests.RequestException as e:
            score = 0.0
            details = [f"Google: 请求异常 {str(e)[:60]}"]

        result = {'score': round(score, 2), 'details': details}
        self._set_cache(url, 'google', result)
        return result['score'], result['details']

    def check_sucuri(self, url):
        """
        使用Sucuri SiteCheck API检测URL。
        
        参数:
            url: 待检测的URL
            
        返回:
            tuple: (得分, 详细信息列表)
            
        说明:
            检查URL是否在各大黑名单中。
            得分范围：0.0（安全）- 0.7（黑名单）
        """
        if not self.engines['sucuri']['enabled']:
            return 0.0, ["Sucuri: 已禁用"]

        cached = self._get_cached(url, 'sucuri')
        if cached:
            return cached.get('score', 0.0), cached.get('details', [])

        api_url = "https://sitecheck.sucuri.net/api/v3/"
        params = {"scan": url, "json": 1}

        max_retries = 2
        for attempt in range(max_retries + 1):
            try:
                resp = self.session.get(api_url, params=params, timeout=self._timeout_sucuri)
                if resp.status_code == 200:
                    data = resp.json()
                    blacklist = data.get('blacklist', {})
                    score = 0.0
                    details = []
                    for provider, status in blacklist.items():
                        if isinstance(status, dict) and status.get('status') == 'blacklisted':
                            score = max(score, 0.7)
                            details.append(f"Sucuri: {provider} 黑名单")
                    if not details:
                        details = ["Sucuri: 未发现黑名单"]

                    result = {'score': round(score, 2), 'details': details}
                    self._set_cache(url, 'sucuri', result)
                    return result['score'], result['details']

                if resp.status_code in (502, 503, 504) and attempt < max_retries:
                    time.sleep(0.35)
                    continue

                return 0.0, [f"Sucuri: API 错误 {resp.status_code}"]
            except requests.RequestException as e:
                if attempt < max_retries:
                    time.sleep(0.35)
                    continue
                return 0.0, [f"Sucuri: 请求异常 {str(e)[:60]}"]

        return 0.0, ["Sucuri: 多次重试失败"]

    def check_ip_reputation(self, domain):
        """
        检查IP地址信誉。
        
        参数:
            domain: 域名或IP地址
            
        返回:
            tuple: (得分, 详细信息列表)
            
        说明:
            使用ip-api.com查询IP信息，检测是否为代理/VPN或托管服务器。
            得分范围：0.0（正常）- 0.5（可疑）
        """
        if not self.engines['ip_reputation']['enabled']:
            return 0.0, ["IP 信誉: 已禁用"]

        cached = self._get_cached(domain, 'iprep')
        if cached:
            return cached.get('score', 0.0), cached.get('details', [])

        try:
            ip = socket.gethostbyname(domain)
        except (socket.gaierror, socket.herror, socket.timeout, OSError):
            ip = domain

        api_url = f"http://ip-api.com/json/{ip}?fields=status,country,isp,org,proxy,hosting&lang=zh-CN"
        try:
            resp = self.session.get(api_url, timeout=self._timeout_ip)
            if resp.status_code == 200:
                data = resp.json()
                if data.get('status') == 'success':
                    score = 0.0
                    details = [
                        f"IP地址: {ip}",
                        f"国家: {data.get('country', '未知')}",
                        f"运营商: {str(data.get('isp', '未知'))[:30]}"
                    ]
                    if data.get('proxy'):
                        score += 0.3
                        details.append("代理/VPN检测：是")
                    if data.get('hosting'):
                        score += 0.2
                        details.append("托管服务器：是")
                    score = min(score, 0.5)
                else:
                    score = 0.0
                    details = ["IP检测：查询失败"]
            else:
                score = 0.0
                details = [f"IP检测：HTTP {resp.status_code}"]
        except requests.RequestException as e:
            score = 0.0
            details = [f"IP检测：请求异常 {str(e)[:60]}"]

        result = {'score': round(score, 2), 'details': details}
        self._set_cache(domain, 'iprep', result)
        return result['score'], result['details']

    def check_urlscan(self, url):
        """
        使用URLScan.io API检测URL。
        
        参数:
            url: 待检测的URL
            
        返回:
            tuple: (得分, 详细信息列表, 截图URL)
            
        说明:
            URLScan会扫描页面并生成截图。
            通过轮询方式获取扫描结果。
            得分范围：0.0（安全）- 1.0（恶意）
        """
        if not self.engines['urlscan']['enabled']:
            return 0.0, ["URLScan: 已禁用"], None

        if not self._urlscan_api_key:
            return 0.0, ["URLScan: API 密钥未配置"], None

        cached = self._get_cached(url, 'urlscan')
        if cached:
            return cached.get('score', 0.0), cached.get('details', []), cached.get('screenshot')

        headers = {
            "Content-Type": "application/json",
            "API-Key": self._urlscan_api_key
        }
        payload = {"url": url, "visibility": "public"}

        try:
            submit_resp = self.session.post(
                "https://urlscan.io/api/v1/scan/",
                json=payload,
                headers=headers,
                timeout=self._timeout_urlscan_submit
            )
            if submit_resp.status_code == 429:
                return 0.0, ["URLScan: API 配额已用完"], None
            if submit_resp.status_code == 401:
                return 0.0, ["URLScan: API 密钥无效"], None
            if submit_resp.status_code != 200:
                return 0.0, [f"URLScan: 提交失败({submit_resp.status_code})"], None

            data = submit_resp.json()
            uuid = data.get('uuid')
            result_url = data.get('result', '')
            if not uuid:
                return 0.0, ["URLScan: 未获取到扫描 ID"], None

            screenshot_url = f"https://urlscan.io/screenshots/{uuid}.png"
            if self.urlscan_fast_mode:
                score = 0.15
                details = ["URLScan: 扫描已提交（快速模式）", f"报告: {result_url}"]
                result = {'score': round(score, 2), 'details': details, 'screenshot': screenshot_url}
                self._set_cache(url, 'urlscan', result)
                return result['score'], result['details'], screenshot_url

            for _ in range(self._urlscan_poll_attempts):
                time.sleep(self._urlscan_poll_interval)
                try:
                    query_resp = self.session.get(
                        f"https://urlscan.io/api/v1/result/{uuid}/",
                        timeout=self._timeout_urlscan_query
                    )
                    if query_resp.status_code == 404:
                        continue
                    if query_resp.status_code != 200:
                        continue

                    result_data = query_resp.json()
                    verdicts = result_data.get('verdicts', {})
                    overall = verdicts.get('overall', {})
                    malicious_score = float(overall.get('score', 0))
                    categories = overall.get('categories', [])
                    page = result_data.get('page', {})

                    details = []
                    if malicious_score >= 0.7:
                        score = 0.9
                        details.append("高风险")
                    elif malicious_score >= 0.3:
                        score = 0.5
                        details.append("中风险")
                    else:
                        score = 0.1
                        details.append("低风险")

                    if categories:
                        details.append(f"威胁类别: {', '.join(categories)}")
                    if page.get('domain'):
                        details.append(f"域名: {page.get('domain')}")
                    if page.get('ip'):
                        details.append(f"IP: {page.get('ip')}")
                    if page.get('country'):
                        details.append(f"国家: {page.get('country')}")
                    if page.get('server'):
                        details.append(f"服务器: {str(page.get('server'))[:40]}")
                    if page.get('title'):
                        details.append(f"页面标题: {str(page.get('title'))[:60]}")
                    details.append(f"报告: {result_url}")

                    result = {'score': round(score, 2), 'details': details, 'screenshot': screenshot_url}
                    self._set_cache(url, 'urlscan', result)
                    return result['score'], result['details'], screenshot_url
                except (json.JSONDecodeError, KeyError, TypeError):
                    continue

            score = 0.3
            details = [f"URLScan: 扫描超时", f"报告: {result_url}", f"截图: {screenshot_url}"]
            self._set_cache(url, 'urlscan', {'score': score, 'details': details, 'screenshot': screenshot_url})
            return score, details, screenshot_url

        except requests.Timeout:
            return 0.0, ["URLScan: 请求超时"], None
        except requests.ConnectionError:
            return 0.0, ["URLScan: 网络连接失败"], None
        except requests.RequestException as e:
            return 0.0, [f"URLScan: 请求异常({str(e)[:50]})"], None

    def check_virustotal(self, url):
        """
        使用VirusTotal API检测URL。
        
        参数:
            url: 待检测的URL
            
        返回:
            tuple: (得分, 详细信息列表)
            
        说明:
            VirusTotal聚合多个安全引擎的检测结果。
            得分基于恶意和可疑引擎数量计算。
            得分范围：0.0（安全）- 1.0（恶意）
        """
        if not self.engines['virustotal']['enabled']:
            return 0.0, ["VirusTotal: 已禁用"]

        cached = self._get_cached(url, 'vt')
        if cached:
            return cached.get('score', 0.0), cached.get('details', [])

        with self._vt_lock:
            wait = self._vt_min_interval - (time.time() - self._last_vt_call)
            if wait > 0:
                time.sleep(wait)
            self._last_vt_call = time.time()

        headers = {"x-apikey": self._vt_api_key, "accept": "application/json"}
        try:
            url_id = self._url_to_id(url)
            resp = self.session.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers=headers,
                timeout=self._timeout_vt,
            )
            if resp.status_code == 200:
                data = resp.json()
                attributes = data.get('data', {}).get('attributes', {})
                stats = attributes.get('last_analysis_stats', {})
                malicious = int(stats.get('malicious', 0))
                suspicious = int(stats.get('suspicious', 0))
                undetected = int(stats.get('undetected', 0))
                harmless = int(stats.get('harmless', 0))
                total = malicious + suspicious + undetected + harmless
                score = (malicious + suspicious * 0.5) / total if total > 0 else 0.0

                details = [f"VirusTotal: 恶意 {malicious}，可疑 {suspicious}，安全 {harmless}，未检出 {undetected}，共 {total} 个引擎"]
                title = attributes.get('title', '')
                if title:
                    details.append(f"页面标题: {str(title)[:60]}")
                last_analysis_date = attributes.get('last_analysis_date')
                if last_analysis_date:
                    dt = datetime.fromtimestamp(last_analysis_date)
                    details.append(f"最近分析: {dt.strftime('%Y-%m-%d %H:%M')}")
            elif resp.status_code == 404:
                score = 0.5
                details = ["VirusTotal: 尚未收录，已提交扫描"]
            else:
                score = 0.0
                details = [f"VirusTotal: API 错误 {resp.status_code}"]
        except requests.RequestException as exc:
            score = 0.0
            details = [f"VirusTotal: 请求异常 {str(exc)[:60]}"]

        result = {'score': round(score, 2), 'details': details}
        self._set_cache(url, 'vt', result)
        return result['score'], result['details']

    def check_ssl(self, url):
        if not self.engines.get('ssl_cert', {}).get('enabled'):
            return 0.0, ['SSL证书: 已禁用']
        cached = self._get_cached(url, 'ssl_cert')
        if cached:
            return cached.get('score', 0.0), cached.get('details', [])
        details = []
        score = 0.0
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname or ''
            if not hostname or not parsed.scheme in ('https',):
                details.append('SSL: 非HTTPS链接，跳过证书检查')
                result = {'score': 0.0, 'details': details}
                self._set_cache(url, 'ssl_cert', result)
                return result['score'], result['details']
            import ssl
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=self._timeout_ip) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    if not cert:
                        details.append('SSL: 未获取到证书信息')
                    else:
                        not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                        days_left = (not_after - datetime.utcnow()).days
                        subject = dict(x[0] for x in cert.get('subject', [()]))
                        issuer = dict(x[0] for x in cert.get('issuer', [()]))
                        org = issuer.get('organizationName', '')
                        cn = subject.get('commonName', '')
                        san = [v for t in cert.get('subjectAltName', []) for v in t if isinstance(v, str)]
                        version = cert.get('version')
                        sig_alg = cert.get('signatureAlgorithm', '')
                        details.append(f'SSL: 主体 {cn}')
                        details.append(f'SSL: 签发者 {org}')
                        details.append(f'SSL: 剩余 {days_left} 天')
                        details.append(f'SSL: 算法 {sig_alg}')
                        if days_left < 0:
                            score += 0.35
                            details.append('SSL: ⚠️ 证书已过期')
                        elif days_left < 30:
                            score += 0.15
                            details.append('SSL: ⚠️ 证书即将过期(30天内)')
                        if version is None or str(version) < '2':
                            score += 0.1
                            details.append('SSL: ⚠️ 使用旧版TLS/SSL协议')
                        suspicious_issuers = ('Let\'s Encrypt*', 'ZeroSSL', 'Buypass', 'Sectigo')
                        if any(org.lower().startswith(s.lower().rstrip('*')) for s in suspicious_issuers if '*'):
                            pass
                        if 'self-signed' in str(sig_alg).lower() or org == cn:
                            score += 0.3
                            details.append('SSL: ⚠️ 可能是自签名证书')
                        if cn and hostname and cn.lower() != hostname.lower() and hostname not in san:
                            score += 0.2
                            details.append(f'SSL: ⚠️ 域名不匹配(CN={cn})')
                        wildcard_match = any(s.startswith('*.') for s in san)
                        if wildcard_match:
                            details.append('SSL: 使用通配符证书')
        except ssl.SSLCertVerificationError as e:
            score += 0.35
            details.append(f'SSL: ⚠️ 证书验证失败 {str(e)[:50]}')
        except socket.timeout:
            score += 0.1
            details.append('SSL: 连接超时，无法验证证书')
        except Exception as e:
            details.append(f'SSL: 检测异常 {str(e)[:60]}')
        result = {'score': round(min(score, 1.0), 2), 'details': details}
        self._set_cache(url, 'ssl_cert', result)
        return result['score'], result['details']

    def check_dns(self, url):
        if not self.engines.get('dns_security', {}).get('enabled'):
            return 0.0, ['DNS安全: 已禁用']
        cached = self._get_cached(url, 'dns_security')
        if cached:
            return cached.get('score', 0.0), cached.get('details', [])
        details = []
        score = 0.0
        try:
            parsed = urlparse(url)
            domain = parsed.hostname or ''
            if not domain:
                details.append('DNS: 无法提取域名')
                result = {'score': 0.0, 'details': details}
                self._set_cache(url, 'dns_security', result)
                return result['score'], result['details']
            private_ranges = ('10.', '172.16.', '172.17.', '172.18.', '172.19.',
                              '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                              '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                              '172.30.', '172.31.', '192.168.', '127.', '169.254.')
            suspicious_tlds = ('tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click',
                              'link', 'work', 'party', 'download', 'win', 'racing')
            tld = domain.split('.')[-1].lower() if '.' in domain else ''
            subdomain_count = domain.count('.') - 1
            digits = sum(c.isdigit() for c in domain)
            use_dnspython = False
            try:
                import dns.resolver
                use_dnspython = True
            except ImportError:
                pass
            if use_dnspython:
                answers = dns.resolver.resolve(domain, 'A', lifetime=self._timeout_ip)
                ips = [str(r) for r in answers]
                details.append(f'DNS: A记录 {", ".join(ips[:3])}{"..." if len(ips)>3 else ""} ({len(ips)}条)')
                if any(ip.startswith(private_ranges) for ip in ips):
                    score += 0.2
                    details.append('DNS: ⚠️ 解析到内网IP地址')
                try:
                    mx_answers = dns.resolver.resolve(domain, 'MX', lifetime=2)
                    mx_count = len(list(mx_answers))
                    if mx_count == 0:
                        score += 0.08
                        details.append('DNS: 无MX记录(非正规邮箱服务)')
                    else:
                        details.append(f'DNS: MX记录 {mx_count} 条')
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameserver):
                    score += 0.05
                    details.append('DNS: 无MX记录')
                except Exception:
                    pass
                try:
                    ns_answers = dns.resolver.resolve(domain, 'NS', lifetime=2)
                    ns_list = [str(r.target).rstrip('.') for r in ns_answers]
                    details.append(f'DNS: NS服务器 {", ".join(ns_list[:2])}')
                    free_dns_keywords = ('freenom', 'duckdns', 'no-ip', 'afraid.org',
                                        'pp.ua', 'ml.ga.cf.gq.tk')
                    if any(kw in ' '.join(ns_list).lower() for kw in free_dns_keywords):
                        score += 0.12
                        details.append('DNS: ⚠️ 使用免费/匿名DNS服务商')
                except Exception:
                    pass
                raise StopIteration
            else:
                ips_raw = socket.gethostbyname_ex(domain)
                ips = ips_raw[2] if len(ips_raw) > 2 else []
                aliases = ips_raw[1] if len(ips_raw) > 1 else []
                details.append(f'DNS: A记录 {", ".join(ips[:3])}{"..." if len(ips)>3 else ""} ({len(ips)}条)')
                if aliases:
                    details.append(f'DNS: 别名 {", ".join(aliases[:3])}')
                if any(ip.startswith(private_ranges) for ip in ips):
                    score += 0.2
                    details.append('DNS: ⚠️ 解析到内网IP地址')
        except StopIteration:
            pass
        except socket.gaierror as e:
            if e.errno == 8 or 'NXDOMAIN' in str(e) or 'Name or service not known' in str(e):
                score += 0.35
                details.append('DNS: ⚠️ 域名不存在(NXDOMAIN)')
            else:
                score += 0.08
                details.append(f'DNS: ⚠️ 域名解析失败({e})')
        except socket.timeout:
            score += 0.08
            details.append('DNS: 查询超时')
        except Exception as e:
            err_str = str(e)
            if 'NXDOMAIN' in err_str:
                score += 0.35
                details.append('DNS: ⚠️ 域名不存在(NXDOMAIN)')
            elif 'NoNameserver' in err_str:
                score += 0.1
                details.append('DNS: ⚠️ 无可用的DNS服务器')
            else:
                details.append(f'DNS: 检测异常 {err_str[:60]}')
        if tld and tld in suspicious_tlds:
            score += 0.12
            details.append(f'DNS: ⚠️ 可疑顶级域名 .{tld}')
        if subdomain_count > 3:
            score += 0.06 * min(subdomain_count - 3, 2)
            details.append(f'DNS: 子层级过多({subdomain_count}层)')
        if digits > len(domain) * 0.4:
            score += 0.1
            details.append('DNS: ⚠️ 域名包含大量数字')
        result = {'score': round(min(score, 1.0), 2), 'details': details}
        self._set_cache(url, 'dns_security', result)
        return result['score'], result['details']

    def check_http_headers(self, url):
        if not self.engines.get('http_headers', {}).get('enabled'):
            return 0.0, ['HTTP安全头: 已禁用']
        cached = self._get_cached(url, 'http_headers')
        if cached:
            return cached.get('score', 0.0), cached.get('details', [])
        details = []
        score = 0.0
        try:
            test_url = url if url.startswith(('http://', 'https://')) else f'http://{url}'
            resp = self.session.head(test_url, timeout=self._timeout_ip, allow_redirects=True,
                                     headers={'User-Agent': 'Mozilla/5.0 (PhishingDetector/1.0)',
                                              'Accept': '*/*'})
            server = resp.headers.get('Server', '未知').lower()
            content_type = resp.headers.get('Content-Type', '').lower()
            details.append(f'HTTP: 状态码 {resp.status_code}')
            details.append(f'HTTP: 服务器 {resp.headers.get("Server", "未知")}')
            xfo = resp.headers.get('X-Frame-Options', '')
            hsts = resp.headers.get('Strict-Transport-Security', '')
            csp = resp.headers.get('Content-Security-Policy', '')
            xcto = resp.headers.get('X-Content-Type-Options', '')
            xxp = resp.headers.get('X-XSS-Protection', '')
            rp = resp.headers.get('Referrer-Policy', '')
            security_headers = {
                'X-Frame-Options': (xfo, 0.04),
                'Strict-Transport-Security': (hsts, 0.03),
                'Content-Security-Policy': (csp, 0.04),
                'X-Content-Type-Options': (xcto, 0.02),
                'X-XSS-Protection': (xxp, 0.02),
                'Referrer-Policy': (rp, 0.01),
            }
            present = 0
            missing_critical = []
            for hdr_name, (hdr_val, weight) in security_headers.items():
                if hdr_val:
                    present += 1
                else:
                    score += weight
                    if weight >= 0.03:
                        missing_critical.append(hdr_name)
            details.append(f'HTTP: 安全头 {present}/{len(security_headers)} 项')
            if missing_critical:
                details.append(f'HTTP: 缺少关键安全头: {", ".join(missing_critical)}')
            suspicious_servers = ('nginx/', 'cloudflare', 'apache/', 'openresty',
                                  'microsoft-iis', 'python', 'simplehttp')
            if any(s in server for s in suspicious_servers):
                details.append(f'HTTP: 服务器类型正常')
            if resp.status_code >= 400:
                score += 0.08
                details.append(f'HTTP: ⚠️ 返回异常状态码 {resp.status_code}')
            if 'text/html' not in content_type and resp.status_code < 400:
                score += 0.05
                details.append(f'HTTP: ⚠️ 非页面内容类型({content_type[:40]})')
            redirect_chain = getattr(resp, 'history', None)
            if redirect_chain and len(redirect_chain) > 2:
                score += 0.08
                details.append(f'HTTP: ⚠️ 跳转链过长({len(redirect_chain)+1}次)')
        except requests.RequestException as e:
            details.append(f'HTTP: 请求异常 {str(e)[:50]}')
        except Exception as e:
            details.append(f'HTTP: 检测异常 {str(e)[:60]}')
        result = {'score': round(min(score, 1.0), 2), 'details': details}
        self._set_cache(url, 'http_headers', result)
        return result['score'], result['details']

    def _url_to_id(self, url):
        """
        将URL转换为VirusTotal URL ID格式。
        
        参数:
            url: URL字符串
            
        返回:
            str: Base64编码的URL ID
        """
        return base64.urlsafe_b64encode(url.encode()).decode().strip("=")

    def _extract_metadata_from_details(self, detail_lines):
        """
        从详细信息中提取元数据。
        
        参数:
            detail_lines: 详细信息列表
            
        返回:
            dict: 提取的元数据（ip, country, isp, title, server等）
        """
        metadata = {}
        for detail in detail_lines or []:
            text = str(detail or '').strip()
            if not text:
                continue
            cleaned = text.replace('🏳️', '').replace('🖥️', '').replace('📄', '').replace('🔗', '').strip()
            if ':' not in cleaned:
                continue
            key, value = cleaned.split(':', 1)
            key = key.strip()
            value = value.strip()
            if not value:
                continue
            if 'IP地址' in key or key == 'IP':
                metadata.setdefault('ip', value)
            elif '国家' in key:
                metadata.setdefault('country', value)
            elif '运营商' in key or 'ISP' in key or '组织' in key:
                metadata.setdefault('isp', value)
            elif '页面标题' in key or '标题' in key:
                metadata.setdefault('title', value)
            elif '服务器' in key:
                metadata.setdefault('server', value)
        return metadata

    def _merge_metadata(self, engine_details):
        """
        合并多个引擎的元数据。
        
        参数:
            engine_details: 各引擎的检测结果字典
            
        返回:
            dict: 合并后的元数据
        """
        metadata = {}
        for engine in ('ip_reputation', 'urlscan', 'virustotal', 'ssl_cert', 'dns_security', 'http_headers'):
            payload = engine_details.get(engine) or {}
            details = payload.get('details') or []
            for key, value in self._extract_metadata_from_details(details).items():
                metadata.setdefault(key, value)
        return metadata

    def _infer_engine_state(self, detail_lines, error_message=''):
        text = ' '.join(str(item or '') for item in (detail_lines or []))
        lowered = text.lower()
        lowered_error = str(error_message or '').lower()
        if '尚未收录' in text or '扫描超时' in text:
            return 'partial'
        if '检测超时' in text or 'timeout' in lowered or 'timed out' in lowered or '超时' in lowered_error:
            return 'timeout'
        if (
            '请求异常' in text
            or '网络连接失败' in text
            or '连接失败' in text
            or 'api 错误' in lowered
            or 'error' in lowered_error
            or 'exception' in lowered_error
        ):
            return 'failed'
        return 'success'

    def _make_engine_payload(self, engine, score, detail_list, elapsed, state=None, reason=''):
        normalized_state = str(state or self._infer_engine_state(detail_list, reason)).lower()
        reason_text = str(reason or '').strip()
        if not reason_text and detail_list:
            reason_text = str(detail_list[0] or '').strip()
        payload = {
            'label': ONLINE_ENGINE_LABELS.get(engine, engine),
            'score': float(score),
            'details': list(detail_list or []),
            'state': normalized_state,
            'status_text': ONLINE_STATE_LABELS.get(normalized_state, normalized_state),
            'elapsed': round(float(elapsed or 0.0), 3),
            'reason': reason_text,
        }
        return payload

    def _engine_health_entry(self, engine):
        return self._engine_health.setdefault(
            str(engine or ''),
            {
                'recent': [],
                'backoff_until': 0.0,
                'reason': '',
            },
        )

    def _engine_backoff_reason(self, engine):
        entry = self._engine_health_entry(engine)
        if float(entry.get('backoff_until', 0.0) or 0.0) > time.time():
            return str(entry.get('reason') or '近期连续超时，已暂时退避')
        return ''

    def _update_engine_health(self, engine, state):
        entry = self._engine_health_entry(engine)
        normalized_state = str(state or 'unknown').strip().lower()
        recent = list(entry.get('recent') or [])
        recent.append(normalized_state)
        if len(recent) > self._engine_health_window:
            recent = recent[-self._engine_health_window:]
        entry['recent'] = recent
        failure_count = sum(1 for item in recent[-3:] if item in ('timeout', 'failed'))
        if normalized_state == 'success':
            entry['backoff_until'] = 0.0
            entry['reason'] = ''
        elif failure_count >= self._engine_backoff_threshold:
            entry['backoff_until'] = time.time() + float(self._engine_backoff_seconds)
            entry['reason'] = f'最近 {len(recent[-3:])} 次检测中有 {failure_count} 次超时/失败，已临时退避'

    def _submit_engine_or_skip(self, future_to_engine, scores, details, engine, callback, *args):
        if not self.engines.get(engine, {}).get('enabled'):
            return
        backoff_reason = self._engine_backoff_reason(engine)
        if backoff_reason:
            details[engine] = self._make_engine_payload(
                engine,
                0.0,
                [f'{ONLINE_ENGINE_LABELS.get(engine, engine)} 已临时退避'],
                0.0,
                state='skipped',
                reason=backoff_reason,
            )
            scores[engine] = 0.0
            record_metric('online_engine', engine, 0.0, {'state': 'skipped', 'reason': 'backoff'})
            return
        future_to_engine[self.executor.submit(callback, *args)] = (engine, time.perf_counter())

    def _summarize_online_state(self, engine_payloads):
        states = [str((payload or {}).get('state') or 'success').lower() for payload in (engine_payloads or {}).values()]
        if states and all(state in ('failed', 'timeout') for state in states):
            return 'failed'
        if any(state in ('partial', 'timeout', 'failed', 'skipped') for state in states):
            return 'partial'
        return 'success'

    # ------------------ 并发检测 ------------------
    def check(self, url):
        """
        执行在线检测的主入口方法。
        
        参数:
            url: 待检测的URL
            
        返回:
            dict: 检测结果，包含以下字段：
                - url: 原始URL
                - domain: 域名
                - total_score: 加权总分
                - risk_level: 风险等级
                - engines: 各引擎详细结果
                - metadata: 合并的元数据
                - timestamp: 检测时间
                
        说明:
            使用线程池并发调用各检测引擎，
            根据配置的权重计算加权得分。
        """
        self._load_engine_config(force=False)

        url, error = normalize_user_url(url, default_scheme='http')
        if error:
            raise ValueError(error)

        parsed = urlparse(url)
        domain = parsed.netloc.lower().split(':')[0] if parsed.netloc else ''

        # 提交各检测任务到线程池
        scores = {}
        details = {}
        screenshot_url = None
        finished = set()
        future_to_engine = {}
        self._submit_engine_or_skip(future_to_engine, scores, details, 'google', self.check_google, url)
        self._submit_engine_or_skip(future_to_engine, scores, details, 'sucuri', self.check_sucuri, url)
        if domain:
            self._submit_engine_or_skip(future_to_engine, scores, details, 'ip_reputation', self.check_ip_reputation, domain)
        self._submit_engine_or_skip(future_to_engine, scores, details, 'urlscan', self.check_urlscan, url)
        self._submit_engine_or_skip(future_to_engine, scores, details, 'virustotal', self.check_virustotal, url)
        self._submit_engine_or_skip(future_to_engine, scores, details, 'ssl_cert', self.check_ssl, url)
        if domain:
            self._submit_engine_or_skip(future_to_engine, scores, details, 'dns_security', self.check_dns, url)
        self._submit_engine_or_skip(future_to_engine, scores, details, 'http_headers', self.check_http_headers, url)

        try:
            for future in as_completed(future_to_engine, timeout=self._online_timeout_seconds):
                engine, started_at = future_to_engine[future]
                finished.add(future)
                elapsed = time.perf_counter() - started_at
                try:
                    if engine == 'urlscan':
                        score, detail_list, screenshot = future.result()
                        if screenshot:
                            screenshot_url = screenshot
                    else:
                        score, detail_list = future.result()
                    scores[engine] = float(score)
                    details[engine] = self._make_engine_payload(engine, float(score), detail_list, elapsed)
                except Exception as e:
                    scores[engine] = 0.0
                    details[engine] = self._make_engine_payload(
                        engine,
                        0.0,
                        [f"{engine} 检测异常: {str(e)[:60]}"],
                        elapsed,
                        state='failed',
                        reason=str(e)[:120],
                    )
                self._update_engine_health(engine, details[engine]['state'])
                record_metric('online_engine', engine, elapsed, {'state': details[engine]['state']})
        except FuturesTimeoutError:
            pass

        # 处理超时任务
        for future, meta in future_to_engine.items():
            if future not in finished:
                engine, started_at = meta
                elapsed = time.perf_counter() - started_at
                future.cancel()
                scores[engine] = 0.0
                details[engine] = self._make_engine_payload(
                    engine,
                    0.0,
                    [f"{engine} 检测超时"],
                    elapsed,
                    state='timeout',
                    reason=f'在线预算 {self._online_timeout_seconds:.1f}s 内未返回',
                )
                self._update_engine_health(engine, 'timeout')
                record_metric('online_engine', engine, elapsed, {'state': 'timeout'})

        # 计算加权得分
        total_weight = 0.0
        weighted_score = 0.0
        for engine, score in scores.items():
            if engine in self.engines:
                weight = self.engines[engine]['weight']
                total_weight += weight
                weighted_score += score * weight

        total_score = weighted_score / total_weight if total_weight > 0 else 0.0

        # 多引擎高风险投票加成
        high_votes = sum(1 for s in scores.values() if s >= 0.72)
        if high_votes >= 2:
            total_score = min(1.0, total_score + 0.05)
        elif high_votes == 1 and total_score >= 0.40:
            total_score = min(1.0, total_score + 0.02)

        total_score = round(min(total_score, 1.0), 2)

        # 确定风险等级
        if total_score >= 0.72:
            risk = "高"
        elif total_score >= 0.48:
            risk = "中"
        elif total_score >= 0.22:
            risk = "低"
        else:
            risk = "正常"

        self._save_cache(force=False)
        metadata = self._merge_metadata(details)
        summary_state = self._summarize_online_state(details)
        summary = {
            'status': summary_state,
            'status_text': ONLINE_STATE_LABELS.get(summary_state, summary_state),
            'completed': sum(1 for payload in details.values() if payload.get('state') == 'success'),
            'partial': sum(1 for payload in details.values() if payload.get('state') == 'partial'),
            'failed': sum(1 for payload in details.values() if payload.get('state') == 'failed'),
            'timeout': sum(1 for payload in details.values() if payload.get('state') == 'timeout'),
            'skipped': sum(1 for payload in details.values() if payload.get('state') == 'skipped'),
            'budget_seconds': float(self._online_timeout_seconds),
        }

        return {
            'url': url,
            'domain': domain,
            'total_score': total_score,
            'risk_level': risk,
            'status': summary_state,
            'engines': details,
            'screenshot': screenshot_url,
            'metadata': metadata,
            'summary': summary,
        }


def main():
    """
    在线检测模块的命令行测试入口。
    
    用于独立运行在线检测模块进行测试。
    """
    print("=" * 60)
    print("[INFO] 在线检测模块 V5.3 - 并发优化版")
    print("=" * 60)

    detector = OnlineDetectorV5()
    print("\n[INFO] 引擎状态")
    for eng, cfg in detector.engines.items():
        status = "[ON] 已启用" if cfg['enabled'] else "[OFF] 已禁用"
        print(f"   {eng}: {status} (权重 {cfg['weight']})")

    while True:
        url = input("\n>>> ").strip()
        if url.lower() in ('q', 'quit'):
            break
        if not url:
            continue

        result = detector.check(url)
        print("\n" + "=" * 60)
        print(f"URL: {result['url']}")
        print(f"域名: {result['domain']}")
        print("-" * 60)
        for engine, data in result['engines'].items():
            print(f"{engine.upper()}: 得分 {data['score']}")
            for d in data['details'][:2]:
                print(f"   {d}")
        print("-" * 60)
        print(f"综合在线得分: {result['total_score']}")
        print(f"风险等级: {result['risk_level']}")
        print("=" * 60)


if __name__ == "__main__":
    main()

