
"""
动态行为分析模块

本模块实现基于页面行为分析的钓鱼链接检测功能，包括
- 使用Playwright无头浏览器捕获页面行
- 检测重定向、隐藏iframe、密码输入框等可疑行
- 分析第三方请求和可疑JavaScript代码
- 应用规则库进行风险评

当Playwright不可用时，降级使用requests库进行静态分析
"""

import json
import os
import re
import sqlite3
import time
import configparser
from urllib.parse import urlparse

import requests

CONFIG_FILE = os.path.join(os.path.dirname(__file__), 'config.ini')

# 检测Playwright是否可用
try:
    from playwright.sync_api import sync_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

# 数据库路
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')


class DynamicBehaviorAnalyzer:
    """
    动态行为分析器 - 基于页面行为的钓鱼链接检测
    
    该类通过模拟浏览器访问页面，捕获并分析页面行为：
    - 重定向链分析
    - 隐藏iframe检
    - 密码输入框与敏感词组合检
    - 键盘事件监听检
    - 数据外泄行为检
    
    优先使用Playwright进行动态分析，不可用时降级为requests静态分析
    """

    def __init__(self):
        """初始化动态行为分析器"""
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'Mozilla/5.0 Codex Behavior Analyzer'})
        self._playwright_timeout = self._load_playwright_timeout()

    def _load_playwright_timeout(self):
        """从配置文件加载Playwright超时设置"""
        timeout_ms = 9000
        if os.path.exists(CONFIG_FILE):
            try:
                config = configparser.ConfigParser()
                config.read(CONFIG_FILE, encoding='utf-8')
                if 'Resources' in config:
                    timeout_seconds = config.getint('Resources', 'playwright_timeout', fallback=9)
                    timeout_ms = max(5000, min(60000, timeout_seconds * 1000))
            except Exception:
                pass
        return timeout_ms

    def __enter__(self):
        """上下文管理器入口"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """上下文管理器出口，确保资源释放"""
        self.close()
        return False

    def close(self):
        """关闭分析器，释放所有资源"""
        if hasattr(self, 'session') and self.session is not None:
            try:
                self.session.close()
            except Exception:
                pass
            self.session = None

    def analyze(self, url):
        """
        执行动态行为分析的主入口方法
        
        参数:
            url: 待检测的URL
            
        返回:
            dict: 检测结果，包含以下字段
                - score: 风险得分
                - confidence: 置信
                - risk_level: 风险等级
                - browser_mode: 浏览器模式（playwright/requests
                - fingerprint: 页面指纹
                - events: 事件列表
                - rule_hits: 规则命中列表
        """
        try:
            snapshot = self._capture_behavior(url)
        except Exception as exc:
            snapshot = self._empty_snapshot(
                url,
                events=[
                    '行为分析已降级为容错模式',
                    f'行为抓取失败: {str(exc)[:80]}',
                ],
                confidence=0.22,
            )
        rules = self._apply_rules(snapshot)
        score = min(1.0, rules['score'])
        return {
            'score': round(score, 3),
            'confidence': round(snapshot.get('confidence', 0.55), 3),
            'risk_level': self._risk_from_score(score),
            'browser_mode': snapshot['mode'],
            'fingerprint': snapshot['fingerprint'],
            'events': snapshot['events'],
            'rule_hits': rules['hits'],
        }

    def _capture_behavior(self, url):
        """
        捕获页面行为快照
        
        参数:
            url: 待检测的URL
            
        返回:
            dict: 行为快照
            
        说明:
            优先使用Playwright进行动态捕获，
            失败时降级为requests静态分析
        """
        if HAS_PLAYWRIGHT:
            try:
                return self._capture_with_playwright(url)
            except requests.RequestException as exc:
                fallback = self._capture_with_requests(url)
                fallback['events'].append(f'Playwright 异常: {str(exc)[:80]}')
                return fallback
        return self._capture_with_requests(url)

    def _capture_with_playwright(self, url):
        """
        使用Playwright捕获页面行为
        
        参数:
            url: 待检测的URL
            
        返回:
            dict: 行为快照
            
        说明:
            使用无头Chromium浏览器访问页面，
            监控请求、重定向、表单等行为
        """
        requests_seen = []
        redirects = []
        events = []
        browser = None
        context = None
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    context = browser.new_context(ignore_https_errors=True)
                    page = context.new_page()
                    page.on('request', lambda req: requests_seen.append(req.url))
                    page.on('framenavigated', lambda frame: redirects.append(frame.url))
                    page.goto(url, wait_until='networkidle', timeout=self._playwright_timeout)
                    html = page.content()
                    form_count = page.locator('form').count()
                    iframe_count = page.locator('iframe').count()
                    password_count = page.locator("input[type='password']").count()
                    hidden_iframe = page.locator("iframe[style*='display:none'], iframe[width='0']").count()
                finally:
                    if context is not None:
                        try:
                            context.close()
                        except Exception:
                            pass
                    if browser is not None:
                        try:
                            browser.close()
                        except Exception:
                            pass
        except Exception as e:
            fallback = self._capture_with_requests(url)
            fallback['events'].append(f'Playwright error: {str(e)[:80]}')
            return fallback
        fingerprint = self._build_fingerprint(url, html, requests_seen, redirects, form_count, iframe_count, password_count, hidden_iframe)
        return {
            'mode': 'playwright',
            'html': html,
            'requests': requests_seen,
            'redirects': redirects,
            'events': events,
            'fingerprint': fingerprint,
            'form_count': form_count,
            'iframe_count': iframe_count,
            'password_count': password_count,
            'hidden_iframe_count': hidden_iframe,
            'confidence': 0.82,
        }

    def _empty_snapshot(self, url, events=None, confidence=0.28):
        normalized_url = str(url or '').strip()
        redirects = [normalized_url] if normalized_url else []
        requests_seen = [normalized_url] if normalized_url else []
        fingerprint = self._build_fingerprint(normalized_url, '', requests_seen, redirects, 0, 0, 0, 0)
        return {
            'mode': 'requests',
            'html': '',
            'requests': requests_seen,
            'redirects': redirects,
            'events': list(events or ['降级模式运行']),
            'fingerprint': fingerprint,
            'form_count': 0,
            'iframe_count': 0,
            'password_count': 0,
            'hidden_iframe_count': 0,
            'confidence': confidence,
        }

    def _capture_with_requests(self, url):
        """
        使用requests捕获页面信息（降级模式）
        
        参数:
            url: 待检测的URL
            
        返回:
            dict: 行为快照
            
        说明:
            当Playwright不可用时使用此方法，
            只能进行静态HTML分析，无法捕获动态行为
        """
        events = ['降级模式运行']
        confidence = 0.58
        request_kwargs = {'timeout': 6, 'allow_redirects': True}
        try:
            resp = self.session.get(url, **request_kwargs)
        except requests.exceptions.SSLError as exc:
            try:
                requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]
            except Exception:
                pass
            try:
                resp = self.session.get(url, verify=False, **request_kwargs)
            except requests.RequestException as retry_exc:
                return self._empty_snapshot(
                    url,
                    events=events + [
                        f'SSL证书校验失败: {str(exc)[:80]}',
                        f'兼容抓取仍失 {str(retry_exc)[:80]}',
                    ],
                    confidence=0.22,
                )
            events.append(f'SSL证书校验失败，已切换兼容抓取: {str(exc)[:80]}')
            confidence = 0.46
        except requests.RequestException as exc:
            return self._empty_snapshot(
                url,
                events=events + [f'请求失败: {str(exc)[:80]}'],
                confidence=0.22,
            )
        html = resp.text[:500000]
        redirects = [item.url for item in resp.history] + [resp.url]
        requests_seen = [resp.url]
        form_count = html.lower().count('<form')
        iframe_count = html.lower().count('<iframe')
        password_count = html.lower().count("type=\"password\"") + html.lower().count("type='password'")
        hidden_iframe = len(re.findall(r'<iframe[^>]+(?:display\s*:\s*none|width\s*=\s*["\']?0)', html, flags=re.I))
        fingerprint = self._build_fingerprint(url, html, requests_seen, redirects, form_count, iframe_count, password_count, hidden_iframe)
        return {
            'mode': 'requests',
            'html': html,
            'requests': requests_seen,
            'redirects': redirects,
            'events': events,
            'fingerprint': fingerprint,
            'form_count': form_count,
            'iframe_count': iframe_count,
            'password_count': password_count,
            'hidden_iframe_count': hidden_iframe,
            'confidence': confidence,
        }

    def _build_fingerprint(self, url, html, requests_seen, redirects, form_count, iframe_count, password_count, hidden_iframe):
        """
        构建页面指纹
        
        参数:
            url: URL
            html: HTML内容
            requests_seen: 请求列表
            redirects: 重定向列
            form_count: 表单数量
            iframe_count: iframe数量
            password_count: 密码输入框数
            hidden_iframe: 隐藏iframe数量
            
        返回:
            list: 页面指纹向量
        """
        host = urlparse(url).netloc.lower()
        third_party = 0
        for req_url in requests_seen:
            req_host = urlparse(req_url).netloc.lower()
            if req_host and host and req_host != host and not req_host.endswith(host):
                third_party += 1
        suspicious_js = sum(1 for token in ('fetch(', 'XMLHttpRequest', 'localStorage', 'sessionStorage', 'atob(', 'keydown', 'keyup') if token.lower() in html.lower())
        return [
            min(len(requests_seen), 30),
            min(len(redirects), 10),
            min(third_party, 20),
            form_count,
            iframe_count,
            password_count,
            hidden_iframe,
            suspicious_js,
        ]

    def _apply_rules(self, snapshot):
        """
        应用行为规则进行风险评估
        
        参数:
            snapshot: 行为快照
            
        返回:
            dict: 规则评估结果，包含score和hits字段
            
        说明:
            检测规则包括：
            - 多次重定
            - 隐藏iframe
            - 密码框与敏感词组
            - 键盘事件监听
            - 数据外泄行为
        """
        html = snapshot['html'].lower()
        redirects = snapshot['redirects']
        hits = []
        score = 0.0
        if len(set(redirects)) >= 3:
            score += 0.22
            hits.append('检测到可疑重定')
        if snapshot['hidden_iframe_count'] > 0:
            score += 0.2
            hits.append('检测到隐藏iframe嵌入')
        if snapshot['password_count'] > 0 and any(word in html for word in ('wallet', 'bank', 'otp', 'verify', 'login')):
            score += 0.2
            hits.append('检测到密码输入框与敏感词组')
        if any(word in html for word in ('keydown', 'addEventListener("keypress"', 'document.onkeypress')):
            score += 0.18
            hits.append('检测到键盘事件监听')
        if any(word in html for word in ('beacon', 'navigator.sendbeacon', 'webhook', 'telegram', 'discord.com/api/webhooks')):
            score += 0.16
            hits.append('检测到数据外泄行为')
        if sum(snapshot['fingerprint'][2:4]) > 12:
            score += 0.08
            hits.append('检测到可疑脚本/外部请求')
        return {'score': score, 'hits': hits}

    def _risk_from_score(self, score):
        """
        根据得分确定风险等级
        
        参数:
            score: 风险得分
            
        返回:
            str: 风险等级（高/正常
        """
        if score >= 0.65:
            return '高'
        if score >= 0.35:
            return '中'
        if score >= 0.15:
            return '低'
        return '正常'
