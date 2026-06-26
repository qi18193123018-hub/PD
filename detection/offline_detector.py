"""Offline detector module.
Local phishing detection rules without network dependency.

Rules are loaded from the local database.
"""
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import configparser
import difflib
import json
import logging
import math
import os
import re
import sqlite3
import threading
from datetime import datetime
from urllib.parse import unquote, urlparse

_logger = logging.getLogger(__name__)

TRUSTED_BASELINE_DOMAINS = {
    'adobe.com',
    'adobe.io',
    'aaplimg.com',
    'amazonaws.com',
    'example.com',
    'facebook.com',
    'github.com',
    'openai.com',
    'baidu.com',
    'icloud.com',
    'instagram.com',
    'linkedin.com',
    'cloudfront.net',
    'microsoft.com',
    'google.com',
    'googleapis.com',
    'googleusercontent.com',
    'amazon.com',
    'apple.com',
    'paypal.com',
    'americanexpress.com',
    'amex.com',
    'battle.net',
    'bankofamerica.com',
    'chase.com',
    'comcast.net',
    'edgekey.net',
    'live.com',
    'netflix.com',
    'natwest.com',
    'office.com',
    'office.net',
    'outlook.com',
    'qq.com',
    'runescape.com',
    'snapchat.com',
    'steampowered.com',
    'steamcommunity.com',
    'telegram.org',
    'whatsapp.com',
    'windows.net',
    'wellsfargo.com',
    'alibaba.com',
    'alibaba-inc.com',
    'alipay.com',
    'aliyun.com',
    'taobao.com',
    'tmall.com',
    '1688.com',
    'jd.com',
    'jd.hk',
    'tencent.com',
    'qq.com',
    'weixin.com',
    'wechat.com',
    'tenpay.com',
    'bytedance.com',
    'douyin.com',
    'toutiao.com',
    'meituan.com',
    'dianping.com',
    'ele.me',
    'pinduoduo.com',
    'didiglobal.com',
    'didaxiaochengxu.com',
    'xiaohongshu.com',
    'xhslink.com',
    'bilibili.com',
    'bilivideo.com',
    'zhihu.com',
    'sina.com.cn',
    'sina.com',
    'weibo.com',
    'sohu.com',
    '163.com',
    '126.com',
    'netease.com',
    'ctrip.com',
    'trip.com',
    'tongcheng.com',
    'cncn.com',
    'unionpay.com',
    '95516.com',
    'icbc.com.cn',
    'ccb.com',
    'boc.cn',
    'abc.com.cn',
    'bankcomm.com',
    'psbc.com',
    'cmbchina.com',
    'cib.com.cn',
    'citibank.com.cn',
    'spdb.com.cn',
    'chinaconstructionbank.com',
}
MULTIPART_PUBLIC_SUFFIXES = {
    'ac.uk', 'co.in', 'co.jp', 'co.kr', 'co.nz', 'co.uk', 'com.au', 'com.br',
    'com.cn', 'com.hk', 'com.mx', 'com.tw', 'gov.uk', 'net.au', 'ne.jp',
    'or.jp', 'org.au', 'org.uk',
}
TRUSTED_INFRASTRUCTURE_SUFFIXES = {
    'akadns.net',
    'amazonaws.com',
    'amazonvideo.com',
    'apple-dns.net',
    'aaplimg.com',
    'blob.core.windows.net',
    'cloudfront.net',
    'fastly-edge.com',
    'edgekey.net',
    'fastly.net',
    'adobe.io',
    'googleapis.com',
    'googleusercontent.com',
    'office.net',
    'officeapps.live.com',
    'core.windows.net',
    'smartadserver.com',
}
GENERIC_SECURITY_KEYWORDS = {
    'secure',
    'login',
    'verify',
    'account',
    'update',
    'bank',
    'billing',
    'confirm',
    'password',
    'payment',
    'security',
    'signin',
    'support',
    'wallet',
}
NOISY_GENERIC_KEYWORDS = {
    'amp', 'app', 'asset', 'assets', 'banner', 'banners', 'cache', 'content', 'css',
    'cloud', 'club', 'doc', 'docs', 'fastly', 'file', 'files', 'home', 'hosted',
    'html', 'htm', 'image', 'images', 'img', 'link', 'media', 'myqcloud', 'plus',
    'prod',
    'include', 'includes', 'index', 'js', 'module', 'modules', 'page', 'php', 'plugin',
    'plugins', 'script', 'site', 'static', 'style', 'styles', 'test', 'theme', 'themes',
    'upload', 'uploads',
    'view', 'views', 'wp-content', 'wp-includes',
}
FREE_HOSTING_SUFFIXES = {
    '000webhostapp.com', '0fees.net', '3owl.com', 'addr.com', 'angelfire.com', 'awardspace.com',
    'appspot.com', 'blogspot.com', 'blogspot.de', 'blogspot.hr', 'blogspot.md',
    'firebaseapp.com', 'freehostia.com', 'github.io',
    'gitbook.io', 'godaddysites.com', 'myvnc.com', 'netlify.app', 'plesk.page',
    'rcomhost.com', 'replit.dev',
    'servebbs.org', 'tripod.com', 'uphero.com',
    'pages.dev', 'square.site', 'vercel.app', 'web.app', 'weebly.com', 'weeblysite.com',
    'workers.dev', 'wixsite.com',
    'yolasite.com',
}
SUSPICIOUS_FILE_EXTENSIONS = {
    '.apk', '.bat', '.cmd', '.exe', '.hta', '.jar', '.js', '.lnk', '.msi', '.ps1', '.scr', '.vbs',
}
SUSPICIOUS_PATH_MARKERS = {
    '_login-run', '_login-submit', 'account', 'auth', 'authenticate', 'billing', 'cmd',
    'confirm', 'dispatch', 'invoice', 'login', 'loginform', 'password', 'promo', 'promocao',
    'cadastre',
    'recover', 'registration', 'reset', 'restore', 'secure', 'security', 'signin', 'ssl',
    'survey', 'unlock', 'update', 'validate', 'verification', 'verify', 'verifyuser',
    'wallet', 'webscr', 'webscr_prim', 'winner',
}
COMPROMISED_PATH_MARKERS = {
    '.css', 'assets', 'banner', 'banners', 'docs', 'images', 'img', 'includes', 'internexo',
    'plugins', 'static', 'templates_c', 'themes', 'uploads', 'wp-content', 'wp-includes',
}
LEGACY_PHISHING_PATH_PATTERNS = {
    '/.css/', '/login_emp.php', '/login_part.php', '/index_tab_part.php',
    '/loginbiometrico/', '/secure-listings-redirect/', '/ebaymotors/pages/signin.php',
    '/templates_c/', '/indexpagamento.html', '/registrationwallsignin/',
    '/wellsfargobankonline/', '/hongleongconnect.my/', '/asb_fastnet/',
    '/woolworths_customer_survery.html',
}
SAFE_ASSET_EXTENSIONS = {
    '.bmp', '.css', '.gif', '.ico', '.jpeg', '.jpg', '.js', '.map', '.png', '.svg',
    '.ttf', '.webp', '.woff', '.woff2',
}
BRAND_KEYWORDS = {
    'adobe', 'aol', 'amex', 'amazon', 'americanexpress', 'apple', 'bankofamerica', 'battle',
    'battle.net', 'bpostale', 'chase', 'cielo', 'comcast', 'commbank', 'craigslist', 'ebay',
    'ebaymotors', 'facebook', 'google', 'hongleong', 'icloud', 'instagram', 'jcb',
    'juno', 'huntington', 'keybank', 'linkedin', 'microsoft', 'natwest', 'netflix', 'nintendo',
    'office', 'omakanta', 'outlook', 'paypal', 'pichincha', 'playstation', 'qq', 'rbs', 'runescape',
    'saison', 'smbc', 'snapchat', 'steam', 'taobao', 'telegram', 'wechat', 'weixin',
    'wellsfargo', 'whatsapp', 'woolworths', 'allegro', 'swisscom', 'tangerine', 'usps',
}
SUSPICIOUS_DOMAIN_PHRASES = {
    'lgdoorindoor',
    'selected-winner',
    'alibabatradeshow',
}
BRAND_CONTEXT_TOKENS = GENERIC_SECURITY_KEYWORDS | {
    'auth', 'card', 'center', 'confirm', 'customer', 'id', 'online', 'pay',
    'payment', 'portal', 'service', 'signin', 'sso', 'support', 'wallet',
}
EMBEDDED_AUTH_FRAGMENTS = {
    'account', 'auth', 'bank', 'bnk', 'billing', 'card', 'confirm', 'credential', 'invoice',
    'login', 'mail', 'mailbox', 'password', 'pay', 'payment', 'portal', 'secure',
    'security', 'signin', 'support', 'token', 'unlock', 'update', 'validate',
    'verification', 'verify', 'wallet', 'webmail',
}
SAFE_SERVICE_TOKENS = {
    'ad', 'ads', 'api', 'app', 'archive', 'asset', 'assets', 'audio', 'cache', 'cdn', 'cloud',
    'content', 'cookie', 'dealer', 'edge', 'fastly', 'hosted', 'image', 'images', 'img',
    'js', 'map', 'match', 'media', 'nav', 'prod', 'public', 'script', 'service', 'site',
    'smartscreen', 'static', 'tls', 'video',
}
SAFE_HOST_LABEL_FRAGMENTS = {
    'akamai', 'archive', 'asset', 'audio', 'cache', 'cdn', 'cloud', 'cookie', 'dealer',
    'fastly', 'image', 'images', 'instagram', 'map', 'match', 'media', 'microsoft', 'nav',
    'public', 'screen', 'service', 'smart', 'spotify', 'static', 'tls', 'video',
}
HIGH_SIGNAL_SHORT_KEYWORDS = {'qq', 'jcb'}
SAFE_WHITELIST_PREFIXES = {
    'www', 'm', 'mail', 'docs', 'doc', 'news', 'help', 'support', 'static', 'cdn',
    'api', 'wenku', 'open', 'developer', 'developers',
}
MAX_WHITELIST_SIMILARITY_POOL = 320
VISUAL_CHAR_SUBSTITUTIONS = str.maketrans({
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '4': 'a',
    '5': 's',
    '7': 't',
    '8': 'b',
    '9': 'g',
    '@': 'a',
    '$': 's',
    '!': 'i',
})
KEYWORD_VARIANT_SUBSTITUTIONS = {
    'a': ('4', '@'),
    'b': ('8',),
    'e': ('3',),
    'g': ('9',),
    'i': ('1', 'l'),
    'l': ('1', 'i'),
    'o': ('0',),
    's': ('5', '$'),
    't': ('7',),
    'y': ('1',),
    'z': ('2',),
}
SUPPLEMENTAL_KEYWORD_CATEGORIES = (
    {
        'name': '账户相关',
        'weight': 0.76,
        'terms': (
            'login', 'signin', 'sign in', 'sign-in', 'log in', 'auth', 'authenticate',
            'authentication', 'authorized', 'authorization', 'account', 'accounts',
            'acct', 'profile', 'profiles', 'settings', 'preferences', 'user center',
            'member center', 'member area', 'dashboard', 'password', 'pwd', 'passwd',
            'passcode', 'secret', 'credential', 'credentials', 'verify', 'verified',
            'verification', 'validate', 'validation', 'confirm', 'confirmation',
            'verifyaccount', 'account verify', 'identity verify', 'identity verification',
            'update', 'renew', 'reactivate', 'restore', 'unlock', 'reset password',
            'recover account', 'security check', 'security verification',
            '账户', '账号', '帐户', '个人中心', '会员中心', '登录', '登入', '登陆', '登錄',
            '登录验证', '账号验证', '账户验证', '身份验证', '实名认证', '二次验证',
            '口令', '密码', '密码验证', '密码确认', '安全验证', '资料更新', '账户恢复',
            '账号恢复', '重新激', '恢复访问', '解锁账户', '重置密码', '校验身份', '核验账户'
        ),
        'variant_terms': (
            'login', 'signin', 'account', 'password', 'credential', 'verify',
            'validate', 'confirm', 'reactivate', 'restore'
        ),
    },
    {
        'name': '金融相关',
        'weight': 0.82,
        'terms': (
            'payment', 'pay', 'billing', 'bill', 'invoice', 'receipt', 'checkout',
            'bank', 'banking', 'transfer', 'wire transfer', 'transaction', 'remittance',
            'card', 'cardnumber', 'credit', 'debit', 'cvv', 'security code',
            'refund', 'refundorder', 'chargeback', 'money', 'fund', 'funds',
            'wallet', 'walletverify', 'deposit', 'withdraw', 'withdrawal',
            'crypto', 'bitcoin', 'ethereum', 'usdt', 'coinbase', 'binance',
            '支付', '付款', '账单', '帳單', '发票', '票据', '收据', '银行',
            '信用', '借记', '卡号', '卡片验证', '转账', '汇款', '交易', '交易验证',
            '退款', '退款订单', '资金', '余额', '余额不足', '钱包', '电子钱包',
            '加密货币', '比特币', '以太坊', '充值', '提现', '到账', '税费', '清算'
        ),
        'variant_terms': (
            'payment', 'billing', 'invoice', 'bank', 'transfer', 'transaction',
            'card', 'credit', 'debit', 'refund', 'wallet', 'bitcoin', 'ethereum'
        ),
    },
    {
        'name': '紧急通知',
        'weight': 0.80,
        'terms': (
            'urgent', 'urgently', 'immediately', 'action required', 'act now',
            'account suspended', 'verify now', 'important', 'critical',
            'attention required', 'security alert', 'suspicious activity',
            'verify your identity', 'confirm now', 'respond immediately',
            'limited access', 'unauthorized activity', 'risk alert',
            'notice', 'final notice', 'last warning', 'deadline',
            '紧急', '紧急处理', '立即处理', '立刻验证', '马上验证', '限时', '限时处理',
            '重要通知', '最后提', '风险提醒', '安全提醒', '可疑活动', '异常活动',
            '账户已暂停', '账号已暂停', '请立即验证', '立即确认', '身份待验证',
            '存在风险', '高危提醒', '截止时间', '最后期', '需立即操作', '操作超时'
        ),
        'variant_terms': (
            'urgent', 'immediately', 'actionrequired', 'verifynow', 'important',
            'critical', 'securityalert', 'suspiciousactivity'
        ),
    },
    {
        'name': '品牌仿冒',
        'weight': 0.90,
        'terms': (
            'paypal', 'amazon', 'bankofamerica', 'microsoft', 'google', 'facebook',
            'apple', 'netflix', 'chase', 'adobe', 'linkedin', 'instagram',
            'telegram', 'whatsapp', 'outlook', 'office', 'icloud', 'steam',
            'battle.net', 'americanexpress', 'wellsfargo', 'qq', 'taobao',
            '微信', '微软', '谷歌', '苹果', '脸书', '贝宝', '亚马', '奈飞',
            '领英', '电报', 'WhatsApp', '网银', '招商银行', '建设银行', '工商银行'
        ),
        'variant_terms': (
            'paypal', 'amazon', 'bankofamerica', 'microsoft', 'google', 'facebook',
            'apple', 'netflix', 'chase', 'adobe', 'linkedin', 'instagram',
            'telegram', 'whatsapp', 'outlook', 'office', 'icloud', 'steam'
        ),
    },
    {
        'name': '诱惑',
        'weight': 0.66,
        'terms': (
            'free', 'gift', 'giftcard', 'prize', 'winner', 'lottery', 'won',
            'congratulations', 'selected', 'you have been selected', 'click here',
            'claim now', 'get now', 'limited time', 'offer', 'deal', 'discount',
            'bonus', 'reward', 'exclusive', 'promotion', 'coupon', 'promo code',
            '免费', '礼品', '奖品', '中奖', '中奖通知', '恭喜', '恭喜', '点击领取',
            '立即领取', '限时优惠', '折扣', '优惠', '活动奖励', '专属福利', '大奖',
            '现金红包', '返现', '返利', '领取奖励', '立即获取', '抽奖'
        ),
        'variant_terms': (
            'free', 'gift', 'prize', 'winner', 'lottery', 'claimnow',
            'limitedtime', 'discount', 'bonus', 'reward'
        ),
    },
    {
        'name': '技术伪',
        'weight': 0.54,
        'terms': (
            'secure', 'ssl', 'tls', 'verified', 'trusted', 'trusted verify',
            'server verify', 'hosting verify', 'cloud secure', 'domain verify',
            'dns verify', 'ip check', 'redirect', 'redirect verify', 'proxy auth',
            'vpn verify', 'certificate update', 'security certificate',
            '安全连接', '可信站点', '可信验证', '安全证书', '证书更新', '域名校验',
            '域名验证', '服务器验证', '云安全', '主机验证', 'DNS校验', 'IP检测',
            '重定向验证', '代理验证', 'VPN认证', '通道加密', '安全网关'
        ),
        'variant_terms': (
            'secure', 'verified', 'trusted', 'ssl', 'dns', 'redirect', 'proxy', 'vpn'
        ),
    },
)
SUPPLEMENTAL_KEYWORD_COMBINATIONS = (
    ('verify', 'account'),
    ('verify', 'identity'),
    ('verify', 'payment'),
    ('verify', 'wallet'),
    ('security', 'alert'),
    ('security', 'check'),
    ('login', 'secure'),
    ('login', 'update'),
    ('billing', 'update'),
    ('bank', 'verify'),
    ('card', 'verify'),
    ('crypto', 'wallet'),
    ('gift', 'claim'),
    ('limited', 'offer'),
    ('urgent', 'verify'),
    ('account', 'suspended'),
    ('identity', 'confirm'),
    ('dns', 'verify'),
    ('proxy', 'auth'),
    ('vpn', 'verify'),
    ('安全', '验证'),
    ('身份', '验证'),
    ('账号', '恢复'),
    ('账户', '暂停'),
    ('立即', '验证'),
    ('限时', '领取'),
    ('支付', '验证'),
    ('银行', '验证'),
    ('钱包', '验证'),
    ('证书', '更新'),
)

# 尝试导入fuzzywuzzy库用于模糊字符串匹配
try:
    from fuzzywuzzy import fuzz
    HAS_FUZZY = True
except ImportError:
    HAS_FUZZY = False
    _logger.warning('fuzzywuzzy is not installed, similarity fallback will use difflib')

# 数据库和配置文件路径
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
CONFIG_FILE = os.path.join(os.path.dirname(__file__), 'config.ini')


def _serialize_feature_meta(title='', reason=''):
    payload = {}
    if str(title or '').strip():
        payload['title'] = str(title).strip()
    if str(reason or '').strip():
        payload['reason'] = str(reason).strip()
    if not payload:
        return None
    return json.dumps(payload, ensure_ascii=False)


def _default_whitelist_reason(domain):
    domain = str(domain or '').strip().lower()
    if not domain:
        return '系统基线白名'
    if domain in TRUSTED_INFRASTRUCTURE_SUFFIXES or any(domain.endswith(f'.{suffix}') for suffix in TRUSTED_INFRASTRUCTURE_SUFFIXES):
        return '系统基线白名单：可信基础设施或官方云服务'
    return '系统基线白名单：官方可信站点'


class OfflineDetector:
    """
    离线钓鱼链接检测器    
    该类实现不依赖网络的钓鱼链接检测，通过以下维度进行分析    1. 关键词检测：检查URL中是否包含钓鱼关键词
    2. 相似度检测：检查域名是否与知名品牌域名相似
    3. 正则检测：检查URL是否匹配可疑的正则模    4. 特征检测：分析域名的结构特    
    所有检测规则从本地SQLite数据库加载，支持动态更新"    """
    
    def __init__(self):
        """
        初始化离线检测器        
        初始化过程包括：
        - 设置特征数据结构
        - 初始化缓存和        - 加载配置文件
        """
        # 特征数据存储
        self.keywords = []              # 关键词列[(keyword, weight), ...]
        self.whitelist = []             # 白名单域名列[(domain, weight), ...]
        self.regex_patterns = []        # 正则模式列表 [(pattern, weight), ...]
        self.keyword_lookup = []        # 小写关键词查找表
        self.keyword_category_map = {}  # 关键-> 分类
        self.whitelist_domains = []     # 小写白名单域名列表
        self.whitelist_set = set()      # 白名单集合，用于快速查询
        self.whitelist_by_tld = {}      # 按顶级域名分组的白名单
        self.compiled_regex = []        # 编译后的正则表达式列表
        self.trusted_domains = set()
        self.blacklist_urls = set()     # 黑名单URL集合
        self.blacklist_domains = set()  # 黑名单域名集合
        self.whitelist_meta = {}
        self.blacklist_url_meta = {}
        self.blacklist_domain_meta = {}
        
        # 配置参数
        self.similarity_threshold = 0.8  # 相似度阈        
        # 缓存
        self._similarity_cache = {}      # 相似度计算结果缓存
        self._cache_lock = threading.Lock()

        # 加载状态
        self._features_loaded = False    # 特征是否已加载
        self._features_lock = threading.Lock()
        self.supplemental_keyword_count = 0
        self._load_config()

    def _load_config(self):
        """
        从配置文件加载检测参数        
        读取config.ini中的Detection部分，获取相似度阈值等参数"        """
        if not os.path.exists(CONFIG_FILE):
            return
        config = configparser.ConfigParser()
        config.read(CONFIG_FILE, encoding='utf-8')
        if 'Detection' in config:
            self.similarity_threshold = float(config.get('Detection', 'similarity_threshold', fallback=0.8))

    def _load_features(self):
        """
        从数据库加载检测特征        
        加载内容包括"        - 钓鱼关键词（feature_type='keyword'        - 白名单域名（feature_type='domain'且risk_weight<0        - 正则模式（feature_type='regex'        """
        if self._features_loaded:
            return
        if not os.path.exists(DB_PATH):
            raise FileNotFoundError(f'Database file not found: {DB_PATH}')

        ensure_builtin_offline_library_seeded(DB_PATH)

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        # 加载关键字
        cursor.execute(
            '''
            SELECT feature_value, risk_weight
            FROM feature_library
            WHERE feature_type = 'keyword' AND risk_weight > 0
            '''
        )
        self.keywords = [(row[0], row[1]) for row in cursor.fetchall()]

        # 加载白名单域名
        cursor.execute(
            '''
            SELECT feature_value, risk_weight, description
            FROM feature_library
            WHERE feature_type = 'domain' AND risk_weight < 0
            '''
        )
        whitelist_rows = cursor.fetchall()
        self.whitelist = [(row[0], abs(row[1])) for row in whitelist_rows]
        self.whitelist_meta = {
            str(row[0]).lower(): self._parse_feature_description(row[2])
            for row in whitelist_rows
            if str(row[0]).strip()
        }

        # 加载正则模式
        cursor.execute(
            '''
            SELECT feature_value, risk_weight
            FROM feature_library
            WHERE feature_type = 'regex'
            '''
        )
        self.regex_patterns = [(row[0], row[1]) for row in cursor.fetchall()]

        # 加载黑名单URL（完整URL匹配）
        cursor.execute(
            '''
            SELECT feature_value, description
            FROM feature_library
            WHERE feature_type = 'blacklist_url'
            '''
        )
        blacklist_url_rows = cursor.fetchall()
        self.blacklist_urls = {str(row[0]).lower().rstrip('/') for row in blacklist_url_rows}
        self.blacklist_url_meta = {
            str(row[0]).lower().rstrip('/'): self._parse_feature_description(row[1])
            for row in blacklist_url_rows
            if str(row[0]).strip()
        }

        # 加载黑名单域名（域名匹配）
        cursor.execute(
            '''
            SELECT feature_value, description
            FROM feature_library
            WHERE feature_type = 'blacklist_domain'
            '''
        )
        blacklist_domain_rows = cursor.fetchall()
        self.blacklist_domains = {str(row[0]).lower() for row in blacklist_domain_rows}
        self.blacklist_domain_meta = {
            str(row[0]).lower(): self._parse_feature_description(row[1])
            for row in blacklist_domain_rows
            if str(row[0]).strip()
        }

        conn.close()

        # 构建查找表
        merged_keywords = {}
        merged_keyword_categories = {}
        for keyword, weight in self.keywords:
            normalized = str(keyword).lower().strip()
            if not normalized:
                continue
            merged_keywords[normalized] = max(float(weight), merged_keywords.get(normalized, 0.0))
            merged_keyword_categories.setdefault(normalized, set()).add('基础规则')

        supplemental_keywords, supplemental_category_map = self._build_supplemental_keywords()
        self.supplemental_keyword_count = len(supplemental_keywords)
        for keyword, weight in supplemental_keywords:
            normalized = str(keyword).lower().strip()
            if not normalized:
                continue
            merged_keywords[normalized] = max(float(weight), merged_keywords.get(normalized, 0.0))
            for category_name in supplemental_category_map.get(normalized, ()):
                merged_keyword_categories.setdefault(normalized, set()).add(category_name)

        self.keyword_lookup = sorted(
            merged_keywords.items(),
            key=lambda item: (-float(item[1]), -len(item[0]), item[0]),
        )
        self.keyword_category_map = {
            keyword: sorted(categories)
            for keyword, categories in merged_keyword_categories.items()
        }
        self.whitelist_domains = [(str(d).lower(), float(w)) for d, w in self.whitelist]
        existing_whitelist = {domain for domain, _ in self.whitelist_domains}
        for domain in sorted(TRUSTED_BASELINE_DOMAINS):
            if domain not in existing_whitelist:
                self.whitelist_domains.append((domain, 1.0))
            self.whitelist_meta.setdefault(
                domain,
                self._parse_feature_description(_serialize_feature_meta(reason=_default_whitelist_reason(domain))),
            )
        self.whitelist_set = {domain for domain, _ in self.whitelist_domains}
        self.trusted_domains = set(self.whitelist_set) | set(TRUSTED_BASELINE_DOMAINS)
        
        # 按顶级域名分组白名单，加速相似度检测
        self.whitelist_by_tld = {}
        for domain, weight in self.whitelist_domains:
            tld = domain.rsplit('.', 1)[-1] if '.' in domain else ''
            self.whitelist_by_tld.setdefault(tld, []).append((domain, weight))

        # 编译正则表达        self.compiled_regex = []
        for pattern, weight in self.regex_patterns:
            try:
                self.compiled_regex.append((re.compile(pattern, re.IGNORECASE), float(weight), pattern))
            except re.error:
                continue

        self._features_loaded = True
        print(
            f'[INFO] offline features loaded: keywords={len(self.keywords)}, '
            f'supplemental_keywords={self.supplemental_keyword_count}, '
            f'whitelist={len(self.whitelist)}, regex={len(self.compiled_regex)}, '
            f'blacklist_urls={len(self.blacklist_urls)}, blacklist_domains={len(self.blacklist_domains)}'
        )

    def ensure_features_loaded(self):
        """确保特征数据已加载，支持线程安全的延迟加载"""
        if self._features_loaded:
            return
        with self._features_lock:
            if self._features_loaded:
                return
            self._load_features()

    def preload_features(self):
        """预加载特征数据，用于启动时预热"""
        self.ensure_features_loaded()

    def extract_domain(self, url):
        """
        从URL中提取域名        
        参数:
            url: 完整的URL字符            
        返回:
            str: 提取的域名（小写"        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc or parsed.path
            if ':' in domain:
                domain = domain.split(':', 1)[0]
            return domain.lower().strip()
        except (ValueError, AttributeError):
            return str(url).lower().strip()

    def _keyword_search_text(self, url):
        try:
            parsed = urlparse(url)
        except (ValueError, AttributeError):
            return str(url).lower()
        if not parsed.scheme and not parsed.netloc:
            return str(url).lower()
        parts = [parsed.netloc, parsed.path, parsed.params, parsed.query, parsed.fragment]
        search_text = ' '.join(unquote(str(part)).lower() for part in parts if part)
        return search_text or str(url).lower()

    @staticmethod
    def _base_domain(domain):
        value = str(domain or '').lower().strip('.')
        if not value:
            return ''
        parts = [part for part in value.split('.') if part]
        if len(parts) >= 3:
            public_suffix = '.'.join(parts[-2:])
            if public_suffix in MULTIPART_PUBLIC_SUFFIXES:
                return '.'.join(parts[-3:])
        if len(parts) >= 2:
            return '.'.join(parts[-2:])
        return value

    @staticmethod
    def _tokenize_url_text(text):
        return [token for token in re.split(r'[^a-z0-9._-]+', str(text or '').lower()) if token]

    @staticmethod
    def _max_consonant_run(text):
        max_run = 0
        current = 0
        for ch in str(text or '').lower():
            if 'a' <= ch <= 'z' and ch not in 'aeiou':
                current += 1
                max_run = max(max_run, current)
            else:
                current = 0
        return max_run

    @staticmethod
    def _shannon_entropy(text):
        text = str(text or '')
        if not text:
            return 0.0
        total = len(text)
        freq = {}
        for ch in text:
            freq[ch] = freq.get(ch, 0) + 1
        return -sum((count / total) * math.log2(count / total) for count in freq.values())

    @staticmethod
    def _normalized_token(text):
        return re.sub(r'[^a-z0-9]+', '', str(text or '').lower())

    @staticmethod
    def _visual_normalized_token(text):
        normalized = str(text or '').lower().translate(VISUAL_CHAR_SUBSTITUTIONS)
        normalized = re.sub(r'[^a-z0-9]+', '', normalized)
        return normalized.replace('vv', 'w')

    @staticmethod
    def _split_tokens(text):
        return [
            token for token in re.split(r'[^a-z0-9]+', str(text or '').lower())
            if token
        ]

    @staticmethod
    def _common_prefix_len(left, right):
        count = 0
        for a, b in zip(str(left or ''), str(right or '')):
            if a != b:
                break
            count += 1
        return count

    @staticmethod
    def _levenshtein_distance(left, right):
        left = str(left or '')
        right = str(right or '')
        if left == right:
            return 0
        if not left:
            return len(right)
        if not right:
            return len(left)
        if len(left) > len(right):
            left, right = right, left

        previous = list(range(len(left) + 1))
        for row, right_char in enumerate(right, start=1):
            current = [row]
            for col, left_char in enumerate(left, start=1):
                insert_cost = current[col - 1] + 1
                delete_cost = previous[col] + 1
                replace_cost = previous[col - 1] + (left_char != right_char)
                current.append(min(insert_cost, delete_cost, replace_cost))
            previous = current
        return previous[-1]

    @staticmethod
    def _jaro_winkler_similarity(left, right):
        left = str(left or '')
        right = str(right or '')
        if not left or not right:
            return 0.0
        if left == right:
            return 1.0

        left_len = len(left)
        right_len = len(right)
        match_distance = max(left_len, right_len) // 2 - 1
        if match_distance < 0:
            match_distance = 0

        left_matches = [False] * left_len
        right_matches = [False] * right_len
        matches = 0

        for left_index, left_char in enumerate(left):
            start = max(0, left_index - match_distance)
            end = min(left_index + match_distance + 1, right_len)
            for right_index in range(start, end):
                if right_matches[right_index] or right[right_index] != left_char:
                    continue
                left_matches[left_index] = True
                right_matches[right_index] = True
                matches += 1
                break

        if matches == 0:
            return 0.0

        transpositions = 0
        right_index = 0
        for left_index in range(left_len):
            if not left_matches[left_index]:
                continue
            while not right_matches[right_index]:
                right_index += 1
            if left[left_index] != right[right_index]:
                transpositions += 1
            right_index += 1
        transpositions /= 2

        jaro = (
            (matches / left_len)
            + (matches / right_len)
            + ((matches - transpositions) / matches)
        ) / 3.0

        prefix = 0
        for left_char, right_char in zip(left, right):
            if left_char != right_char:
                break
            prefix += 1
            if prefix == 4:
                break
        return jaro + (prefix * 0.1 * (1.0 - jaro))

    def _token_similarity(self, left, right):
        left = self._normalized_token(left)
        right = self._normalized_token(right)
        if not left or not right:
            return 0.0
        if left == right:
            return 1.0

        visual_left = self._visual_normalized_token(left)
        visual_right = self._visual_normalized_token(right)
        sequence_score = difflib.SequenceMatcher(None, left, right).ratio()
        visual_sequence = difflib.SequenceMatcher(None, visual_left, visual_right).ratio()
        jaro_score = self._jaro_winkler_similarity(left, right)
        visual_jaro = self._jaro_winkler_similarity(visual_left, visual_right)
        if visual_left and visual_right and visual_left == visual_right:
            return max(sequence_score, visual_sequence, jaro_score, visual_jaro, 0.98)
        return max(sequence_score, visual_sequence, jaro_score, visual_jaro)

    def _find_brand_like_matches(self, *token_groups):
        candidates = set()
        for group in token_groups:
            if isinstance(group, (set, list, tuple)):
                candidates.update(self._normalized_token(token) for token in group if token)
            elif group:
                candidates.add(self._normalized_token(group))
        candidates = {token for token in candidates if token}
        if not candidates:
            return []

        matches = {}
        for brand in BRAND_KEYWORDS:
            normalized_brand = self._normalized_token(brand)
            visual_brand = self._visual_normalized_token(brand)
            if not normalized_brand:
                continue
            for token in candidates:
                visual_token = self._visual_normalized_token(token)
                similarity = self._token_similarity(token, normalized_brand)
                visual_exact = bool(
                    visual_token and visual_brand and visual_token == visual_brand and token != normalized_brand
                )
                if token == normalized_brand:
                    score = 1.0
                    kind = 'exact'
                elif visual_exact:
                    score = 0.98
                    kind = 'visual'
                elif similarity >= 0.93:
                    score = similarity
                    kind = 'similar'
                else:
                    continue
                current = matches.get(brand)
                if current is None or score > current[1]:
                    matches[brand] = (kind, score)
                break

        return sorted(
            ((brand, kind, round(score, 3)) for brand, (kind, score) in matches.items()),
            key=lambda item: (-item[2], item[0]),
        )

    @staticmethod
    def _keyword_phrase_forms(term):
        value = str(term or '').strip().lower()
        if not value:
            return set()
        forms = {value}
        compact = re.sub(r'\s+', ' ', value).strip()
        forms.add(compact)
        if ' ' in compact:
            parts = [part for part in compact.split(' ') if part]
            if parts:
                forms.add(''.join(parts))
                forms.add('-'.join(parts))
                forms.add('_'.join(parts))
        if '-' in compact:
            parts = [part for part in compact.split('-') if part]
            if parts:
                forms.add(' '.join(parts))
                forms.add(''.join(parts))
        return {item for item in forms if item}

    @staticmethod
    def _keyword_variant_forms(term, max_variants=24):
        token = re.sub(r'[^a-z0-9@$_-]+', '', str(term or '').lower())
        if not token or len(token) < 4 or any(ord(ch) > 127 for ch in token):
            return set()

        variants = set()
        queue = [(token, 0, 0)]
        seen = {(token, 0, 0)}
        while queue and len(variants) < max_variants:
            current, start_index, depth = queue.pop(0)
            for index in range(start_index, len(current)):
                replacements = KEYWORD_VARIANT_SUBSTITUTIONS.get(current[index], ())
                if not replacements:
                    continue
                for replacement in replacements:
                    mutated = current[:index] + replacement + current[index + 1:]
                    if mutated == token:
                        continue
                    variants.add(mutated)
                    if depth < 1:
                        state = (mutated, index + 1, depth + 1)
                        if state not in seen:
                            seen.add(state)
                            queue.append(state)
                    if len(variants) >= max_variants:
                        break
                if len(variants) >= max_variants:
                    break
        return variants

    @classmethod
    def _build_supplemental_keywords(cls):
        keyword_weights = {}
        keyword_categories = {}

        def add_keyword(term, weight, category_name):
            value = str(term or '').strip().lower()
            if not value:
                return
            keyword_weights[value] = max(float(weight), keyword_weights.get(value, 0.0))
            keyword_categories.setdefault(value, set()).add(str(category_name or '补充词库'))

        for category in SUPPLEMENTAL_KEYWORD_CATEGORIES:
            category_name = str(category.get('name') or '补充词库')
            base_weight = float(category.get('weight', 0.6))
            for term in category.get('terms', ()):
                forms = cls._keyword_phrase_forms(term)
                for form in forms:
                    add_keyword(form, base_weight, category_name)
                    if ' ' in form:
                        add_keyword(form.replace(' ', ''), max(base_weight - 0.02, 0.2), category_name)
                for variant_seed in category.get('variant_terms', ()):
                    if cls._normalized_token(term) != cls._normalized_token(variant_seed):
                        continue
                    for form in forms:
                        for variant in cls._keyword_variant_forms(form):
                            add_keyword(variant, min(base_weight + 0.06, 0.98), category_name)
                    break

        for left, right in SUPPLEMENTAL_KEYWORD_COMBINATIONS:
            left_forms = cls._keyword_phrase_forms(left)
            right_forms = cls._keyword_phrase_forms(right)
            category_name = '组合诱导'
            for left_form in left_forms:
                for right_form in right_forms:
                    combos = {
                        f'{left_form} {right_form}',
                        f'{left_form}-{right_form}',
                        f'{left_form}_{right_form}',
                        f'{left_form}{right_form}',
                    }
                    combo_weight = 0.82 if all(ord(ch) < 128 for ch in (left_form + right_form)) else 0.78
                    for combo in combos:
                        add_keyword(combo, combo_weight, category_name)
                        for variant in cls._keyword_variant_forms(combo.replace(' ', '').replace('_', '-')):
                            add_keyword(variant, min(combo_weight + 0.04, 0.96), category_name)

        return (
            sorted(keyword_weights.items(), key=lambda item: (-item[1], -len(item[0]), item[0])),
            {key: sorted(values) for key, values in keyword_categories.items()},
        )

    @staticmethod
    def _parse_feature_description(description):
        if isinstance(description, dict):
            return {
                'title': str(description.get('title') or '').strip(),
                'reason': str(description.get('reason') or description.get('note') or '').strip(),
                'raw': str(description.get('raw') or '').strip(),
            }
        raw_text = str(description or '').strip()
        meta = {'title': '', 'reason': '', 'raw': raw_text}
        if not raw_text:
            return meta
        try:
            payload = json.loads(raw_text)
        except (TypeError, ValueError, json.JSONDecodeError):
            payload = None
        if isinstance(payload, dict):
            meta['title'] = str(payload.get('title') or '').strip()
            meta['reason'] = str(payload.get('reason') or payload.get('note') or '').strip()
            return meta
        meta['reason'] = raw_text
        return meta

    @classmethod
    def _feature_meta_lines(cls, description):
        meta = cls._parse_feature_description(description)
        lines = []
        if meta.get('title'):
            lines.append(f"网站标题: {meta['title']}")
        if meta.get('reason'):
            lines.append(f"风险原因: {meta['reason']}")
        return meta, lines

    @classmethod
    def _is_root_like_url(cls, parsed):
        if parsed is None:
            return True
        path_text = str(parsed.path or '')
        return path_text in ('', '/') and not parsed.query and not parsed.fragment and not parsed.params

    @classmethod
    def _base_label(cls, domain):
        base_domain = cls._base_domain(domain)
        if not base_domain:
            return ''
        return cls._normalized_token(base_domain.split('.', 1)[0])

    def _looks_random_host_label(self, label):
        clean = re.sub(r'[^a-z]', '', str(label or '').lower())
        if len(clean) < 5:
            return False
        if any(fragment in clean for fragment in SAFE_HOST_LABEL_FRAGMENTS):
            return False
        vowel_ratio = sum(ch in 'aeiou' for ch in clean) / max(len(clean), 1)
        consonant_run = self._max_consonant_run(clean)
        entropy = self._shannon_entropy(clean)
        if len(clean) >= 10:
            return consonant_run >= 6 or (vowel_ratio <= 0.18 and entropy >= 3.35)
        if len(clean) >= 7:
            return consonant_run >= 5 or (vowel_ratio <= 0.20 and entropy >= 2.6)
        return consonant_run >= 5 or (consonant_run >= 4 and vowel_ratio <= 0.12 and entropy >= 2.1)

    @staticmethod
    def _looks_hash_like_label(label):
        label = str(label or '').lower()
        if not re.fullmatch(r'[a-z0-9-]+', label):
            return False
        compact = label.replace('-', '')
        if len(compact) < 18:
            return False
        hex_like = bool(re.fullmatch(r'[0-9a-f]+', compact))
        digit_ratio = sum(ch.isdigit() for ch in compact) / max(len(compact), 1)
        return hex_like or digit_ratio >= 0.35

    def _keyword_matches(self, search_text, keyword):
        if keyword not in search_text:
            return False
        if not keyword.isalpha():
            return True

        keyword_length = len(keyword)
        start = -1
        while True:
            start = search_text.find(keyword, start + 1)
            if start < 0:
                return False
            end = start + keyword_length
            before = search_text[start - 1] if start > 0 else ''
            after = search_text[end] if end < len(search_text) else ''
            if (not before or not before.isalnum()) and (not after or not after.isalnum()):
                return True

    def check_keywords(self, url):
        """
        检查URL中是否包含钓鱼关键词        
        参数:
            url: 待检测的URL
            
        返回:
            tuple: (最大权 命中列表)
        """
        url_lower = self._keyword_search_text(url)
        max_weight = 0.0
        hits = []
        category_hits = set()
        ignored_keywords = {
            'http', 'http:', 'http://', 'https', 'https:', 'https://',
            *NOISY_GENERIC_KEYWORDS,
        }
        domain = self.extract_domain(url)
        base_domain = self._base_domain(domain)
        domain_labels = [label for label in domain.split('.') if label]
        domain_tokens = set(self._split_tokens(domain))
        base_label = self._base_label(domain)
        raw_base_label = base_domain.split('.', 1)[0] if base_domain else ''
        brand_like_matches = self._find_brand_like_matches(domain_tokens, self._split_tokens(raw_base_label), base_label)
        has_brand_like_domain = bool(brand_like_matches)
        try:
            parsed = urlparse(url)
        except (ValueError, AttributeError):
            parsed = None
        root_like_url = self._is_root_like_url(parsed)

        for keyword, weight in self.keyword_lookup:
            if keyword in ignored_keywords:
                continue
            if len(keyword) <= 3 and keyword not in HIGH_SIGNAL_SHORT_KEYWORDS:
                continue
            if self._keyword_matches(url_lower, keyword):
                if base_domain in self.trusted_domains and keyword in GENERIC_SECURITY_KEYWORDS:
                    continue
                normalized_keyword = self._normalized_token(keyword)
                if base_domain in self.trusted_domains and normalized_keyword == self._base_label(base_domain):
                    continue
                if (
                    root_like_url
                    and len(domain_labels) <= 2
                    and normalized_keyword
                    and (
                        normalized_keyword == base_label
                        or normalized_keyword in domain_tokens
                    )
                    and not has_brand_like_domain
                ):
                    continue
                hits.append(f'keyword hit: {keyword} (weight={weight})')
                max_weight = max(max_weight, weight)
                for category_name in self.keyword_category_map.get(keyword, ()):
                    category_hits.add(category_name)
        return max_weight, hits, sorted(category_hits)

    def _match_whitelist(self, domain):
        """
        检查域名是否匹配白名单        
        参数:
            domain: 待检查的域名
            
        返回:
            str: 匹配的白名单域名，未匹配返回None
        """
        domain = (domain or '').lower().strip('.')
        if not domain:
            return None
        if domain in self.whitelist_set:
            return domain

        # Check subdomain whitelist matches, such as www.google.com -> google.com.
        parts = domain.split('.')
        for i in range(1, len(parts) - 1):
            candidate = '.'.join(parts[i:])
            if candidate in self.whitelist_set:
                prefix_labels = [label for label in parts[:i] if label]
                if self._allow_whitelist_subdomain(prefix_labels):
                    return candidate
        return None

    def _allow_whitelist_subdomain(self, prefix_labels):
        if not prefix_labels:
            return True
        if len(prefix_labels) > 1:
            return False
        label = str(prefix_labels[0] or '').lower().strip()
        if not label:
            return False
        if label in SAFE_WHITELIST_PREFIXES:
            return True
        return False

    def _candidate_domains(self, domain):
        """
        获取用于相似度比较的候选域名列表        
        参数:
            domain: 待检测的域名
            
        返回:
            list: 候选白名单域名列表
        """
        parts = domain.split('.')
        tld = parts[-1] if len(parts) > 1 else ''
        pool = list(self.whitelist_by_tld.get(tld, ()))
        domain_len = len(domain)
        first_char = domain[0] if domain else ''
        if len(pool) > MAX_WHITELIST_SIMILARITY_POOL:
            focused = []
            relaxed = []
            for whitelist_domain, weight in pool:
                if abs(len(whitelist_domain) - domain_len) > 10:
                    continue
                if first_char and whitelist_domain and whitelist_domain[0] == first_char:
                    focused.append((whitelist_domain, weight))
                elif abs(len(whitelist_domain) - domain_len) <= 4:
                    relaxed.append((whitelist_domain, weight))
                if len(focused) >= 192 and len(relaxed) >= 128:
                    break
            pool = (focused + relaxed)[:MAX_WHITELIST_SIMILARITY_POOL] or pool[:MAX_WHITELIST_SIMILARITY_POOL]
        
        # 如果同TLD域名太少，补充其他TLD的域名
        if len(pool) < 32:
            for fallback_tld, values in self.whitelist_by_tld.items():
                if fallback_tld == tld:
                    continue
                pool.extend(values[:12])
                if len(pool) >= 96:
                    break

        # 过滤候选域名
        filtered = []
        for whitelist_domain, weight in pool:
            if whitelist_domain == domain:
                continue
            if abs(len(whitelist_domain) - domain_len) > 8:
                continue
            if first_char and whitelist_domain and whitelist_domain[0] == first_char:
                filtered.append((whitelist_domain, weight))
            elif domain_len <= 12:
                filtered.append((whitelist_domain, weight))

        return filtered[:128] or pool[:128]

    def check_domain_similarity(self, domain):
        """
        检查域名与白名单域名的相似度        
        参数:
            domain: 待检测的域名
            
        返回:
            tuple: (相似度得 命中列表)
            
        说明:
            使用fuzzywuzzy或difflib计算字符串相似度"            如果相似度超过阈值则认为存在钓鱼嫌疑        """
        if not domain or not self.whitelist_domains:
            return 0.0, []

        # 检查缓存
        cache_key = (domain, round(self.similarity_threshold, 3), len(self.whitelist_domains))
        with self._cache_lock:
            cached = self._similarity_cache.get(cache_key)
        if cached is not None:
            return cached

        max_similarity = 0.0
        best_match = ''
        best_threshold = self.similarity_threshold
        best_reason = ''
        hits = []
        base_domain = self._base_domain(domain)
        domain_label = self._base_label(domain)
        raw_base_label = base_domain.split('.', 1)[0] if base_domain else ''
        domain_parts = [part for part in domain.split('.') if part]
        domain_label_tokens = [token for token in self._split_tokens(raw_base_label) if token]
        visual_domain_label = self._visual_normalized_token(domain_label)

        for whitelist_domain, _ in self._candidate_domains(base_domain):
            whitelist_base = self._base_domain(whitelist_domain)
            whitelist_label = self._base_label(whitelist_domain)
            if not whitelist_label or whitelist_base == base_domain:
                continue

            # Clean brand root domains such as amazon.de/google.fr are not typosquats.
            if len(domain_parts) == 2 and domain_label == whitelist_label:
                continue

            if HAS_FUZZY:
                label_similarity = fuzz.ratio(domain_label, whitelist_label) / 100.0
                domain_similarity = fuzz.ratio(base_domain, whitelist_base) / 100.0
            else:
                label_similarity = difflib.SequenceMatcher(None, domain_label, whitelist_label).ratio()
                domain_similarity = difflib.SequenceMatcher(None, base_domain, whitelist_base).ratio()
            visual_whitelist_label = self._visual_normalized_token(whitelist_label)
            visual_label_similarity = difflib.SequenceMatcher(None, visual_domain_label, visual_whitelist_label).ratio()
            jaro_similarity = self._jaro_winkler_similarity(domain_label, whitelist_label)
            visual_jaro_similarity = self._jaro_winkler_similarity(visual_domain_label, visual_whitelist_label)
            token_similarity = max(
                [self._token_similarity(token, whitelist_label) for token in domain_label_tokens],
                default=0.0,
            )
            similarity = max(
                label_similarity,
                domain_similarity,
                visual_label_similarity,
                jaro_similarity,
                visual_jaro_similarity,
                token_similarity,
            )

            prefix_len = self._common_prefix_len(domain_label, whitelist_label)
            distance = self._levenshtein_distance(domain_label, whitelist_label)

            threshold = self.similarity_threshold
            label_len = len(domain_label)
            if label_len <= 5:
                threshold = max(threshold, 0.90)
            elif label_len <= 7:
                threshold = max(threshold, 0.86)
            elif label_len <= 10:
                threshold = max(threshold, 0.82)
            elif label_len > 20:
                threshold = max(threshold, 0.88)
            else:
                threshold = max(threshold, 0.78)

            visual_exact = bool(
                visual_domain_label
                and visual_whitelist_label
                and visual_domain_label == visual_whitelist_label
                and domain_label != whitelist_label
            ) or any(
                self._visual_normalized_token(token) == visual_whitelist_label and token != whitelist_label
                for token in domain_label_tokens
            )
            if visual_exact:
                threshold = min(threshold, 0.76 if len(domain_label_tokens) >= 2 else 0.80)
            elif token_similarity >= 0.95:
                threshold = min(threshold, 0.78)

            suspicious_shape = (
                prefix_len >= 4
                or distance <= 2
                or domain_label in whitelist_label
                or whitelist_label in domain_label
                or similarity >= 0.92
                or visual_exact
                or token_similarity >= 0.93
            )
            if not suspicious_shape:
                continue

            if similarity >= threshold and similarity > max_similarity:
                max_similarity = similarity
                best_match = whitelist_domain
                best_threshold = threshold
                if visual_exact:
                    best_reason = 'visual'
                elif token_similarity >= 0.93:
                    best_reason = 'token'
                else:
                    best_reason = 'plain'

        score = 0.0
        if max_similarity >= best_threshold and best_match:
            score = max_similarity * 0.8
            if best_reason == 'visual':
                score = max(score, 0.86)
            elif best_reason == 'token':
                score = max(score, 0.80)
            hits.append(
                f'domain looks similar to {best_match} '
                f'({max_similarity:.1%}, threshold {best_threshold:.0%})'
            )
            if best_reason == 'visual':
                hits.append('visual brand-variant similarity detected')
            elif best_reason == 'token':
                hits.append('brand-like token similarity detected')

        result = (score, hits)
        
        # 缓存结果
        with self._cache_lock:
            if len(self._similarity_cache) >= 5000:
                self._similarity_cache.clear()
            self._similarity_cache[cache_key] = result
        return result

    def check_regex(self, url):
        """
        使用正则表达式检查URL        
        参数:
            url: 待检测的URL
            
        返回:
            tuple: (最大权 命中列表)
        """
        max_weight = 0.0
        hits = []
        for regex_obj, weight, raw_pattern in self.compiled_regex:
            try:
                if regex_obj.search(url):
                    hits.append(f'regex hit: {raw_pattern} (weight={weight})')
                    max_weight = max(max_weight, weight)
            except re.error:
                continue
        return max_weight, hits

    def check_domain_features(self, domain, url=''):
        """
        分析域名的结构特征        
        参数:
            domain: 待检测的域名
            url: 完整URL（可选）
            
        返回:
            tuple: (特征得分, 命中列表)
            
        检测维度包括：
        - 域名长度
        - 连字符数        - 数字比例
        - 可疑顶级域名
        - 短链接服        - IP地址访问
        - Punycode域名
        - 非ASCII字符
        - 字符混淆
        - 品牌冒充
        - 子域名数"        """
        score = 0.0
        hits = []

        # 免费托管平台/Serverless 灰名单机制
        is_free_hosting = False
        for suffix in FREE_HOSTING_SUFFIXES:
            if domain.endswith(f'.{suffix}') or domain == suffix:
                is_free_hosting = True
                break
                
        # 动态DNS灰名单机制
        DDNS_PROVIDERS = {'freedynamicdns.net', 'ddns.net', 'bounceme.net', 'hopto.org', 'zapto.org', 'sytes.net'}
        is_dynamic_dns = False
        for suffix in DDNS_PROVIDERS:
            if domain.endswith(f'.{suffix}') or domain == suffix:
                is_dynamic_dns = True
                break

        if is_free_hosting:
            score += 0.20
            hits.append('hosted on free platform (grey list)')
            
        if is_dynamic_dns:
            score += 0.25
            hits.append('dynamic dns provider used (high risk)')

        # 子域名深度和长度检测
        parts = domain.split('.')
        subdomain_depth = max(0, len(parts) - 2)
        if subdomain_depth > 2:
            score += 0.20
            hits.append(f'subdomain depth {subdomain_depth} > 2')
        
        if subdomain_depth > 0:
            subdomain_length = sum(len(p) for p in parts[:-2])
            if subdomain_length > 25:
                score += 0.15
                hits.append(f'subdomain length {subdomain_length} > 25')

        # 域名长度检测
        if len(domain) > 30:
            score += 0.25
            hits.append(f'domain length {len(domain)} > 30')
        elif len(domain) > 20:
            score += 0.15
            hits.append(f'domain length {len(domain)} > 20')

        # 连字符数量检测
        hyphen_count = domain.count('-')
        if hyphen_count > 3:
            score += 0.25
            hits.append(f'hyphen count {hyphen_count} > 3')
        elif hyphen_count > 2:
            score += 0.15
            hits.append(f'hyphen count {hyphen_count} > 2')

        # 数字比例检测
        digit_count = sum(ch.isdigit() for ch in domain)
        if domain:
            digit_ratio = digit_count / len(domain)
            if digit_ratio > 0.6:
                score += 0.25
                hits.append(f'digit ratio {digit_ratio:.0%} > 60%')
            elif digit_ratio > 0.4:
                score += 0.15
                hits.append(f'digit ratio {digit_ratio:.0%} > 40%')

        # 可疑顶级域名检测
        suspicious_tlds = {
            'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'club', 'xyz', 'work', 'date',
            'bid', 'cfd', 'download', 'click', 'link', 'quest', 'sbs', 'zip',
            'review', 'country', 'stream', 'science', 'trade', 'account', 'support'
        }
        tld = domain.rsplit('.', 1)[-1] if '.' in domain else ''
        if tld in suspicious_tlds:
            score += 0.3
            hits.append(f'suspicious TLD .{tld}')

        # 短链接服务检测
        shorteners = {
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
            'buff.ly', 'dlvr.it', 'su.pr', 'twurl.nl', 'short.to', 'buzurl.com'
        }
        if domain in shorteners:
            score += 0.35
            hits.append('known short-link service')

        # Direct IP access.
        if re.match(r'^\d+\.\d+\.\d+\.\d+$', domain):
            score += 0.85
            hits.append('direct IP access')

        # Punycode domain.
        if 'xn--' in domain:
            score += 0.25
            hits.append('punycode domain')

        # Non-ASCII domain characters.
        if any(ord(ch) > 127 for ch in domain):
            score += 0.2
            hits.append('non-ascii domain characters')

        # 字符混淆检测（o, 1l等）
        for pattern in ('0o', '1l', '3e', '4a', '5s', '6b', '7t', '8b', '9g', 'rn', 'vv'):
            if pattern in domain:
                score += 0.25
                hits.append('possible character obfuscation')
                break

        labels = [part for part in domain.split('.') if part]
        domain_tokens = {
            token for token in self._split_tokens('.'.join(labels[:-1]))
            if token and token not in {'com', 'net', 'org', 'co', 'cn', 'uk', 'jp', 'au'}
        }
        base_label = self._base_label(domain)
        subdomain_count = max(0, domain.count('.') - 1)

        # 品牌冒充检(基于模糊匹配和编辑距离，用于发现Typo-squatting)
        HIGH_RISK_BRANDS = {'opensea', 'paypal', 'apple', 'microsoft', 'google', 'facebook', 'amazon', 'netflix', 'chase'}
        
        def levenshtein_distance(s1, s2):
            if len(s1) < len(s2):
                return levenshtein_distance(s2, s1)
            if len(s2) == 0:
                return len(s1)
            previous_row = range(len(s2) + 1)
            for i, c1 in enumerate(s1):
                current_row = [i + 1]
                for j, c2 in enumerate(s2):
                    insertions = previous_row[j + 1] + 1
                    deletions = current_row[j] + 1
                    substitutions = previous_row[j] + (c1 != c2)
                    current_row.append(min(insertions, deletions, substitutions))
                previous_row = current_row
            return previous_row[-1]

        for brand in HIGH_RISK_BRANDS:
            if base_label and len(base_label) > 4 and brand != base_label:
                dist = levenshtein_distance(brand, base_label)
                # 允许极小的拼写差(如增删改1-2个字
                if dist <= 2 and len(brand) >= 5:
                    score += 0.40
                    hits.append(f'brand typo impersonation: {base_label} similar to {brand}')
                    break

        trusted_brand_domain = any(domain == trusted or domain.endswith(f'.{trusted}') for trusted in self.trusted_domains)
        safe_brand_family = False
        base_domain_labels = [part for part in self._base_domain(domain).split('.') if part]
        for brand in BRAND_KEYWORDS:
            normalized_brand = self._normalized_token(brand)
            if normalized_brand and normalized_brand == base_label and len(labels) == len(base_domain_labels):
                safe_brand_family = True
                break

        raw_base_label = self._base_domain(domain).split('.', 1)[0] if self._base_domain(domain) else ''
        brand_like_matches = self._find_brand_like_matches(domain_tokens, self._split_tokens(raw_base_label), base_label)
        domain_brand_hits = sorted({
            brand for brand, kind, _score in brand_like_matches
            if kind == 'exact'
            or (
                self._normalized_token(brand) and (
                    self._normalized_token(brand) == base_label
                    or brand in domain
                    or self._normalized_token(brand) in domain_tokens
                )
            )
        })
        visual_brand_hits = sorted({
            brand for brand, kind, _score in brand_like_matches
            if kind in {'visual', 'similar'} and brand not in domain_brand_hits
        })
        known_brand_tokens = {
            self._normalized_token(brand) for brand in (set(domain_brand_hits) | set(visual_brand_hits))
        }
        non_brand_tokens = {
            token for token in domain_tokens
            if len(token) > 1
            and token not in SAFE_SERVICE_TOKENS
            and token not in known_brand_tokens
        }
        has_brand_context_token = any(token in BRAND_CONTEXT_TOKENS for token in non_brand_tokens)
        domain_auth_hits = sorted({
            token for token in domain_tokens
            if token in BRAND_CONTEXT_TOKENS or token in {'billing', 'payment', 'security', 'support'}
        })
        embedded_auth_fragments = sorted({
            fragment for fragment in EMBEDDED_AUTH_FRAGMENTS
            if fragment in base_label and len(base_label) >= len(fragment) + 3
        })
        safe_service_brand_only = bool(
            (domain_brand_hits or visual_brand_hits) and not non_brand_tokens and subdomain_count >= 1
        )
        if domain_brand_hits and not trusted_brand_domain and not safe_brand_family and not safe_service_brand_only:
            score += 0.2
            hits.append(f'brand impersonation keyword: {domain_brand_hits[0]}')
            if has_brand_context_token or len(non_brand_tokens) >= 1 or domain.count('.') > 1:
                score += 0.12
                hits.append('brand lure domain context present')
        if visual_brand_hits and not trusted_brand_domain and not safe_brand_family and not safe_service_brand_only:
            score += 0.26
            hits.append(f'visual brand impersonation: {visual_brand_hits[0]}')
            if has_brand_context_token or len(non_brand_tokens) >= 1 or domain.count('.') > 1:
                score += 0.16
                hits.append('visual brand lure domain context present')
        if (domain_brand_hits or visual_brand_hits) and len(domain_auth_hits) >= 2:
            score += 0.18
            hits.append('multiple auth lure tokens in domain')
        elif (domain_brand_hits or visual_brand_hits) and domain_auth_hits:
            score += 0.10
            hits.append('brand combined with auth token in domain')
        if len(embedded_auth_fragments) >= 2:
            score += 0.16
            hits.append('multiple auth lure fragments in domain label')
            if len(base_label) >= 14:
                score += 0.10
                hits.append('dense auth lure domain label')
        elif embedded_auth_fragments and domain.endswith(tuple(FREE_HOSTING_SUFFIXES)):
            score += 0.10
            hits.append('auth lure fragment on disposable-host label')
        if domain.endswith(tuple(FREE_HOSTING_SUFFIXES)) and (domain_auth_hits or embedded_auth_fragments):
            score += 0.20 if len(set(domain_auth_hits) | set(embedded_auth_fragments)) >= 2 else 0.12
            hits.append('free-hosting domain with auth lure tokens')
        if domain.endswith(tuple(FREE_HOSTING_SUFFIXES)):
            custom_host_label = labels[0] if labels else ''
            if (
                custom_host_label
                and custom_host_label not in SAFE_WHITELIST_PREFIXES
                and len(custom_host_label) >= 10
                and (
                    '-' in custom_host_label
                    or any(ch.isdigit() for ch in custom_host_label)
                    or self._looks_random_host_label(custom_host_label.replace('-', ''))
                )
            ):
                score += 0.14
                hits.append('custom lure label on disposable-host domain')

        for phrase in SUSPICIOUS_DOMAIN_PHRASES:
            if phrase in domain:
                score += 0.28
                hits.append(f'suspicious domain phrase: {phrase}')
                break

        # Subdomain count signal.
        if subdomain_count > 3:
            score += 0.2
            hits.append(f'too many subdomains: {subdomain_count}')

        opaque_labels = [label for label in labels[:-1] if self._looks_random_host_label(label)]
        hash_like_labels = [label for label in labels[:-1] if self._looks_hash_like_label(label)]
        if len(opaque_labels) >= 2:
            score += 0.34
            hits.append('multiple random-looking host labels')
        elif opaque_labels:
            score += 0.22
            hits.append('random-looking host label')
        if hash_like_labels:
            score += 0.24 if len(hash_like_labels) == 1 else 0.36
            hits.append('hash-like host label')
        if opaque_labels and len(labels) >= 3 and tld in {'cn', 'sbs'}:
            score += 0.18
            hits.append(f'opaque host label under .{tld}')

        # URL中的@符号检测
        host_part = url.split('://', 1)[-1].split('/', 1)[0] if url else ''
        if '@' in host_part:
            score += 0.35
            hits.append('host contains @ symbol')

        try:
            parsed = urlparse(url)
        except (ValueError, AttributeError):
            parsed = None
        path_text = ''
        query_text = ''
        if parsed is not None:
            path_text = str(parsed.path or '').lower()
            query_text = str(parsed.query or '').lower()

        raw_url_text = str(url or '').lower()
        path_tokens_only = self._tokenize_url_text(path_text)
        query_tokens_only = self._tokenize_url_text(query_text)
        path_tokens = path_tokens_only + query_tokens_only
        marker_hits = sorted({marker for marker in SUSPICIOUS_PATH_MARKERS if any(marker in token for token in path_tokens)})
        path_marker_hits = sorted({marker for marker in SUSPICIOUS_PATH_MARKERS if any(marker in token for token in path_tokens_only)})
        compromised_hits = sorted({marker for marker in COMPROMISED_PATH_MARKERS if marker in path_text})
        brand_hits = sorted({
            brand for brand in BRAND_KEYWORDS
            if (brand in domain and not safe_brand_family) or any(brand in token for token in path_tokens_only)
        })
        if visual_brand_hits and not safe_brand_family:
            brand_hits = sorted(set(brand_hits) | set(visual_brand_hits))
        if safe_service_brand_only and not path_tokens_only:
            brand_hits = []
        query_brand_hits = sorted({brand for brand in BRAND_KEYWORDS if any(brand in token for token in query_tokens_only)})
        legacy_path_hits = sorted({pattern for pattern in LEGACY_PHISHING_PATH_PATTERNS if pattern in path_text})

        if any(marker in raw_url_text for marker in ('%e2%80%8b', '%e2%80%8c', '%c3%a2%c2%80%c2%8b', '%c2%a0')):
            score += 0.18
            hits.append('encoded invisible/control bytes')

        if domain.endswith(tuple(FREE_HOSTING_SUFFIXES)):
            score += 0.18
            hits.append('free-hosting or disposable-host suffix')
            if marker_hits or brand_hits:
                score += 0.18
                hits.append('free-hosting combined with auth or brand lure')
            if opaque_labels or hash_like_labels:
                score += 0.14
                hits.append('randomized label on disposable-host suffix')

        path_ext = os.path.splitext(path_text)[1].lower()
        if path_ext in SUSPICIOUS_FILE_EXTENSIONS:
            score += 0.85
            hits.append(f'malware-like downloadable file {path_ext}')
        elif path_ext in {'.cgi', '.asp', '.aspx'} and self._looks_random_host_label(domain.split('.', 1)[0]):
            score += 0.18
            hits.append(f'legacy script endpoint on random-looking host {path_ext}')

        if marker_hits:
            score += 0.24 if len(marker_hits) >= 2 else 0.12
            hits.append('auth lure path markers: ' + ', '.join(marker_hits[:4]))
            if path_marker_hits:
                hits.append('path auth lure markers present')
        phishing_auth_endpoints = [
            endpoint for endpoint in ('/login.php', '/mail.php', '/token.php', '/verify.php')
            if path_text.endswith(endpoint)
        ]
        if phishing_auth_endpoints:
            score += 0.18
            hits.append('phishing-style auth endpoint')

        if compromised_hits and path_marker_hits:
            score += 0.24
            hits.append('compromised-site style delivery path')
        elif compromised_hits and brand_hits:
            score += 0.18
            hits.append('brand lure hidden under static/cms path')
        elif compromised_hits and path_ext in {'.php', '.html', '.htm'}:
            score += 0.18
            hits.append('dynamic page hidden under static/cms path')
        elif compromised_hits and path_ext not in SAFE_ASSET_EXTENSIONS:
            score += 0.18
            hits.append('non-asset content hidden under static/cms path')

        if brand_hits and not any(domain == trusted or domain.endswith(f'.{trusted}') for trusted in self.trusted_domains):
            score += 0.22
            hits.append('brand lure tokens: ' + ', '.join(brand_hits[:3]))
            if any(marker in query_text for marker in ('ref=', 'app=', 'redirect=', 'target=')):
                score += 0.18
                hits.append('brand lure embedded in query parameters')
        elif query_brand_hits and not any(domain == trusted or domain.endswith(f'.{trusted}') for trusted in self.trusted_domains):
            if any(marker in query_text for marker in ('ref=', 'app=', 'redirect=', 'target=')):
                score += 0.18
                hits.append('brand lure embedded in query parameters')

        if legacy_path_hits:
            score += 0.26 if (brand_hits or marker_hits) else 0.14
            hits.append('legacy phishing delivery path: ' + ', '.join(legacy_path_hits[:3]))

        path_segments = [segment for segment in path_text.split('/') if segment]
        exact_short_control_path = path_text in {'/del'}
        if exact_short_control_path:
            score += 0.18
            hits.append('exact short control path')

        weak_legacy_endpoints = {'/eng.html', '/readme.php'}
        if any(path_text.endswith(endpoint) for endpoint in weak_legacy_endpoints):
            score += 0.18
            hits.append('weak legacy phishing endpoint')

        single_letter_script = bool(re.fullmatch(r'/[a-z]\.php', path_text))
        if single_letter_script:
            score += 0.18
            hits.append('single-letter script endpoint')

        weird_short_file = bool(re.search(r'/[a-z0-9_*]{3,8}\.(?:html?|php)(?:&)?$', path_text))
        if weird_short_file:
            score += 0.18
            hits.append('anomalous short lure filename')

        if path_text.endswith('/404_*') or path_text.endswith('/404'):
            score += 0.18
            hits.append('placeholder-style lure path')

        assignment_style_segments = [
            segment for segment in path_segments
            if '=' in segment and segment.endswith(('.html', '.htm', '.php', '.asp', '.aspx'))
        ]
        if assignment_style_segments:
            score += 0.18
            hits.append('assignment-style filename in path')

        domain_style_segments = [
            segment for segment in path_segments
            if segment.count('.') >= 2 and segment.endswith(('.html', '.htm', '.php', '.asp', '.aspx'))
        ]
        bare_domain_like_segments = [
            segment for segment in path_segments
            if segment.count('.') >= 1 and not os.path.splitext(segment)[1] and re.search(r'\.[a-z]{2,3}$', segment)
        ]
        if domain_style_segments or bare_domain_like_segments:
            score += 0.18
            hits.append('embedded domain-style path segment')

        if path_text.endswith('/.css'):
            score += 0.18
            hits.append('pseudo-asset endpoint')

        long_encoded_query = len(query_text) >= 72 and re.search(r'[a-z0-9+/=]{24,}', query_text)
        encoded_query_markers = any(marker in query_text for marker in ('%2f', '%3a', '%3d', '%40', 'amp;', 'base64', '=='))
        if long_encoded_query or encoded_query_markers:
            score += 0.18
            hits.append('encoded or opaque query payload')
        encoded_path_segments = [
            segment for segment in path_segments
            if len(segment) >= 24 and re.fullmatch(r'[A-Za-z0-9+/=_-]+', segment)
        ]
        if encoded_path_segments:
            score += 0.18
            hits.append('encoded or opaque path payload')
        if domain.endswith(tuple(FREE_HOSTING_SUFFIXES)) and path_marker_hits and path_ext in {'.php', '.html', '.htm', ''}:
            score += 0.16
            hits.append('free-hosting auth page endpoint')

        if path_segments:
            short_opaque_segments = [
                segment for segment in path_segments
                if re.fullmatch(r'[a-z0-9]{5,12}', segment) and not re.search(r'[aeiou]{2,}', segment)
            ]
            if short_opaque_segments and (marker_hits or domain.endswith(tuple(FREE_HOSTING_SUFFIXES))):
                score += 0.12
                hits.append('opaque short path segment')

            opaque_path_segments = [
                segment for segment in path_segments
                if re.fullmatch(r'[a-z0-9_-]{6,18}', segment)
                and self._looks_random_host_label(segment.replace('_', '').replace('-', ''))
            ]
            if len(opaque_path_segments) >= 2:
                score += 0.18
                hits.append('multiple opaque path segments')

            opaque_path_chain = [
                segment for segment in path_segments
                if re.fullmatch(r'[a-z0-9]{6,18}', segment)
            ]
            if len(opaque_path_chain) >= 3:
                score += 0.22
                hits.append('clustered opaque path chain')

        return min(score, 1.0), hits

    def detect(self, url, enable_keyword=True, enable_similarity=True, enable_whitelist=True):
        """
        执行离线检测的主入口方法        
        参数:
            url: 待检测的URL
            enable_keyword: 是否启用关键词检            enable_similarity: 是否启用相似度检            enable_whitelist: 是否启用白名单检            
        返回:
            dict: 检测结果，包含以下字段                - url: 原始URL
                - domain: 提取的域                - keyword_score: 关键词得                - similarity_score: 相似度得                - regex_score: 正则得分
                - feature_score: 特征得分
                - total_score: 总得                - risk_level: 风险等级（高/正常                - details: 详细信息列表
                - timestamp: 检测时"        """
        self.ensure_features_loaded()
        domain = self.extract_domain(url)
        url_lower = url.lower().rstrip('/')
        base_domain = self._base_domain(domain)

        # ====== 黑名单URL检查（优先级最高）======
        bl_url_hit = None
        bl_url_match_type = ''

        # 策略1: 精确匹配（完整URL一致）
        if url_lower in self.blacklist_urls:
            bl_url_hit = url_lower
            bl_url_match_type = 'exact'

        # 策略2: 协议无关匹配（黑名单存的是裸域名，输入带http/https前缀）
        if not bl_url_hit and domain and domain in self.blacklist_urls:
            bl_url_hit = domain
            bl_url_match_type = 'protocol_agnostic'

        # 策略3: 子路径匹配（黑名单存的是父路径，输入是子页面）
        if not bl_url_hit:
            for bl_url in self.blacklist_urls:
                if bl_url and (url_lower == bl_url or url_lower.startswith(bl_url + '/') or url_lower.endswith(bl_url)):
                    bl_url_hit = bl_url
                    bl_url_match_type = 'subpath'
                    break

        if bl_url_hit:
            matched_meta, meta_lines = self._feature_meta_lines(self.blacklist_url_meta.get(bl_url_hit))
            details = [f'黑名单命中URL: {bl_url_hit} (匹配方式: {"精确" if bl_url_match_type == "exact" else "协议无关" if bl_url_match_type == "protocol_agnostic" else "子路径"})']
            details.extend(meta_lines or ['URL 已命中黑名单，直接判定为高风险'])
            return {
                'url': url,
                'domain': domain,
                'keyword_score': 1.0,
                'keyword_categories': ['黑名单命中'],
                'similarity_score': 0.0,
                'regex_score': 0.0,
                'feature_score': 0.0,
                'total_score': 1.0,
                'risk_level': '高',
                'details': details,
                'direct_blacklist_hit': True,
                'matched_feature_type': 'blacklist_url',
                'matched_feature_value': bl_url_hit,
                'matched_feature_title': matched_meta.get('title', ''),
                'matched_feature_reason': matched_meta.get('reason', ''),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            }

        # ====== 黑名单域名检查 ======
        bl_domain_hit = None
        bl_domain_match_type = ''

        # 策略1: 精确匹配（域名完全一致）
        if domain in self.blacklist_domains:
            bl_domain_hit = domain
            bl_domain_match_type = 'exact'

        # 策略2: 子域名匹配（黑名单存的是父域名，输入是子域名，如 sub.evil.com 匹配 evil.com）
        if not bl_domain_hit and domain and base_domain != domain:
            for bl_dom in self.blacklist_domains:
                if bl_dom and (domain == bl_dom or domain.endswith('.' + bl_dom) or base_domain == bl_dom or base_domain.endswith('.' + bl_dom)):
                    bl_domain_hit = bl_dom
                    bl_domain_match_type = 'subdomain'
                    break

        # 策略3: 基域匹配（黑名单存的是主域名）
        if not bl_domain_hit and base_domain and base_domain in self.blacklist_domains:
            bl_domain_hit = base_domain
            bl_domain_match_type = 'base_domain'

        # 策略4: 域名后缀匹配（黑名单存的是更短的域名片段）
        if not bl_domain_hit and domain:
            for bl_dom in self.blacklist_domains:
                if bl_dom and len(bl_dom) >= 5 and (domain.endswith('.' + bl_dom) or bl_dom.endswith('.' + domain)):
                    bl_domain_hit = bl_dom
                    bl_domain_match_type = 'suffix'
                    break

        if bl_domain_hit:
            matched_meta, meta_lines = self._feature_meta_lines(self.blacklist_domain_meta.get(bl_domain_hit))
            match_desc = {'exact': '精确匹配', 'subdomain': '子域名匹配', 'base_domain': '基域匹配', 'suffix': '后缀匹配'}.get(bl_domain_match_type, '匹配')
            details = [f'域名命中黑名单: {bl_domain_hit} (当前域名: {domain}, 匹配方式: {match_desc})']
            details.extend(meta_lines or ['域名已命中黑名单，直接判定为高风险'])
            return {
                'url': url,
                'domain': domain,
                'keyword_score': 1.0,
                'keyword_categories': ['黑名单命中'],
                'similarity_score': 0.0,
                'regex_score': 0.0,
                'feature_score': 0.0,
                'total_score': 1.0,
                'risk_level': '高',
                'details': details,
                'direct_blacklist_hit': True,
                'matched_feature_type': 'blacklist_domain',
                'matched_feature_value': bl_domain_hit,
                'matched_feature_title': matched_meta.get('title', ''),
                'matched_feature_reason': matched_meta.get('reason', ''),
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            }

        # Whitelist fast return.
        if enable_whitelist:
            white_domain = self._match_whitelist(domain)
            if white_domain:
                matched_meta, meta_lines = self._feature_meta_lines(self.whitelist_meta.get(white_domain))
                details = [f'白名单命 {white_domain}']
                details.extend(meta_lines or [f'whitelist matched: {white_domain}'])
                return {
                    'url': url,
                    'domain': domain,
                    'keyword_score': 0.0,
                    'keyword_categories': ['白名单命'],
                    'similarity_score': 0.0,
                    'regex_score': 0.0,
                    'feature_score': 0.0,
                    'total_score': 0.0,
                    'risk_level': '正常',
                    'details': details,
                    'whitelist_hit': True,
                    'matched_feature_type': 'domain',
                    'matched_feature_value': white_domain,
                    'matched_feature_title': matched_meta.get('title', ''),
                    'matched_feature_reason': matched_meta.get('reason', ''),
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                }

        # ============================================================
        # 🚀 快速判定机(Fast Path) - 引擎级直接判        # 如果某个引擎检测为钓鱼，则直接判定为钓鱼，无需复杂权重计算
        # ============================================================

        # 快速检: 强关键词匹配
        if enable_keyword:
            fast_kw_score, fast_kw_hits, fast_kw_categories = self.check_keywords(url)
            # 条件A: 单个超高权重关键(>=0.88)
            if fast_kw_score >= 0.88:
                details = [f'⚡快速判强关键词命中: score={fast_kw_score:.3f}']
                details.append(f'keywords: {"; ".join(fast_kw_hits[:5])}')
                return {
                    'url': url,
                    'domain': domain,
                    'keyword_score': fast_kw_score,
                    'keyword_categories': fast_kw_categories,
                    'similarity_score': 0.0,
                    'regex_score': 0.0,
                    'feature_score': 0.0,
                    'total_score': min(fast_kw_score * 1.1, 1.0),  # 提升到接.0
                    'risk_level': '高',
                    'details': details,
                    'fast_path_hit': True,
                    'fast_path_reason': 'strong_keyword_match',
                    'matched_feature_type': 'keyword_fast_path',
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                }
            # 条件B: 多个高权重关键词 (>=3个且每个>=0.65)
            high_weight_hits = [hit for hit in fast_kw_hits if any(
                w in str(hit).lower() for w in ['weight=0.9', 'weight=0.88', 'weight=0.85', 'weight=0.82'
            ])]
            if len(high_weight_hits) >= 3:
                details = [f'⚡快速判定：多高权重关键词命中: {len(high_weight_hits)}']
                details.append(f'keywords: {"; ".join(high_weight_hits[:5])}')
                return {
                    'url': url,
                    'domain': domain,
                    'keyword_score': fast_kw_score,
                    'keyword_categories': fast_kw_categories,
                    'similarity_score': 0.0,
                    'regex_score': 0.0,
                    'feature_score': 0.0,
                    'total_score': min(0.92, fast_kw_score + 0.15),
                    'risk_level': '高',
                    'details': details,
                    'fast_path_hit': True,
                    'fast_path_reason': 'multiple_high_weight_keywords',
                    'matched_feature_type': 'keyword_fast_path',
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                }

        # 快速检: 正则表达式强匹配
        fast_regex_score, fast_regex_hits = self.check_regex(url)
        if fast_regex_score >= 0.75:
            details = [f'⚡快速判正则强匹 score={fast_regex_score:.3f}']
            details.append(f'regex: {"; ".join(fast_regex_hits[:3])}')
            return {
                'url': url,
                'domain': domain,
                'keyword_score': 0.0,
                'keyword_categories': ['正则快速路'],
                'similarity_score': 0.0,
                'regex_score': fast_regex_score,
                'feature_score': 0.0,
                'total_score': min(fast_regex_score * 1.15, 1.0),
                'risk_level': '高',
                'details': details,
                'fast_path_hit': True,
                'fast_path_reason': 'strong_regex_match',
                'matched_feature_type': 'regex_fast_path',
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            }

        # 快速检测：域名特征强信号
        fast_feat_score, fast_feat_hits = self.check_domain_features(domain, url=url)
        feat_signal_str = ' '.join(str(h).lower() for h in fast_feat_hits)
        # 组合特征: 品牌仿冒 + 可疑TLD + 认证路径
        brand_impersonation = 'brand impersonation keyword' in feat_signal_str or 'visual brand impersonation' in feat_signal_str
        suspicious_tld = 'suspicious tld' in feat_signal_str or 'free-hosting' in feat_signal_str or 'disposable-host' in feat_signal_str
        auth_lure = 'auth lure path markers' in feat_signal_str or 'phishing-style auth endpoint' in feat_signal_str or 'legacy phishing delivery path' in feat_signal_str

        if (brand_impersonation and suspicious_tld and auth_lure) or \
           (brand_impersonation and fast_feat_score >= 0.55):
            details = [f'⚡快速判域名特征强信 score={fast_feat_score:.3f}']
            details.append(f'features: {"; ".join(fast_feat_hits[:5])}')
            return {
                'url': url,
                'domain': domain,
                'keyword_score': 0.0,
                'keyword_categories': ['特征快速路'],
                'similarity_score': 0.0,
                'regex_score': 0.0,
                'feature_score': fast_feat_score,
                'total_score': min(0.90, fast_feat_score + 0.30),
                'risk_level': '高',
                'details': details,
                'fast_path_hit': True,
                'fast_path_reason': 'strong_domain_features',
                'matched_feature_type': 'feature_fast_path',
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            }

        # 快速检: 多引擎协同信(2个以上引擎给出中等强度信
        engine_signals = []
        if enable_keyword:
            kw_s, _, _ = self.check_keywords(url)
            if kw_s >= 0.65:
                engine_signals.append(('keyword', kw_s))
        sim_s, _ = self.check_domain_similarity(domain)
        if sim_s >= 0.6:
            engine_signals.append(('similarity', sim_s))
        if fast_regex_score >= 0.5:
            engine_signals.append(('regex', fast_regex_score))
        if fast_feat_score >= 0.45:
            engine_signals.append(('feature', fast_feat_score))

        strong_signal_names = {engine for engine, score in engine_signals if score >= 0.65}
        has_direct_threat_signal = bool(strong_signal_names & {'keyword', 'regex'}) or (
            'feature' in strong_signal_names and fast_feat_score >= 0.70
        )

        if len(engine_signals) >= 2 and has_direct_threat_signal:
            avg_signal = sum(s for _, s in engine_signals) / len(engine_signals)
            if avg_signal >= 0.62:
                details = [f'⚡快速判多引擎协同 {len(engine_signals)} 个引擎']
                details.extend([f'{engine}: {score:.3f}' for engine, score in engine_signals])
                total_score = min(0.88, avg_signal + 0.20)
                return {
                    'url': url,
                    'domain': domain,
                    'keyword_score': next((s for e, s in engine_signals if e == 'keyword'), 0),
                    'keyword_categories': ['多引擎协'],
                    'similarity_score': next((s for e, s in engine_signals if e == 'similarity'), 0),
                    'regex_score': next((s for e, s in engine_signals if e == 'regex'), 0),
                    'feature_score': next((s for e, s in engine_signals if e == 'feature'), 0),
                    'total_score': total_score,
                    'risk_level': '高' if total_score >= 0.75 else '中',
                    'details': details,
                    'fast_path_hit': True,
                    'fast_path_reason': 'multi_engine_consensus',
                    'matched_feature_type': 'consensus_fast_path',
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                }

        # 执行各项检测（正常流程，如果未被快速路径捕获）
        kw_score, kw_hits, kw_categories = self.check_keywords(url) if enable_keyword else (0.0, [], [])
        sim_score, sim_hits = self.check_domain_similarity(domain) if enable_similarity else (0.0, [])
        regex_score, regex_hits = self.check_regex(url)
        feat_score, feat_hits = self.check_domain_features(domain, url=url)
        base_domain = self._base_domain(domain)
        try:
            parsed = urlparse(url)
        except (ValueError, AttributeError):
            parsed = None
        path_is_root_like = self._is_root_like_url(parsed)
        labels = [part for part in domain.split('.') if part]

        if base_domain in self.trusted_domains:
            if kw_hits and all(any(marker in hit for marker in GENERIC_SECURITY_KEYWORDS) for hit in kw_hits):
                kw_score = min(kw_score, 0.08)
                kw_hits.append(f'trusted baseline adjusted: {base_domain}')
            feat_score = max(0.0, feat_score - 0.12)

        # 加权计算总得分
        weighted_parts = []
        total_weight = 0.0
        if enable_keyword:
            weighted_parts.append(kw_score * 0.4)
            total_weight += 0.4
        if enable_similarity:
            weighted_parts.append(sim_score * 0.3)
            total_weight += 0.3
        weighted_parts.append(regex_score * 0.2)
        total_weight += 0.2
        weighted_parts.append(feat_score * 0.1)
        total_weight += 0.1

        total_score = min(sum(weighted_parts) / total_weight if total_weight else 0.0, 1.0)

        suspicious_signal_count = sum(
            1
            for score in (kw_score, sim_score, regex_score, feat_score)
            if float(score or 0.0) >= 0.32
        )
        strong_brand_signal = any('brand impersonation keyword' in hit for hit in feat_hits)
        suspicious_tld_signal = any('suspicious TLD' in hit for hit in feat_hits)
        if strong_brand_signal and suspicious_signal_count >= 2:
            total_score = min(1.0, total_score + 0.16)
        elif suspicious_tld_signal and suspicious_signal_count >= 2:
            total_score = min(1.0, total_score + 0.12)
        elif feat_score >= 0.45 and kw_score >= 0.35:
            total_score = min(1.0, total_score + 0.08)
        elif kw_score >= 0.8 and feat_score >= 0.18:
            total_score = min(1.0, total_score + 0.12)
        elif kw_score >= 0.7 and suspicious_signal_count >= 2:
            total_score = min(1.0, total_score + 0.08)

        high_risk_feature_hits = ' '.join(feat_hits).lower()
        if 'malware-like downloadable file' in high_risk_feature_hits:
            total_score = max(total_score, 0.78)
        elif all(marker in high_risk_feature_hits for marker in ('free-hosting combined with auth or brand lure', 'auth lure path markers')) and 'encoded or opaque query payload' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'brand impersonation keyword' in high_risk_feature_hits and 'brand lure domain context present' in high_risk_feature_hits:
            total_score = max(total_score, 0.42)
        elif 'visual brand impersonation' in high_risk_feature_hits and 'multiple auth lure tokens in domain' in high_risk_feature_hits:
            total_score = max(total_score, 0.72)
        elif 'visual brand impersonation' in high_risk_feature_hits and 'auth lure path markers' in high_risk_feature_hits:
            total_score = max(total_score, 0.64)
        elif 'visual brand impersonation' in high_risk_feature_hits and 'visual brand lure domain context present' in high_risk_feature_hits:
            total_score = max(total_score, 0.58)
        elif 'brand impersonation keyword' in high_risk_feature_hits and 'multiple auth lure tokens in domain' in high_risk_feature_hits:
            total_score = max(total_score, 0.72)
        elif 'brand impersonation keyword' in high_risk_feature_hits and 'suspicious tld' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'brand impersonation keyword' in high_risk_feature_hits and 'too many subdomains' in high_risk_feature_hits:
            total_score = max(total_score, 0.50)
        elif 'legacy phishing delivery path' in high_risk_feature_hits and 'brand lure tokens' in high_risk_feature_hits:
            total_score = max(total_score, 0.56)
        elif 'legacy phishing delivery path' in high_risk_feature_hits and 'auth lure path markers' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'legacy phishing delivery path' in high_risk_feature_hits and 'non-asset content hidden under static/cms path' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'embedded domain-style path segment' in high_risk_feature_hits and 'non-asset content hidden under static/cms path' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'embedded domain-style path segment' in high_risk_feature_hits and 'brand lure tokens' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'brand lure tokens' in high_risk_feature_hits and 'auth lure path markers' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'free-hosting domain with auth lure tokens' in high_risk_feature_hits and 'auth lure path markers' in high_risk_feature_hits:
            total_score = max(total_score, 0.56)
        elif 'free-hosting auth page endpoint' in high_risk_feature_hits and 'free-hosting domain with auth lure tokens' in high_risk_feature_hits:
            total_score = max(total_score, 0.56)
        elif 'free-hosting auth page endpoint' in high_risk_feature_hits and 'randomized label on disposable-host suffix' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'multiple auth lure fragments in domain label' in high_risk_feature_hits and 'phishing-style auth endpoint' in high_risk_feature_hits:
            total_score = max(total_score, 0.52)
        elif 'encoded or opaque path payload' in high_risk_feature_hits and 'auth lure path markers' in high_risk_feature_hits:
            total_score = max(total_score, 0.50)
        elif 'brand lure tokens' in high_risk_feature_hits and 'multiple auth lure tokens in domain' in high_risk_feature_hits:
            total_score = max(total_score, 0.68)
        elif 'path auth lure markers present' in high_risk_feature_hits and 'opaque short path segment' in high_risk_feature_hits:
            total_score = max(total_score, 0.50)
        elif 'compromised-site style delivery path' in high_risk_feature_hits:
            total_score = max(total_score, 0.46)
        elif 'free-hosting combined with auth or brand lure' in high_risk_feature_hits and 'brand lure tokens' in high_risk_feature_hits:
            total_score = max(total_score, 0.50)
        elif 'multiple random-looking host labels' in high_risk_feature_hits:
            total_score = max(total_score, 0.42)
        elif 'hash-like host label' in high_risk_feature_hits and 'opaque host label under .cn' in high_risk_feature_hits:
            total_score = max(total_score, 0.46)
        elif 'hash-like host label' in high_risk_feature_hits:
            total_score = max(total_score, 0.36)
        elif 'random-looking host label' in high_risk_feature_hits and 'suspicious tld' in high_risk_feature_hits:
            total_score = max(total_score, 0.42)
        elif 'random-looking host label' in high_risk_feature_hits and 'opaque host label under .cn' in high_risk_feature_hits:
            total_score = max(total_score, 0.36)
        elif 'random-looking host label' in high_risk_feature_hits and 'free-hosting or disposable-host suffix' in high_risk_feature_hits:
            total_score = max(total_score, 0.42)
        elif 'multiple opaque path segments' in high_risk_feature_hits and 'random-looking host label' in high_risk_feature_hits:
            total_score = max(total_score, 0.42)
        elif 'multiple opaque path segments' in high_risk_feature_hits:
            total_score = max(total_score, 0.34)
        elif 'clustered opaque path chain' in high_risk_feature_hits:
            total_score = max(total_score, 0.36)
        elif 'legacy script endpoint on random-looking host' in high_risk_feature_hits and 'random-looking host label' in high_risk_feature_hits:
            total_score = max(total_score, 0.32)
        elif 'pseudo-asset endpoint' in high_risk_feature_hits:
            total_score = max(total_score, 0.50)
        elif 'dynamic page hidden under static/cms path' in high_risk_feature_hits:
            total_score = max(total_score, 0.50)
        elif 'anomalous short lure filename' in high_risk_feature_hits:
            total_score = max(total_score, 0.36)
        elif 'placeholder-style lure path' in high_risk_feature_hits and 'brand impersonation keyword' in high_risk_feature_hits:
            total_score = max(total_score, 0.42)
        elif 'placeholder-style lure path' in high_risk_feature_hits and 'opaque host label under .sbs' in high_risk_feature_hits:
            total_score = max(total_score, 0.42)
        elif 'exact short control path' in high_risk_feature_hits:
            total_score = max(total_score, 0.32)
        elif 'single-letter script endpoint' in high_risk_feature_hits:
            total_score = max(total_score, 0.32)
        elif 'assignment-style filename in path' in high_risk_feature_hits:
            total_score = max(total_score, 0.32)
        elif 'weak legacy phishing endpoint' in high_risk_feature_hits:
            total_score = max(total_score, 0.32)
        elif 'suspicious domain phrase' in high_risk_feature_hits:
            total_score = max(total_score, 0.32)
        elif 'non-asset content hidden under static/cms path' in high_risk_feature_hits:
            total_score = max(total_score, 0.34)
        elif 'brand lure hidden under static/cms path' in high_risk_feature_hits:
            total_score = max(total_score, 0.46)
        elif 'brand lure tokens' in high_risk_feature_hits and 'encoded or opaque path payload' in high_risk_feature_hits:
            total_score = max(total_score, 0.46)
        elif 'brand lure embedded in query parameters' in high_risk_feature_hits:
            total_score = max(total_score, 0.46)
        elif 'dense auth lure domain label' in high_risk_feature_hits and 'multiple auth lure fragments in domain label' in high_risk_feature_hits:
            total_score = max(total_score, 0.46)
        elif 'custom lure label on disposable-host domain' in high_risk_feature_hits and 'free-hosting or disposable-host suffix' in high_risk_feature_hits:
            total_score = max(total_score, 0.42)
        elif 'dense auth lure domain label' in high_risk_feature_hits:
            total_score = max(total_score, 0.34)
        elif 'known short-link service' in high_risk_feature_hits and ('encoded or opaque query payload' in high_risk_feature_hits or '?' in url):
            total_score = max(total_score, 0.46)

        if (
            'auth lure path markers' in high_risk_feature_hits
            and 'path auth lure markers present' not in high_risk_feature_hits
            and 'non-asset content hidden under static/cms path' in high_risk_feature_hits
            and 'brand lure tokens' not in high_risk_feature_hits
            and 'brand lure embedded in query parameters' not in high_risk_feature_hits
        ):
            total_score = min(total_score, 0.28)

        calm_service_subdomain = (
            path_is_root_like
            and len(labels) >= 3
            and regex_score <= 0.0
            and 'random-looking host label' not in high_risk_feature_hits
            and 'multiple random-looking host labels' not in high_risk_feature_hits
            and 'brand lure tokens' not in high_risk_feature_hits
            and 'brand impersonation keyword' not in high_risk_feature_hits
            and 'multiple auth lure fragments in domain label' not in high_risk_feature_hits
            and 'dense auth lure domain label' not in high_risk_feature_hits
            and 'suspicious domain phrase' not in high_risk_feature_hits
            and 'suspicious tld' not in high_risk_feature_hits
            and 'free-hosting' not in high_risk_feature_hits
            and 'known short-link service' not in high_risk_feature_hits
        )
        if calm_service_subdomain:
            if kw_score >= 0.7:
                total_score = max(total_score, kw_score * 0.90)
            elif kw_score >= 0.5:
                total_score = max(total_score, kw_score * 0.75)
            elif kw_score >= 0.35:
                total_score = max(total_score, kw_score * 0.60)
            elif kw_score >= 0.20:
                total_score = max(total_score, kw_score * 0.45)
            elif kw_score >= 0.10:
                total_score = max(total_score, kw_score * 0.30)
            else:
                total_score = min(total_score, 0.12)

        trusted_infra_domain = (
            path_is_root_like
            and any(domain == suffix or domain.endswith(f'.{suffix}') for suffix in TRUSTED_INFRASTRUCTURE_SUFFIXES)
        )
        if trusted_infra_domain:
            total_score = min(total_score, 0.12)

        if total_score >= 0.68:
            risk_level = ''
        elif total_score >= 0.30:
            risk_level = ''
        elif total_score >= 0.16:
            risk_level = ''
        else:
            risk_level = '正常'

        # 汇总详细信息
        details = []
        if kw_categories:
            details.append('关键词分 ' + ' / '.join(kw_categories))
        if kw_hits:
            details.append('keywords: ' + '; '.join(kw_hits))
        if sim_hits:
            details.append('similarity: ' + '; '.join(sim_hits))
        if regex_hits:
            details.append('regex: ' + '; '.join(regex_hits))
        if feat_hits:
            details.append('domain features: ' + '; '.join(feat_hits))
        if not details:
            details.append('no obvious suspicious features detected')

        return {
            'url': url,
            'domain': domain,
            'keyword_score': round(kw_score, 3),
            'keyword_categories': kw_categories,
            'similarity_score': round(sim_score, 3),
            'regex_score': round(regex_score, 3),
            'feature_score': round(feat_score, 3),
            'total_score': round(total_score, 3),
            'risk_level': risk_level,
            'details': details,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        }

    def detect_batch(self, urls):
        """
        批量检测多个URL        
        参数:
            urls: URL列表
            
        返回:
            list: 检测结果列"        """
        return [self.detect(url) for url in urls]


def ensure_builtin_offline_library_seeded(db_path=DB_PATH):
    if not os.path.exists(db_path):
        return {'whitelist_inserted': 0, 'whitelist_updated': 0, 'keywords_inserted': 0}

    whitelist_inserted = 0
    whitelist_updated = 0
    keywords_inserted = 0
    supplemental_keywords, supplemental_category_map = OfflineDetector._build_supplemental_keywords()

    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()

        for domain in sorted(TRUSTED_BASELINE_DOMAINS):
            description = _serialize_feature_meta(reason=_default_whitelist_reason(domain))
            cursor.execute(
                """
                INSERT OR IGNORE INTO feature_library (feature_type, feature_value, description, risk_weight, source)
                VALUES (?, ?, ?, ?, ?)
                """,
                ('domain', domain, description, -0.9, '系统基线白名'),
            )
            whitelist_inserted += max(cursor.rowcount, 0)
            cursor.execute(
                """
                UPDATE feature_library
                SET description = COALESCE(NULLIF(description, ''), ?),
                    source = CASE
                        WHEN source IS NULL OR source = '' THEN ?
                        ELSE source
                    END
                WHERE feature_type = 'domain'
                  AND feature_value = ?
                  AND risk_weight < 0
                """,
                (description, '系统基线白名', domain),
            )
            whitelist_updated += max(cursor.rowcount, 0)

        for keyword, weight in supplemental_keywords:
            categories = ' / '.join(supplemental_category_map.get(keyword, []))
            description = _serialize_feature_meta(reason=f'系统补充词库：{categories}' if categories else '系统补充词库')
            cursor.execute(
                """
                INSERT OR IGNORE INTO feature_library (feature_type, feature_value, description, risk_weight, source)
                VALUES (?, ?, ?, ?, ?)
                """,
                ('keyword', keyword, description, float(weight), '系统补充词库'),
            )
            keywords_inserted += max(cursor.rowcount, 0)

        conn.commit()

    return {
        'whitelist_inserted': whitelist_inserted,
        'whitelist_updated': whitelist_updated,
        'keywords_inserted': keywords_inserted,
    }


if __name__ == '__main__':
    detector = OfflineDetector()
    while True:
        url = input('\n>>> ').strip()
        if url.lower() in ('q', 'quit'):
            break
        if not url:
            continue
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        result = detector.detect(url)
        print(f"\nrisk: {result['risk_level']}  score: {result['total_score']}")
        for detail in result['details']:
            print(f'  {detail}')
