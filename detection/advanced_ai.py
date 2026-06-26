"""
AI智能检测模块。

本模块实现基于机器学习的钓鱼链接检测功能，包括：
- URL特征提取 + XGBoost 模型预测
- DistilBERT 深度学习文本分类模型

采用分层检测策略：规则库 -> IP信誉 -> XGBoost -> DistilBERT
仅在决策边界附近才启用DistilBERT，兼顾速度和精度。

注意：本模块处理 Windows 下 torch / DLL 加载的兼容性问题。
"""

import os
import sys
import time
import threading
import ctypes
import logging

_logger = logging.getLogger(__name__)


def _is_runtime_policy_blocked(exc):
    text = str(exc or '')
    markers = (
        '应用程序控制策略已阻止此文件',
        '_pocketfft_umath',
        'DLL load failed',
    )
    return any(marker in text for marker in markers)

def _clean_path_for_torch():
    """
    确保torch DLL依赖正确加载。
    
    在Windows环境下，需要确保PATH环境变量中包含torch所需的DLL路径。
    此函数会清理非ASCII路径并添加必要的Python和torch目录。
    """
    if 'torch' in sys.modules:
        return
    path_env = os.environ.get('PATH', '')
    clean_paths = []
    added_dirs = []
    for p in path_env.split(os.pathsep):
        if not p:
            continue
        try:
            p.encode('ascii')
            clean_paths.append(p)
        except UnicodeEncodeError:
            pass
    python_dir = os.path.dirname(sys.executable)
    required_paths = [
        python_dir,
        os.path.join(python_dir, 'DLLs'),
        os.path.join(python_dir, 'Lib', 'site-packages'),
        os.path.join(python_dir, 'Lib', 'site-packages', 'torch', 'lib'),
    ]
    for required_path in required_paths:
        if os.path.exists(required_path) and required_path not in clean_paths:
            clean_paths.insert(0, required_path)
        if os.name == 'nt' and hasattr(os, 'add_dll_directory') and os.path.exists(required_path):
            try:
                added_dirs.append(os.add_dll_directory(required_path))
            except (OSError, RuntimeError):
                pass
    os.environ['PATH'] = os.pathsep.join(clean_paths)
    # 避免强制二次DLL加载。在GUI进程中torch可能已被预加载，
    # 在Windows上重复加载核心torch DLL可能导致运行时不稳定。

_clean_path_for_torch()


def _can_load_transformers():
    """
    检查是否可以安全加载transformers库。
    
    返回:
        bool: 如果可以安全加载返回True
        
    说明:
        在Qt GUI应用运行时加载transformers可能导致问题，
        此函数检查QApplication实例是否存在来判断。
    """
    try:
        from qt_compat import QApplication
        if QApplication.instance() is not None:
            return False
    except (ImportError, RuntimeError):
        pass
    return True

import joblib
import numpy as np
import re
import socket
import requests
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AI_TRAINING_DIR = os.path.join(BASE_DIR, 'ai_training')
if AI_TRAINING_DIR not in sys.path:
    sys.path.insert(0, AI_TRAINING_DIR)

# URL特征名称列表，用于结果解释
FEATURE_NAMES = [
    "URL长度", "域名长度", "是否为IP", "TLD长度", "子域名数量",
    "字母数量", "数字数量", "特殊字符数量", "等号数量", "问号数量",
    "&符号数量", "点号数量", "短横线数量", "下划线数量", "字母比例",
    "数字比例", "特殊字符比例", "是否HTTPS", "斜杠数量", "熵值",
    "路径长度", "查询字符串长度"
]
from feature_extractor import extract_url_features

# 加载DistilBERT模型（如果可用）
if _can_load_transformers():
    try:
        from transformers import pipeline
        DISTILBERT_AVAILABLE = True
    except ImportError as e:
        DISTILBERT_AVAILABLE = False
        _logger.warning(f"transformers加载失败: {e}")
else:
    DISTILBERT_AVAILABLE = False

class AdvancedAIDetector:
    """
    高级AI检测器 - 基于机器学习的钓鱼链接检测。
    
    该类整合多种AI检测方法：
    1. 规则库检测：快速匹配已知风险模式
    2. IP信誉检测：检查域名IP是否为代理/托管服务器
    3. XGBoost模型：基于URL特征的机器学习预测
    4. DistilBERT模型：深度学习文本分类（仅边界情况启用）
    
    采用分层检测策略，优先使用快速方法，仅在必要时启用重型模型。
    """
    
    def __init__(self):
        """
        初始化AI检测器。
        
        初始化过程包括：
        - 加载XGBoost融合模型
        - 初始化规则库
        - 设置缓存
        """
        # XGBoost模型延迟加载，首次detect时加载
        self.xgb_model = None
        self.scaler = None
        self._load_xgb_model()

        # DistilBERT按需加载，避免拖慢登录后的初始化
        self.distilbert_pipe = None
        self._distilbert_loaded = False

        # 规则库（简单示例）
        self.rules = [
            self._rule_ip_domain,
            self._rule_high_port,
            self._rule_short_domain,
        ]

        # IP信誉缓存（可选）
        self.ip_cache = {}
        self.analysis_cache = {}
        self.cache_lock = threading.Lock()
        self.cache_ttl_seconds = 120
        self.cache_max_entries = 2048

    def _normalize_url(self, url):
        """
        规范化URL格式。
        
        参数:
            url: 原始URL字符串
            
        返回:
            str: 规范化后的URL（确保有协议前缀）
        """
        url = (url or '').strip()
        if not url:
            return url
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        return url

    def _get_cached_analysis(self, url):
        """
        获取缓存的分析结果。
        
        参数:
            url: URL字符串
            
        返回:
            dict: 缓存的分析结果，不存在或已过期返回None
        """
        now = time.time()
        with self.cache_lock:
            entry = self.analysis_cache.get(url)
            if not entry:
                return None
            if now - entry['ts'] > self.cache_ttl_seconds:
                self.analysis_cache.pop(url, None)
                return None
            return entry['result']

    def _set_cached_analysis(self, url, result):
        """
        设置缓存的分析结果。
        
        参数:
            url: URL字符串
            result: 分析结果
        """
        with self.cache_lock:
            if len(self.analysis_cache) >= self.cache_max_entries:
                self.analysis_cache.clear()
            self.analysis_cache[url] = {'ts': time.time(), 'result': result}

    def _load_xgb_model(self):
        """
        加载XGBoost融合模型。
        
        从ai_training/models目录加载预训练的模型和标准化器。
        """
        model_path = os.path.join(AI_TRAINING_DIR, 'models', 'phishing_detector_ml_fused.pkl')
        scaler_path = os.path.join(AI_TRAINING_DIR, 'models', 'scaler_fused.pkl')
        if os.path.exists(model_path) and os.path.exists(scaler_path):
            try:
                self.xgb_model = joblib.load(model_path)
                self.scaler = joblib.load(scaler_path)
                _logger.info("已加载XGBoost融合模型")
            except Exception as e:
                if _is_runtime_policy_blocked(e):
                    _logger.debug(f"XGBoost融合模型受运行环境限制，已自动降级: {e}")
                else:
                    _logger.warning(f"加载XGBoost模型失败: {e}")

    def _load_distilbert(self):
        """
        延迟加载DistilBERT模型。
        
        仅在需要时加载，避免启动时的性能开销。
        """
        if self._distilbert_loaded:
            return
        self._distilbert_loaded = True
        # 指向项目内已经训练好的模型
        model_dir = os.path.join(AI_TRAINING_DIR, 'models', 'distilbert_phishing')
        if os.path.exists(model_dir):
            try:
                self.distilbert_pipe = pipeline("text-classification", model=model_dir, tokenizer=model_dir)
                _logger.info("已加载 DistilBERT 模型")
            except Exception as e:
                _logger.warning(f"加载 DistilBERT 失败: {e}")
        else:
            _logger.warning("DistilBERT 模型目录不存在")

    # ---------- 规则库 ----------
    def _rule_ip_domain(self, url):
        """
        规则：检测是否直接使用IP地址作为域名。
        
        参数:
            url: URL字符串
            
        返回:
            tuple: (得分, 原因说明)
        """
        match = re.search(r'https?://(\d+\.\d+\.\d+\.\d+)', url)
        if match:
            return 0.86, "直接使用 IP 地址作为访问域名"
        return 0.0, None

    def _rule_high_port(self, url):
        """
        规则：检测是否使用非常规端口。
        
        参数:
            url: URL字符串
            
        返回:
            tuple: (得分, 原因说明)
        """
        match = re.search(r':(\d+)', url)
        if match:
            port = int(match.group(1))
            if port not in [80, 443]:
                return (0.58 if port >= 1024 else 0.46), f"使用非常规端口：{port}"
        return 0.0, None

    def _rule_short_domain(self, url):
        """
        规则：检测域名长度是否异常偏短。
        
        参数:
            url: URL字符串
            
        返回:
            tuple: (得分, 原因说明)
        """
        domain = urlparse(url).netloc
        if len(domain) < 5:
            return 0.34, "域名长度异常偏短"
        return 0.0, None

    def _calibrate_probability(self, url, prob):
        """
        校准模型原始概率，减少良性误报。
        
        参数:
            url: URL字符串
            prob: 原始概率值
            
        返回:
            float: 校准后的概率值
            
        说明:
            根据URL特征调整概率：
            - HTTPS、www前缀、知名域名等降低概率
            - 敏感词、长域名、特殊字符等提高概率
        """
        parsed = urlparse(url)
        host = (parsed.netloc or '').lower()
        whole = str(url or '').lower()
        suspicious_tokens = (
            'login', 'signin', 'verify', 'secure', 'account',
            'confirm', 'token=', 'redirect=', 'session=', '%40', '@'
        )

        benign_bonus = 0.0
        suspicious_bonus = 0.0

        if parsed.scheme == 'https':
            benign_bonus += 0.08
        if host.startswith('www.'):
            benign_bonus += 0.03
        if host.count('.') <= 2:
            benign_bonus += 0.04
        if not any(token in whole for token in suspicious_tokens):
            benign_bonus += 0.06
        if any(part in host for part in ('gov', 'edu', 'microsoft.com', 'google.com', 'apple.com', 'office.com')):
            benign_bonus += 0.06

        if any(token in whole for token in suspicious_tokens):
            suspicious_bonus += 0.08
        if host and len(host) >= 22 and any(ch.isdigit() for ch in host):
            suspicious_bonus += 0.05
        if whole.count('-') >= 3 or whole.count('.') >= 5:
            suspicious_bonus += 0.04

        adjusted = float(prob) + suspicious_bonus - benign_bonus
        return max(0.0, min(adjusted, 1.0))

    # ---------- IP信誉（在线查询，可替换为本地黑名单）----------
    def check_ip_reputation(self, domain):
        """
        查询IP信誉。
        
        参数:
            domain: 域名
            
        返回:
            tuple: (得分, 原因说明)
            
        说明:
            使用ip-api.com查询IP是否为代理/VPN或托管服务器。
            结果会被缓存以减少API调用。
        """
        import socket
        try:
            ip = socket.gethostbyname(domain)
        except (socket.gaierror, socket.herror, socket.timeout, OSError):
            return 0.0, None
        if ip in self.ip_cache:
            return self.ip_cache[ip]
        try:
            resp = requests.get(f"http://ip-api.com/json/{ip}?fields=proxy,hosting", timeout=2)
            data = resp.json()
            score = 0.0
            reason = None
            if data.get('proxy'):
                score = 0.68
                reason = "代理/VPN"
            elif data.get('hosting'):
                score = 0.18
                reason = "托管服务器"
            result = (score, reason)
            self.ip_cache[ip] = result
            return result
        except (requests.RequestException, ValueError, KeyError):
            return 0.0, None

    # ---------- 串联检测主函数 ----------
    def analyze(self, url):
        """
        执行AI检测的主入口方法。
        
        参数:
            url: 待检测的URL
            
        返回:
            dict: 检测结果，包含以下字段：
                - risk: 风险等级（高/中/低/正常）
                - confidence: 置信度得分
                - reasons: 原因列表
                - suggestion: 建议信息
                
        说明:
            检测流程：
            1. 规则库快速检测
            2. IP信誉检测
            3. XGBoost模型预测
            4. 仅在边界情况启用DistilBERT
        """
        url = self._normalize_url(url)
        cached = self._get_cached_analysis(url)
        if cached is not None:
            return cached

        # 步骤1：规则库
        for rule in self.rules:
            score, reason = rule(url)
            if score > 0:
                if score >= 0.82:
                    risk = '高'
                elif score >= 0.56:
                    risk = '中'
                else:
                    risk = '低'
                result = {
                    'risk': risk,
                    'confidence': score,
                    'reasons': [f"规则命中: {reason}"],
                    'suggestion': '此链接可能存在风险，请谨慎访问。'
                }
                self._set_cached_analysis(url, result)
                return result

        # 步骤2：IP信誉
        domain = urlparse(url).netloc
        ip_score, ip_reason = self.check_ip_reputation(domain)
        if ip_score >= 0.62:
            result = {
                'risk': '高' if ip_score >= 0.82 else '中',
                'confidence': ip_score,
                'reasons': [f"IP 信誉: {ip_reason}"],
                'suggestion': 'IP 信誉存在明显异常，请结合其他结果核验。'
            }
            self._set_cached_analysis(url, result)
            return result

        # 步骤3：XGBoost预测
        if self.xgb_model is None:
            result = self._fallback(url)
            self._set_cached_analysis(url, result)
            return result

        try:
            features = extract_url_features(url)
            if len(features) != 22:
                result = self._fallback(url)
                self._set_cached_analysis(url, result)
                return result
            features_scaled = self.scaler.transform([features])
            prob = self.xgb_model.predict_proba(features_scaled)[0]
            prob_phish = self._calibrate_probability(url, prob[1])

            # 如果概率足够高或低，直接返回
            if prob_phish > 0.90:
                result = self._build_result(prob_phish, "XGBoost 高置信度命中", features)
                self._set_cached_analysis(url, result)
                return result
            elif prob_phish < 0.12:
                result = self._build_result(prob_phish, "XGBoost 低风险判定", features)
                self._set_cached_analysis(url, result)
                return result

            # 仅在决策边界附近才启用 DistilBERT，兼顾速度和精度
            if self.distilbert_pipe is None and DISTILBERT_AVAILABLE and 0.42 <= prob_phish <= 0.62:
                self._load_distilbert()
            if self.distilbert_pipe is not None and 0.42 <= prob_phish <= 0.62:
                bert_result = self.distilbert_pipe(url, truncation=True, max_length=128)[0]
                label = str(bert_result.get('label', '')).upper()
                score_raw = float(bert_result.get('score', 0.5))
                score_bert = score_raw if label in ('LABEL_1', 'PHISHING', 'POSITIVE') else 1 - score_raw
                final_prob = self._calibrate_probability(url, prob_phish * 0.72 + score_bert * 0.28)
                result = self._build_result(final_prob, f"XGBoost({prob_phish:.2f}) + DistilBERT({score_bert:.2f}) 融合判定", features)
                self._set_cached_analysis(url, result)
                return result
            else:
                result = self._build_result(prob_phish, "XGBoost 主判定", features)
                self._set_cached_analysis(url, result)
                return result
        except Exception as e:
            _logger.error(f"AI 检测异常: {e}")
            result = self._fallback(url)
            self._set_cached_analysis(url, result)
            return result

    def _build_result(self, prob, reason, features=None):
        """
        构建检测结果。
        
        参数:
            prob: 概率值
            reason: 原因说明
            features: URL特征列表（可选）
            
        返回:
            dict: 标准化的检测结果
        """
        if prob >= 0.90:
            risk = "高"
        elif prob >= 0.72:
            risk = "中"
        elif prob >= 0.42:
            risk = "低"
        else:
            risk = "正常"
        reasons = [reason]
        if features is not None and prob < 0.2:
            key_indices = [0, 1, 6, 8, 9, 18, 19]
            feature_desc = []
            for idx in key_indices:
                name = FEATURE_NAMES[idx]
                value = features[idx]
                if idx == 6:
                    feature_desc.append(f"{name}:{int(value)}")
                elif idx == 19:
                    feature_desc.append(f"{name}:{value:.2f}")
                else:
                    feature_desc.append(f"{name}:{int(value)}")
            reasons.append("关键特征: " + " ".join(feature_desc))
        return {
            'risk': risk,
            'confidence': prob,
            'reasons': reasons,
            'suggestion': '请结合在线情报、离线规则和页面行为综合判断。'
        }

    def _fallback(self, url):
        """
        降级检测规则 - 在模型不可用时使用。
        
        参数:
            url: URL字符串
            
        返回:
            dict: 检测结果
            
        说明:
            使用保守的规则进行检测，减少误报。
            检查敏感词、品牌词和可疑结构。
        """
        url_lower = url.lower()
        risk = "正常"
        confidence = 0.18
        reasons = []
        sensitive_hits = sum(1 for kw in ['login', 'signin', 'verify', 'secure', 'account'] if kw in url_lower)
        brand_hits = sum(1 for kw in ['bank', 'paypal', 'apple', 'microsoft', 'alipay'] if kw in url_lower)
        suspicious_structure = sum(1 for token in ['@', '%', 'token=', 'redirect=', 'session=', 'confirm'] if token in url_lower)
        if sensitive_hits >= 2 or (sensitive_hits >= 1 and suspicious_structure >= 1):
            risk = "低"
            confidence = 0.34
            reasons.append("URL 含有敏感操作词")
        if brand_hits >= 1 and suspicious_structure >= 1:
            risk = "中"
            confidence = max(confidence, 0.52)
            reasons.append("品牌词与可疑参数同时出现")
        if not reasons:
            reasons = ["降级模式：未命中明显高风险规则"]
        return {
            'risk': risk,
            'confidence': confidence,
            'reasons': reasons,
            'suggestion': '当前为降级规则结果，建议结合在线情报和页面行为进一步判断。'
        }
