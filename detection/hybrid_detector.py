"""混合检测器模块"

本模块实现钓鱼链接检测的核心调度逻辑，整合离线规则、在线情报、AI分析
多模态融合、行为分析、自适应学习和关系图谱等多种检测引擎，通过加权融合
算法得出最终的风险评分

主要功能
- 延迟加载各检测引擎，减少启动时间
- 并发执行多个检测任务，提高检测效
- LRU缓存机制，避免重复检
- 结果加权融合与风险等级判
- 检测结果持久化存储
"""

import copy
import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor, as_completed, wait
from datetime import datetime
from urllib.parse import urlparse, urlunparse

import configparser

from performance_monitor import record_metric
from url_utils import normalize_user_url

_logger = logging.getLogger(__name__)


def _is_runtime_policy_blocked(exc):
    text = str(exc or '')
    markers = (
        '应用程序控制策略已阻止此文件',
        '_pocketfft_umath',
        'DLL load failed',
    )
    return any(marker in text for marker in markers)

# 数据库和配置文件路径
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'phishing.db')
CONFIG_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'config.ini')


class DetectorManager:
    """
    检测器管理- 单例模式
    
    统一管理所有检测器实例的创建和缓存，避免模块级全局变量
    使用类属性存储延迟导入的类引用和实例，确保线程安全
    """
    
    _instance = None
    _lock = threading.RLock()
    
    _detector_classes = {}
    _detector_instances = {}
    _detector_errors = {}
    _reported_unavailable = set()

    @classmethod
    def _mark_unavailable(cls, name, exc):
        reason = str(exc or 'runtime unavailable')
        cls._detector_errors[name] = reason
        if name in cls._reported_unavailable:
            return
        cls._reported_unavailable.add(name)
        if _is_runtime_policy_blocked(reason):
            _logger.debug(f'{name} detector unavailable, downgraded by runtime policy: {reason}')
        else:
            _logger.warning(f'{name} detector unavailable: {reason}')

    @classmethod
    def unavailable_reason(cls, name):
        return str(cls._detector_errors.get(name, '') or '')
    
    @classmethod
    def get_instance(cls):
        """获取单例实例"""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance
    
    @classmethod
    def get_detector_class(cls, name):
        """
        获取检测器类引用（延迟导入）
        
        参数:
            name: 检测器名称（offline/online/ai/multimodal/behavior/adaptive/graph
            
        返回:
            检测器类，如果导入失败返回None
        """
        if name in cls._detector_classes:
            return cls._detector_classes[name]
        
        class_map = {
            'offline': ('offline_detector', 'OfflineDetector'),
            'online': ('online_detector', 'OnlineDetectorV5'),
            'ai': ('advanced_ai', 'AdvancedAIDetector'),
            'multimodal': ('multimodal_engine', 'MultiModalFusionEngine'),
            'behavior': ('behavior_analysis', 'DynamicBehaviorAnalyzer'),
            'adaptive': ('adaptive_learning', 'FewShotAdaptiveSystem'),
            'graph': ('relation_graph', 'GraphRelationAnalyzer'),
        }
        
        if name not in class_map:
            return None
        
        module_name, class_name = class_map[name]
        with cls._lock:
            if name in cls._detector_classes:
                return cls._detector_classes[name]
            try:
                module = __import__(module_name, fromlist=[class_name])
                detector_class = getattr(module, class_name)
                cls._detector_classes[name] = detector_class
                return detector_class
            except ImportError as exc:
                cls._mark_unavailable(name, exc)
                return None
    
    @classmethod
    def get_detector(cls, name):
        """
        获取检测器实例（延迟创建）
        
        参数:
            name: 检测器名称
            
        返回:
            检测器实例，如果创建失败返回None
        """
        with cls._lock:
            if name in cls._detector_instances:
                return cls._detector_instances[name]

            detector_class = cls.get_detector_class(name)
            if detector_class is None:
                return None

            try:
                instance = detector_class()
                cls._detector_instances[name] = instance
                return instance
            except Exception as exc:
                cls._mark_unavailable(name, exc)
                return None
    
    @classmethod
    def clear_cache(cls):
        """清除所有缓存的检测器实例"""
        with cls._lock:
            cls._detector_instances.clear()


class HybridDetector:
    """
    混合检测器- 钓鱼链接检测的核心调度器
    
    该类负责协调多个检测引擎的工作，包括：
    - 离线规则检测（关键词、相似度、正则、域名特征）
    - 在线情报检测（Google Safe Browsing、VirusTotal等）
    - AI智能检测（XGBoost + DistilBERT
    - 多模态融合检测（URL特征 + 视觉相似度）
    - 动态行为分析（Playwright页面行为监控
    - 自适应学习（少样本学习 + 主动学习
    - 关系图谱分析（URL关联网络分析
    
    采用延迟加载策略，按需初始化各引擎，减少启动时间和内存占用
    使用线程池并发执行检测任务，提高检测效率
    """
    
    # 默认引擎权重配置
    # 各引擎得分按此权重加权融合得出最终风险评
    DEFAULT_WEIGHTS = {
        'offline': 0.28,      # 离线检测权28%
        'online': 0.32,       # 在线检测权32%
        'ai': 0.15,           # AI检测权15%
        'multimodal': 0.08,   # 多模态检测权8%
        'behavior': 0.05,     # 行为分析权重 5%
        'adaptive': 0.08,     # 自适应学习权重 8%
        'graph': 0.04,        # 关系图谱权重 4%
    }
    ENGINE_ORDER = ('offline', 'online', 'ai', 'multimodal', 'behavior', 'adaptive', 'graph')
    ENGINE_LABELS = {
        'offline': '离线规则',
        'online': '在线情报',
        'ai': 'AI 检',
        'multimodal': '多模',
        'behavior': '行为分析',
        'adaptive': '自适应分析',
        'graph': '关系图谱',
    }
    ENGINE_STATE_LABELS = {
        'success': '已完',
        'partial': '部分完成',
        'timeout': '超时',
        'failed': '失败',
        'pending': '等待补充',
        'disabled': '未启',
        'skipped': '已跳',
    }
    DEFAULT_CORE_WAIT = 7.0
    DEFAULT_EXTENDED_WAIT = 3.0
    MIN_CORE_WAIT = 6.0
    MIN_EXTENDED_WAIT = 2.5

    # 类级别状态变量（单例模式
    _initialized = False      # 是否已完成基础初始
    _offline = None           # 离线检测器实例
    _online = None            # 在线检测器实例
    _ai = None                # AI检测器实例
    _multimodal = None        # 多模态引擎实
    _behavior = None          # 行为分析器实
    _adaptive = None          # 自适应系统实例
    _graph = None             # 关系图谱分析器实
    _import_lock = threading.Lock()  # 导入锁，防止并发初始

    def __new__(cls, *args, **kwargs):
        """
        重写__new__方法，实现延迟初始化
        
        在创建实例时，先检查是否已完成基础初始化，
        如果未初始化则调用_lazy_import()加载核心检测器
        这样可以避免在模块导入时就加载所有依赖
        """
        instance = super().__new__(cls)
        if not cls._initialized:
            cls._lazy_import()
        return instance

    @classmethod
    def _lazy_import(cls):
        """
        延迟导入核心检测器模块
        
        只在首次使用时加载离线检测器，因为离线检测器是最基础的引擎，
        不依赖网络和外部服务，启动速度快
        其他引擎（在线、AI、多模态等）按需在_ensure_extended_engine中加载
        """
        if cls._initialized:
            return

        with cls._import_lock:
            if cls._initialized:
                return

            cls._offline = DetectorManager.get_detector('offline')
            if cls._offline is None:
                if not DetectorManager.unavailable_reason('offline'):
                    _logger.warning('offline detector init failed')

            cls._initialized = True

    @classmethod
    def _ensure_extended_engine(cls, engine_name):
        """
        按需初始化扩展检测引擎
        
        参数:
            engine_name: 引擎名称，支'online', 'ai', 'multimodal', 
                        'behavior', 'adaptive', 'graph'
        
        返回:
            对应引擎的实例，如果初始化失败则返回None
            
        说明:
            此方法使用线程锁确保每个引擎只初始化一次，
            避免多线程并发导入导致的竞争条件
        """
        if not cls._initialized:
            cls._lazy_import()
        with cls._import_lock:
            attr_name = f'_{engine_name}'
            if getattr(cls, attr_name, None) is None:
                instance = DetectorManager.get_detector(engine_name)
                setattr(cls, attr_name, instance)
                if instance is None:
                    if not DetectorManager.unavailable_reason(engine_name):
                        _logger.warning(f'{engine_name} detector init failed')
        return getattr(cls, attr_name, None)

    def _prepare_extension_engines(self, engine_names):
        """
        在并发执行前逐个初始化延迟引擎
        
        参数:
            engine_names: 需要初始化的引擎名称列
            
        说明:
            此方法避免多个工作线程同时导入重量级模块（如torch），
            这在Windows上曾是导致进程崩溃的原因之一
        """
        prepared = {}
        for engine_name in engine_names:
            prepared[engine_name] = self._ensure_extended_engine(engine_name)
        self._online = prepared.get('online', self._online)
        self._ai = prepared.get('ai', self._ai)
        self._multimodal = prepared.get('multimodal', self._multimodal)
        self._behavior = prepared.get('behavior', self._behavior)
        self._adaptive = prepared.get('adaptive', self._adaptive)
        self._graph = prepared.get('graph', self._graph)
        self.online = self._online
        self.ai_client = self._ai
        self.multimodal = self._multimodal
        self.behavior = self._behavior
        self.adaptive = self._adaptive
        self.graph = self._graph
        self.online_ok = self.online_ok and (self._online is not None or 'online' not in engine_names)
        self.ai_ok = self.ai_ok and (self._ai is not None or 'ai' not in engine_names)
        self.multimodal_ok = self.multimodal_ok and (self._multimodal is not None or 'multimodal' not in engine_names)
        self.behavior_ok = self.behavior_ok and (self._behavior is not None or 'behavior' not in engine_names)
        self.adaptive_ok = self.adaptive_ok and (self._adaptive is not None or 'adaptive' not in engine_names)
        self.graph_ok = self.graph_ok and (self._graph is not None or 'graph' not in engine_names)

    def __init__(self, mode='auto', weights=None):
        """Main detector that fuses offline, online, AI and extended analysis."""
        self.mode = str(mode or 'auto').lower()
        self.weights = self.DEFAULT_WEIGHTS.copy()
        if weights:
            self.weights.update(weights)

        self.performance_mode = False
        self._detect_workers_normal = 6
        self._detect_workers_perf = 6
        self._core_wait_normal = self.DEFAULT_CORE_WAIT
        self._core_wait_perf = self.DEFAULT_CORE_WAIT
        self._extended_wait_normal = self.DEFAULT_EXTENDED_WAIT
        self._extended_wait_perf = self.DEFAULT_EXTENDED_WAIT
        self._core_wait_seconds = self._core_wait_normal
        self._extended_wait_seconds = self._extended_wait_normal
        self._detect_executor_workers = self._detect_workers_normal
        self._detect_executor = ThreadPoolExecutor(max_workers=self._detect_executor_workers)
        self._cache_lock = threading.Lock()
        self._db_lock = threading.Lock()
        self._thread_local = threading.local()
        self._inflight_lock = threading.Lock()
        self._inflight = {}

        # LRU风格缓存，存储最近检测结果，避免短时间内重复检测同一URL
        self._result_cache = OrderedDict()
        self._cache_ttl_seconds = 90             # 缓存有效期（秒）
        self._cache_max_entries = 1024           # 最大缓存条目数

        self._config_lock = threading.Lock()
        self._config_mtime = None
        self._last_config_check = 0.0

        self.similarity_threshold = 0.8
        self.ai_enabled = True
        self.multimodal_enabled = True
        self.behavior_enabled = True
        self.adaptive_enabled = True
        self.detection_profile = 'full'

        self.offline = self._offline
        self.online = self._online
        self.ai_client = self._ai
        self.multimodal = self._multimodal
        self.behavior = self._behavior
        self.adaptive = self._adaptive
        self.graph = self._graph
        self.load_config(force=True)

        self.offline_ok = self.offline is not None
        self.online_ok = True
        self.ai_ok = True
        # 扩展模块延迟初始化；这里不要求启动阶段立即全部准备完
        self.multimodal_ok = True
        self.behavior_ok = True
        self.adaptive_ok = True
        self.graph_ok = True

        if not any((self.offline_ok, self.online_ok, self.ai_ok)):
            raise RuntimeError('没有可用的检测引')

    def _reset_detect_executor(self, max_workers):
        """
        重建内部线程池以适应当前模式
        
        参数:
            max_workers: 新的最大工作线程数
        """
        max_workers = max(1, int(max_workers))
        if max_workers == self._detect_executor_workers:
            return

        old_executor = self._detect_executor
        self._detect_executor = ThreadPoolExecutor(max_workers=max_workers)
        self._detect_executor_workers = max_workers

        if old_executor is not None:
            try:
                old_executor.shutdown(wait=False, cancel_futures=True)
            except TypeError:
                old_executor.shutdown(wait=False)

    def _normalize_url(self, url):
        """
        标准化URL文本，用于缓存和去重逻辑
        
        参数:
            url: 原始URL字符
            
        返回:
            标准化后的URL字符
            
        处理内容:
            - 添加默认协议（http://
            - 统一小写
            - 移除默认端口80, :443
            - 规范化路
        """
        normalized, error = normalize_user_url(url, default_scheme='http')
        return normalized if not error else ''

    def _normalize_analysis_profile(self, profile):
        profile_value = str(profile or getattr(self, 'detection_profile', 'full')).strip().lower()
        if profile_value in {'online', 'offline'}:
            profile_value = 'quick'
        if profile_value not in {'quick', 'full'}:
            profile_value = 'full'
        return profile_value

    def _cache_key(self, normalized_url, mode, enable_keyword, enable_similarity, enable_whitelist, analysis_profile='full'):
        """
        从重要检测参数构建稳定的缓存键
        
        参数:
            normalized_url: 标准化后的URL
            mode: 检测模
            enable_keyword: 是否启用关键词检
            enable_similarity: 是否启用相似度检
            enable_whitelist: 是否启用白名单检
            analysis_profile: 分析配置文件
            
        返回:
            元组形式的缓存键
        """
        return (
            normalized_url,
            mode,
            bool(enable_keyword),
            bool(enable_similarity),
            bool(enable_whitelist),
            bool(self.ai_enabled),
            str(analysis_profile or getattr(self, 'detection_profile', 'full')).lower(),
        )

    def _get_cached_result(self, key):
        """
        读取缓存结果并清理过期条目
        
        参数:
            key: 缓存
            
        返回:
            缓存的结果字典，如果不存在或已过期则返回None
        """
        now = time.time()
        with self._cache_lock:
            entry = self._result_cache.get(key)
            if not entry:
                return None
            if now - entry['ts'] > self._cache_ttl_seconds:
                self._result_cache.pop(key, None)
                return None
            self._result_cache.move_to_end(key)
            return copy.deepcopy(entry['result'])

    def _set_cached_result(self, key, result):
        """
        将结果写入缓存并强制执行大小限制
        
        参数:
            key: 缓存
            result: 检测结果字
        """
        with self._cache_lock:
            self._result_cache[key] = {'ts': time.time(), 'result': copy.deepcopy(result)}
            self._result_cache.move_to_end(key)
            while len(self._result_cache) > self._cache_max_entries:
                self._result_cache.popitem(last=False)

    def load_config(self, force=False):
        """
        延迟重新加载配置，避免频繁IO操作
        
        参数:
            force: 是否强制重新加载
            
        返回:
            bool: 配置是否有变
        """
        now = time.time()
        if not force and (now - self._last_config_check) < 1.0:
            return False

        self._last_config_check = now
        current_mtime = os.path.getmtime(CONFIG_FILE) if os.path.exists(CONFIG_FILE) else None
        if not force and current_mtime == self._config_mtime:
            return False

        with self._config_lock:
            if not force:
                latest = os.path.getmtime(CONFIG_FILE) if os.path.exists(CONFIG_FILE) else None
                if latest == self._config_mtime:
                    return False
                current_mtime = latest

            perf_mode = False
            detection_profile = self.detection_profile
            if os.path.exists(CONFIG_FILE):
                config = configparser.ConfigParser()
                config.read(CONFIG_FILE, encoding='utf-8')

                if 'Detection' in config:
                    self.similarity_threshold = float(config.get('Detection', 'similarity_threshold', fallback=0.8))

                if 'Weights' in config:
                    self.weights['offline'] = float(config.get('Weights', 'offline', fallback=0.28))
                    self.weights['online'] = float(config.get('Weights', 'online', fallback=0.32))
                    self.weights['ai'] = float(config.get('Weights', 'ai', fallback=0.15))
                    self.weights['multimodal'] = float(config.get('Weights', 'multimodal', fallback=0.08))
                    self.weights['behavior'] = float(config.get('Weights', 'behavior', fallback=0.05))
                    self.weights['adaptive'] = float(config.get('Weights', 'adaptive', fallback=0.08))
                    self.weights['graph'] = float(config.get('Weights', 'graph', fallback=0.04))

                if 'Timeout' in config:
                    core_wait = max(
                        self.MIN_CORE_WAIT,
                        float(config.get('Timeout', 'core_wait', fallback=self.DEFAULT_CORE_WAIT)),
                    )
                    extended_wait = max(
                        self.MIN_EXTENDED_WAIT,
                        float(config.get('Timeout', 'extended_wait', fallback=self.DEFAULT_EXTENDED_WAIT)),
                    )
                    self._core_wait_normal = core_wait
                    self._core_wait_perf = core_wait
                    self._extended_wait_normal = extended_wait
                    self._extended_wait_perf = extended_wait
                    self._core_wait_seconds = core_wait
                    self._extended_wait_seconds = extended_wait

                if 'Engines' in config:
                    self.ai_enabled = config.getboolean('Engines', 'ai_enabled', fallback=True)
                    self.multimodal_enabled = config.getboolean('Engines', 'multimodal_enabled', fallback=True)
                    self.behavior_enabled = config.getboolean('Engines', 'behavior_enabled', fallback=True)
                    self.adaptive_enabled = config.getboolean('Engines', 'adaptive_enabled', fallback=True)
                if 'Settings' in config:
                    perf_mode = config.getboolean('Settings', 'performance_mode', fallback=False)
                    detection_profile = config.get('Settings', 'detection_profile', fallback=self.detection_profile)

            self._config_mtime = current_mtime

        self.set_detection_profile(detection_profile)
        if self.online and hasattr(self.online, 'reload_config'):
            self.online.reload_config()
        self.set_performance_mode(perf_mode)
        return True

    def reload_config(self):
        """强制重新加载配置文件"""
        changed = self.load_config(force=True)
        if changed:
            _logger.info('hybrid detector config reloaded')

    def _run_offline(self, url, enable_keyword, enable_similarity, enable_whitelist):
        """
        执行离线检测
        
        参数:
            url: 待检测URL
            enable_keyword: 是否启用关键词检
            enable_similarity: 是否启用相似度检
            enable_whitelist: 是否启用白名单检
            
        返回:
            tuple: (检测结果字 风险得分)
        """
        if not self.offline_ok:
            return None, 0.0
        result = self.offline.detect(url, enable_keyword, enable_similarity, enable_whitelist)
        return result, float(result.get('total_score', 0.0))

    def _run_online(self, url):
        """
        执行在线检测
        
        参数:
            url: 待检测URL
            
        返回:
            tuple: (检测结果字 风险得分)
        """
        if not self.online_ok:
            return None, 0.0
        if self.online is None:
            self.online = self._ensure_extended_engine('online')
        if self.online is None:
            return None, 0.0
        result = self.online.check(url)
        return result, float(result.get('total_score', 0.0))

    def _run_ai(self, url):
        """
        执行AI智能检测
        
        参数:
            url: 待检测URL
            
        返回:
            tuple: (检测结果字 风险得分)
            
        说明:
            AI检测结果会被标准化为统一的输出格式，
            风险等级映射到具体的得分范围
        """
        if not (self.ai_ok and self.ai_enabled):
            return None, 0.0
        if self.ai_client is None:
            self.ai_client = self._ensure_extended_engine('ai')
        if self.ai_client is None:
            return None, 0.0

        ai_res = self.ai_client.analyze(url)
        risk = ai_res.get('risk', '正常')
        confidence = max(0.0, min(float(ai_res.get('confidence', 0.0)), 1.0))

        # 风险等级到基础得分的映
        score_map = {'高': 0.86, '中': 0.60, '低': 0.26, '正常': 0.05}
        base_score = score_map.get(risk, 0.2)
        ai_score = base_score * 0.52 + confidence * 0.24
        if risk in ('高', '中') and confidence >= 0.85:
            ai_score += 0.04
        ai_score = min(ai_score, 0.72 if risk == '高' else 0.54 if risk == '中' else 0.26 if risk == '低' else 0.08)

        normalized = {
            'risk_level': risk,
            'confidence': confidence,
            'reasons': ai_res.get('reasons', []),
            'suggestion': ai_res.get('suggestion', '请结合其他检测结果综合判断'),
            'score': round(ai_score, 3),
        }
        if risk in ('低', '正常') and confidence < 0.22:
            normalized['score'] = min(normalized['score'], 0.08)
        return normalized, float(normalized['score'])

    def _run_multimodal(self, url):
        """
        执行多模态融合检测
        
        参数:
            url: 待检测URL
            
        返回:
            tuple: (检测结果字 风险得分)
        """
        if self.multimodal is None:
            self.multimodal = self._ensure_extended_engine('multimodal')
        if not self.multimodal:
            return None, 0.0
        result = self.multimodal.analyze(url)
        return result, float(result.get('score', 0.0))

    def _run_behavior(self, url):
        """
        执行动态行为分析
        
        参数:
            url: 待检测URL
            
        返回:
            tuple: (检测结果字 风险得分)
        """
        if self.behavior is None:
            self.behavior = self._ensure_extended_engine('behavior')
        if not self.behavior:
            return None, 0.0
        result = self.behavior.analyze(url)
        return result, float(result.get('score', 0.0))

    def _run_adaptive(self, url):
        """
        执行自适应学习检测
        
        参数:
            url: 待检测URL
            
        返回:
            tuple: (检测结果字 风险得分)
        """
        if self.adaptive is None:
            self.adaptive = self._ensure_extended_engine('adaptive')
        if not self.adaptive:
            return None, 0.0
        result = self.adaptive.analyze(url)
        return result, float(result.get('score', 0.0))

    def _run_graph(self, url):
        """
        执行关系图谱分析
        
        参数:
            url: 待检测URL
            
        返回:
            tuple: (检测结果字 风险得分)
        """
        if self.graph is None:
            self.graph = self._ensure_extended_engine('graph')
        if not self.graph:
            return None, 0.0
        result = self.graph.analyze(url)
        return result, float(result.get('score', 0.0))

    def _blank_scores(self):
        """返回初始化为0的各引擎得分字典"""
        return {engine: 0.0 for engine in self.ENGINE_ORDER}

    def _make_engine_status(self, engine_name, state='skipped', reason='', elapsed=None, score=None, extra=None):
        normalized_state = str(state or 'skipped').lower()
        payload = {
            'engine': engine_name,
            'label': self.ENGINE_LABELS.get(engine_name, engine_name),
            'state': normalized_state,
            'status_text': self.ENGINE_STATE_LABELS.get(normalized_state, normalized_state),
            'reason': str(reason or '').strip(),
            'elapsed': round(float(elapsed), 3) if elapsed is not None else None,
        }
        if score is not None:
            try:
                payload['score'] = round(max(0.0, min(float(score), 1.0)), 3)
            except (TypeError, ValueError):
                payload['score'] = 0.0
        if extra:
            payload.update(extra)
        return payload

    def _blank_engine_statuses(self):
        return {
            engine: self._make_engine_status(engine, 'skipped', reason='当前检测流程未启用该引')
            for engine in self.ENGINE_ORDER
        }

    def _set_engine_status(self, statuses, engine_name, state, reason='', elapsed=None, score=None, extra=None):
        statuses[engine_name] = self._make_engine_status(
            engine_name,
            state=state,
            reason=reason,
            elapsed=elapsed,
            score=score,
            extra=extra,
        )
        return statuses[engine_name]

    def _derive_engine_state_from_payload(self, engine_name, payload):
        if not isinstance(payload, dict):
            return 'success'
        payload_state = str(payload.get('status') or '').strip().lower()
        if payload_state in self.ENGINE_STATE_LABELS:
            return payload_state
        if engine_name == 'online':
            summary = payload.get('summary') or {}
            summary_state = str(summary.get('status') or '').strip().lower()
            if summary_state in self.ENGINE_STATE_LABELS:
                return summary_state
        return 'success'

    def _score_from_result(self, engine, payload):
        """
        从检测结果中提取得分
        
        参数:
            engine: 引擎名称
            payload: 检测结果字
            
        返回:
            float: 归一化的风险得分.0-1.0
        """
        if not isinstance(payload, dict):
            return 0.0
        if engine in ('offline', 'online'):
            value = payload.get('total_score', payload.get('score', 0.0))
        else:
            value = payload.get('score', 0.0)
        try:
            return max(0.0, min(float(value), 1.0))
        except (ValueError, TypeError):
            return 0.0

    def _summarize_offline_signal(self, offline_payload, offline_score=0.0):
        """Summarize strong offline phishing indicators for fusion guardrails."""
        offline_payload = offline_payload if isinstance(offline_payload, dict) else {}
        categories = {
            str(item).strip()
            for item in (offline_payload.get('keyword_categories') or [])
            if str(item).strip()
        }
        details_text = ' '.join(str(item or '') for item in (offline_payload.get('details') or [])).lower()
        core_categories = categories & {
            '品牌仿冒',
            '账户相关',
            '金融相关',
            '紧急通知',
            '诱惑',
            '技术伪',
            '组合诱导',
        }
        detail_brand_like = any(
            marker in details_text
            for marker in (
                'brand impersonation keyword',
                'visual brand impersonation',
                'brand lure tokens',
                'brand combined with auth token',
            )
        )
        detail_lure_like = any(
            marker in details_text
            for marker in (
                'auth lure path markers',
                'path auth lure markers',
                'phishing-style auth endpoint',
                'free-hosting auth page endpoint',
                'multiple auth lure fragments in domain label',
            )
        )
        brand_like = '品牌仿冒' in categories or detail_brand_like
        lure_like = bool(categories & {'account', 'finance', 'urgent', 'lure'}) or detail_lure_like
        strong_detail = any(
            marker in details_text
            for marker in (
                'visual brand impersonation',
                'brand impersonation keyword',
                'visual brand lure domain context',
                'brand combined with auth token',
                'multiple auth lure tokens',
                'auth lure path markers',
                'path auth lure markers',
                'brand lure tokens',
                'suspicious tld',
                'free-hosting',
                'known short-link service',
                'suspicious domain phrase',
                'phishing-style auth endpoint',
                'free-hosting auth page endpoint',
                'multiple auth lure fragments in domain label',
                'randomized label on disposable-host suffix',
                'encoded or opaque path payload',
            )
        )
        force_high = (
            offline_score >= 0.84
            or (brand_like and lure_like and offline_score >= 0.68)
            or (brand_like and lure_like and strong_detail and offline_score >= 0.60)
            or (brand_like and len(core_categories) >= 3 and offline_score >= 0.62)
            or (len(core_categories) >= 4 and strong_detail and offline_score >= 0.68)
        )
        force_medium = (
            not force_high and (
                (brand_like and len(core_categories) >= 2 and offline_score >= 0.46)
                or (lure_like and len(core_categories) >= 3 and offline_score >= 0.52)
                or (strong_detail and offline_score >= 0.50)
                or (
                    any(
                        marker in details_text
                        for marker in (
                            'free-hosting domain with auth lure tokens',
                            'free-hosting auth page endpoint',
                            'phishing-style auth endpoint',
                            'multiple auth lure fragments in domain label',
                        )
                    )
                    and offline_score >= 0.46
                )
            )
        )
        quick_ai_review = (
            self.ai_enabled and (
                force_high
                or force_medium
                or offline_score >= 0.40
                or (brand_like and offline_score >= 0.32)
            )
        )
        return {
            'categories': categories,
            'core_categories': core_categories,
            'brand_like': brand_like,
            'lure_like': lure_like,
            'strong_detail': strong_detail,
            'force_high': force_high,
            'force_medium': force_medium,
            'quick_ai_review': quick_ai_review,
        }

    def _summarize_url_lure_signal(self, normalized_url):
        """Extract hostname/path lure patterns missed by the offline keyword layer."""
        try:
            parsed = urlparse(str(normalized_url or ''))
        except (ValueError, AttributeError):
            parsed = urlparse('')
        host = (parsed.hostname or '').lower()
        path = f'{parsed.path or ""} {parsed.query or ""}'.lower()
        tokens = [
            token for token in re.split(r'[^a-z0-9]+', f'{host} {path}')
            if token
        ]
        token_set = set(tokens)
        brand_tokens = {
            'paypal', 'apple', 'icloud', 'microsoft', 'outlook', 'office',
            'amazon', 'facebook', 'instagram', 'whatsapp', 'netflix',
            'bankofamerica', 'chase', 'google',
            'alibaba', 'taobao', 'tmall', '1688', 'alipay',
            'jd', 'tencent', 'weixin', 'wechat', 'qq',
            'bytedance', 'douyin', 'toutiao',
            'meituan', 'dianping', 'pinduoduo', 'didi',
            'xiaohongshu', 'bilibili', 'zhihu',
            'sina', 'weibo', 'sohu', 'netease',
            'ctrip', 'unionpay', 'icbc',
        }
        auth_tokens = {
            'login', 'signin', 'verify', 'identity', 'session', 'auth',
            'secure', 'update', 'confirm', 'account', 'password', 'reset',
            'wallet', 'payment', 'billing', 'id',
        }
        urgency_tokens = {
            'urgent', 'required', 'pending', 'needed', 'action', 'now',
            'check',
        }
        brand_hits = sorted(token_set & brand_tokens)
        auth_hits = sorted(token_set & auth_tokens)
        urgency_hits = sorted(token_set & urgency_tokens)
        generic_hits = sorted(token_set & (auth_tokens | urgency_tokens))
        return {
            'host': host,
            'http_only': str(normalized_url or '').startswith('http://'),
            'host_has_dash': '-' in host,
            'brand_hits': brand_hits,
            'auth_hits': auth_hits,
            'urgency_hits': urgency_hits,
            'generic_hits': generic_hits,
            'brand_auth_combo': bool(brand_hits and auth_hits),
            'generic_lure_combo': len(generic_hits) >= 3 and ('-' in host or len(tokens) >= 3),
        }

    def _finalize_detection_result(
        self,
        normalized_url,
        mode,
        analysis_profile,
        results,
        scores,
        pending_extensions=None,
        engine_statuses=None,
        enable_keyword=True,
        enable_similarity=True,
        enable_whitelist=True,
    ):
        """
        最终化检测结果，进行加权融合和风险等级判定
        
        参数:
            normalized_url: 标准化后的URL
            mode: 检测模
            analysis_profile: 分析配置文件
            results: 各引擎检测结果字
            scores: 各引擎得分字
            pending_extensions: 待执行的扩展引擎列表
            enable_keyword: 是否启用了关键词检
            enable_similarity: 是否启用了相似度检
            enable_whitelist: 是否启用了白名单检
            
        返回:
            dict: 最终检测结果，包含风险等级、得分、详情等
        """
        pending_extensions = [engine for engine in (pending_extensions or []) if engine]
        used_engines = [engine for engine in self.ENGINE_ORDER if engine in results]
        statuses = copy.deepcopy(engine_statuses or self._blank_engine_statuses())

        # 黑名单检查：如果offline检测到黑名单匹配，直接返回高风（一票否决）
        offline = results.get('offline') or {}
        offline_details = [str(item or '') for item in offline.get('details', [])]
        blacklist_hit = bool(offline.get('direct_blacklist_hit')) or any('黑名' in item for item in offline_details) or any('blacklist' in item.lower() for item in offline_details)
        if blacklist_hit:
            final_score = 1.0
            risk_level = str(offline.get('risk_level') or '').strip() or self._score_to_risk_level(final_score)
            fusion_confidence = 1.0
            for engine in used_engines:
                current = statuses.get(engine) or {}
                self._set_engine_status(
                    statuses,
                    engine,
                    state='success' if engine == 'offline' else 'skipped',
                    reason='黑名单匹配，跳过其他引擎' if engine != 'offline' else '',
                    elapsed=current.get('elapsed'),
                    score=scores.get(engine, 0.0) if engine == 'offline' else 0.0,
                )
            return {
                'url': normalized_url,
                'final_score': final_score,
                'risk_level': risk_level,
                'confidence': fusion_confidence,
                'mode': mode,
                'analysis_profile': analysis_profile,
                'used_engines': ['offline'],
                'details': results,
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'elapsed': 0.0,
                'screenshot': None,
                'is_partial': False,
                'pending_extensions': [],
                'result_state': 'success',
                'status_text': '检测完',
                'engine_statuses': statuses,
                'warnings': [],
                'enable_keyword': bool(enable_keyword),
                'enable_similarity': bool(enable_similarity),
                'enable_whitelist': bool(enable_whitelist),
            }

        if used_engines:
            effective_weights = {}
            for engine in used_engines:
                base_weight = max(self.weights.get(engine, 0.0), 0.0)
                if engine == 'ai':
                    ai_conf = float((results.get('ai') or {}).get('confidence', scores.get('ai', 0.0)) or 0.0)
                    base_weight *= 0.55 + 0.45 * max(0.0, min(ai_conf, 1.0))
                elif engine in {'adaptive', 'graph'}:
                    engine_conf = float((results.get(engine) or {}).get('confidence', scores.get(engine, 0.0)) or 0.0)
                    base_weight *= 0.65 + 0.35 * max(0.0, min(engine_conf, 1.0))
                effective_weights[engine] = base_weight

            total_weight = sum(effective_weights.values())
            if total_weight > 0:
                final_score = sum(scores[engine] * effective_weights.get(engine, 0.0) for engine in used_engines) / total_weight
            else:
                final_score = sum(scores[engine] for engine in used_engines) / len(used_engines)
        else:
            final_score = 0.0

        high_votes = sum(1 for engine in used_engines if scores.get(engine, 0.0) >= 0.72)
        mid_votes = sum(1 for engine in used_engines if scores.get(engine, 0.0) >= 0.46)
        if high_votes >= 3:
            final_score = min(1.0, final_score + 0.06)
        elif high_votes >= 2:
            final_score = min(1.0, final_score + 0.04)
        elif high_votes == 1 and mid_votes >= 3:
            final_score = min(1.0, final_score + 0.02)

        if 'multimodal' in results:
            final_score = min(1.0, final_score * 0.94 + scores['multimodal'] * 0.06)
        if 'behavior' in results and scores['behavior'] >= 0.72:
            final_score = min(1.0, final_score + 0.03)
        if 'graph' in results and scores['graph'] >= 0.68:
            final_score = min(1.0, final_score + 0.015)

        online = results.get('online') or {}
        ai_result = results.get('ai') or {}
        graph_payload = results.get('graph') or {}
        online_meta = online.get('metadata') or {}
        offline_risk = str(offline.get('risk_level', '')).strip()
        online_risk = str(online.get('risk_level', '')).strip()
        ai_risk = str(ai_result.get('risk_level', '')).strip()
        offline_signal = self._summarize_offline_signal(offline, scores.get('offline', 0.0))
        url_lure_signal = self._summarize_url_lure_signal(normalized_url)
        ai_confidence = float(ai_result.get('confidence', 0.0) or 0.0)
        graph_neighbors = len(((graph_payload.get('graph') or {}).get('high_risk_neighbors') or []))
        graph_cluster_size = int(((graph_payload.get('graph') or {}).get('cluster_size') or 0))
        whitelist_hit = bool(offline.get('whitelist_hit')) or any('whitelist matched:' in item.lower() for item in offline_details)
        safe_online_metadata = bool(online_meta.get('title') or online_meta.get('country') or online_meta.get('ip'))
        if whitelist_hit and offline_risk == '正常' and online_risk in ('正常', '', ''):
            final_score = min(final_score, max(scores.get('online', 0.0), 0.08))
        if offline_risk == '正常' and online_risk == '正常' and high_votes <= 1:
            final_score = min(final_score, 0.22)
        core_safe = scores.get('offline', 0.0) <= 0.28 and scores.get('online', 0.0) <= 0.28
        no_hard_signal = (
            scores.get('behavior', 0.0) < 0.72
            and scores.get('multimodal', 0.0) < 0.72
            and scores.get('online', 0.0) < 0.46
            and ai_risk not in (', ')
        )
        if core_safe and no_hard_signal:
            final_score = min(
                final_score,
                max(
                    scores.get('offline', 0.0),
                    scores.get('online', 0.0),
                    min(scores.get('adaptive', 0.0), 0.24),
                    min(scores.get('graph', 0.0), 0.22),
                    0.18,
                ),
            )
        if (
            offline_risk == '正常'
            and online_risk in ('正常', '', '')
            and ai_confidence < 0.85
            and graph_neighbors == 0
            and scores.get('behavior', 0.0) < 0.68
            and scores.get('multimodal', 0.0) < 0.66
        ):
            final_score = min(
                final_score,
                max(
                    scores.get('offline', 0.0),
                    scores.get('online', 0.0),
                    min(scores.get('ai', 0.0), 0.24),
                    min(scores.get('graph', 0.0), 0.18),
                    0.16,
                ),
            )
        if (
            offline_risk == '正常'
            and online_risk == '正常'
            and safe_online_metadata
            and graph_cluster_size <= 2
            and graph_neighbors == 0
            and scores.get('behavior', 0.0) < 0.52
            and scores.get('multimodal', 0.0) < 0.58
        ):
            final_score = min(
                final_score,
                max(
                    scores.get('offline', 0.0),
                    scores.get('online', 0.0),
                    min(scores.get('ai', 0.0), 0.18),
                    min(scores.get('graph', 0.0), 0.14),
                    0.12,
                ),
            )
        benign_host = False
        if normalized_url.startswith('https://'):
            try:
                host = (urlparse(normalized_url).hostname or '').lower()
            except (ValueError, AttributeError):
                host = ''
            if host and host.count('.') >= 1 and len(host) <= 28 and not any(mark in host for mark in ('xn--', 'login-', 'verify', 'secure-', 'auth-', 'update-')):
                benign_host = True
        if (
            benign_host
            and offline_risk == '正常'
            and online_risk in ('正常', '', '')
            and safe_online_metadata
            and graph_neighbors == 0
            and graph_cluster_size <= 2
            and scores.get('behavior', 0.0) < 0.42
            and scores.get('multimodal', 0.0) < 0.48
            and scores.get('adaptive', 0.0) < 0.40
        ):
            final_score = min(
                final_score,
                max(
                    scores.get('offline', 0.0),
                    min(scores.get('online', 0.0), 0.16),
                    min(scores.get('ai', 0.0), 0.12),
                    min(scores.get('multimodal', 0.0), 0.14),
                    min(scores.get('graph', 0.0), 0.10),
                    0.10,
                ),
            )

        if not whitelist_hit:
            if (
                url_lure_signal.get('brand_auth_combo')
                and url_lure_signal.get('http_only')
                and scores.get('offline', 0.0) >= 0.48
            ):
                floor = 0.72 if scores.get('offline', 0.0) >= 0.56 or len(url_lure_signal.get('auth_hits', [])) >= 2 else 0.52
                final_score = max(final_score, floor)
            elif (
                url_lure_signal.get('generic_lure_combo')
                and url_lure_signal.get('http_only')
                and online_risk in ('正常', '', '')
                and scores.get('online', 0.0) <= 0.12
            ):
                final_score = max(final_score, 0.46)
            if offline_signal.get('force_high'):
                _is_trusted_https_benign = (
                    benign_host
                    and safe_online_metadata
                    and graph_neighbors == 0
                    and offline_risk != ''
                    and online_risk in ('正常', '', '')
                    and scores.get('online', 0.0) <= 0.30
                )
                if _is_trusted_https_benign:
                    final_score = max(final_score, min(scores.get('offline', 0.0), 0.42))
                else:
                    floor = 0.78
                    if ai_risk == '' or scores.get('ai', 0.0) >= 0.58:
                        floor = 0.84
                    elif online_risk in (', ') or scores.get('online', 0.0) >= 0.46:
                        floor = 0.80
                    final_score = max(final_score, floor)
            elif offline_signal.get('force_medium'):
                floor = 0.52 if ai_risk in (', ') or scores.get('ai', 0.0) >= 0.32 else 0.46
                final_score = max(final_score, floor)

        if not whitelist_hit:
            if offline_signal.get('force_high'):
                _is_trusted_https_benign_2 = (
                    benign_host
                    and safe_online_metadata
                    and graph_neighbors == 0
                    and offline_risk != ''
                    and online_risk in ('正常', '', '')
                    and scores.get('online', 0.0) <= 0.30
                )
                if _is_trusted_https_benign_2:
                    final_score = max(final_score, min(scores.get('offline', 0.0), 0.42))
                else:
                    floor = 0.78
                    if ai_risk == '' or scores.get('ai', 0.0) >= 0.58:
                        floor = 0.84
                    elif online_risk in (', ') or scores.get('online', 0.0) >= 0.46:
                        floor = 0.80
                    final_score = max(final_score, floor)
            elif offline_signal.get('force_medium'):
                floor = 0.52 if ai_risk in (', ') or scores.get('ai', 0.0) >= 0.32 else 0.46
                final_score = max(final_score, floor)

        offline_guard_text = ' '.join(offline_details).lower()
        offline_medium_guard = (
            not whitelist_hit
            and offline_risk == ''
            and (
                scores.get('offline', 0.0) >= 0.42
                or (
                    scores.get('offline', 0.0) >= 0.34
                    and any(
                        marker in offline_guard_text
                        for marker in (
                            'phishing-style auth endpoint',
                            'free-hosting auth page endpoint',
                            'multiple auth lure fragments in domain label',
                            'dense auth lure domain label',
                            'custom lure label on disposable-host domain',
                        )
                    )
                )
            )
            and any(
                marker in offline_guard_text
                for marker in (
                    'brand impersonation keyword',
                    'brand lure tokens',
                    'visual brand impersonation',
                    'free-hosting or disposable-host suffix',
                    'free-hosting domain with auth lure tokens',
                    'free-hosting auth page endpoint',
                    'random-looking host label',
                    'randomized label on disposable-host suffix',
                    'phishing-style auth endpoint',
                    'dense auth lure domain label',
                    'custom lure label on disposable-host domain',
                    'encoded or opaque path payload',
                    'auth lure path markers',
                )
            )
        )
        if offline_medium_guard:
            final_score = max(final_score, 0.46)

        if used_engines == ['offline']:
            if offline_risk == '高':
                final_score = max(final_score, 0.72)
            elif offline_risk == '中':
                final_score = max(final_score, 0.46)
            elif offline_risk == '低':
                final_score = max(final_score, 0.22)

        final_score = round(min(final_score, 1.0), 3)
        if final_score >= 0.72:
            risk_level = '高'
        elif final_score >= 0.46:
            risk_level = '中'
        elif final_score >= 0.22:
            risk_level = '低'
        else:
            risk_level = '正常'

        confidence_values = []
        for engine in used_engines:
            confidence_values.append(float(results.get(engine, {}).get('confidence', max(scores.get(engine, 0.0), 0.2))))
        fusion_confidence = round(sum(confidence_values) / len(confidence_values), 3) if confidence_values else 0.0
        for engine in used_engines:
            current = statuses.get(engine) or {}
            result_payload = results.get(engine) or {}
            derived_state = self._derive_engine_state_from_payload(engine, result_payload)
            extra = {}
            if engine == 'online' and isinstance(result_payload, dict):
                summary = result_payload.get('summary') or {}
                if summary:
                    extra['summary'] = summary
            self._set_engine_status(
                statuses,
                engine,
                state=derived_state,
                reason=current.get('reason', ''),
                elapsed=current.get('elapsed'),
                score=scores.get(engine, 0.0),
                extra=extra,
            )
        for engine in pending_extensions:
            current = statuses.get(engine) or {}
            self._set_engine_status(
                statuses,
                engine,
                state='pending',
                reason=current.get('reason', '等待后台补充结果'),
                elapsed=current.get('elapsed'),
                score=scores.get(engine, 0.0),
            )

        active_statuses = [statuses.get(engine) or {} for engine in self.ENGINE_ORDER]
        active_states = [item.get('state', 'skipped') for item in active_statuses if item.get('state') not in ('skipped', 'disabled')]
        success_count = sum(1 for state in active_states if state == 'success')
        if success_count == 0 and any(state in ('failed', 'timeout') for state in active_states):
            result_state = 'failed'
        elif any(state in ('partial', 'timeout', 'failed', 'pending') for state in active_states):
            result_state = 'partial'
        else:
            result_state = 'success'

        warnings = []
        online_status = statuses.get('online') or {}
        online_state = online_status.get('state', 'skipped')
        if online_state in ('partial', 'timeout', 'failed'):
            warnings.append(
                f"在线情报当前为{online_status.get('status_text', '异常')}"
                f"{online_status.get('reason') or '部分外部源未在预算内返回'}"
            )
        if pending_extensions:
            pending_labels = ''.join(self.ENGINE_LABELS.get(engine, engine) for engine in pending_extensions)
            warnings.append(f"{pending_labels}仍在后台补充中")

        return {
            'url': normalized_url,
            'final_score': final_score,
            'risk_level': risk_level,
            'confidence': fusion_confidence,
            'mode': mode,
            'analysis_profile': analysis_profile,
            'used_engines': used_engines,
            'details': results,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'elapsed': 0.0,
            'screenshot': results.get('online', {}).get('screenshot') if 'online' in results else None,
            'is_partial': bool(pending_extensions),
            'pending_extensions': pending_extensions,
            'result_state': result_state,
            'status_text': self.ENGINE_STATE_LABELS.get(result_state, result_state),
            'engine_statuses': statuses,
            'warnings': warnings,
            'enable_keyword': bool(enable_keyword),
            'enable_similarity': bool(enable_similarity),
            'enable_whitelist': bool(enable_whitelist),
        }

    def _run_extension_tasks(self, normalized_url, timeout=None):
        """
        执行扩展引擎检测任务
        
        参数:
            normalized_url: 标准化后的URL
            timeout: 超时时间（秒
            
        返回:
            tuple: (结果字典, 得分字典, 待处理引擎列
        """
        tasks = {}
        results = {}
        scores = self._blank_scores()
        statuses = {}
        
        # 提交各扩展引擎的检测任
        # Submit extension tasks. Multimodal is intentionally handled first and
        # synchronously because it is now lightweight; this prevents it from
        # waiting behind slower AI/behavior engine initialization locks.
        if self.multimodal_ok:
            started_at = time.perf_counter()
            try:
                res, score = self._run_multimodal(normalized_url)
                if res is not None:
                    results['multimodal'] = res
                scores['multimodal'] = max(0.0, min(float(score), 1.0))
                statuses['multimodal'] = self._make_engine_status(
                    'multimodal',
                    'success',
                    elapsed=time.perf_counter() - started_at,
                    score=scores['multimodal'],
                )
            except Exception as exc:
                _logger.warning(f'multimodal supplement failed: {exc}')
                statuses['multimodal'] = self._make_engine_status(
                    'multimodal',
                    'failed',
                    reason=f'\u591a\u6a21\u6001\u5206\u6790\u5f02\u5e38: {str(exc)[:80]}',
                    elapsed=time.perf_counter() - started_at,
                    score=0.0,
                )

        if self.ai_ok and self.ai_enabled:
            started_at = time.perf_counter()
            tasks[self._detect_executor.submit(self._run_ai, normalized_url)] = {'engine': 'ai', 'started_at': started_at}
            statuses['ai'] = self._make_engine_status('ai', 'pending', reason='等待 AI 检测结果', elapsed=0.0)
        if self.behavior_ok:
            started_at = time.perf_counter()
            tasks[self._detect_executor.submit(self._run_behavior, normalized_url)] = {'engine': 'behavior', 'started_at': started_at}
            statuses['behavior'] = self._make_engine_status('behavior', 'pending', reason='等待行为分析结果', elapsed=0.0)
        if self.adaptive_ok:
            started_at = time.perf_counter()
            tasks[self._detect_executor.submit(self._run_adaptive, normalized_url)] = {'engine': 'adaptive', 'started_at': started_at}
            statuses['adaptive'] = self._make_engine_status('adaptive', 'pending', reason='等待自适应模型结果', elapsed=0.0)
        if self.graph_ok:
            started_at = time.perf_counter()
            tasks[self._detect_executor.submit(self._run_graph, normalized_url)] = {'engine': 'graph', 'started_at': started_at}
            statuses['graph'] = self._make_engine_status('graph', 'pending', reason='等待关系图谱结果', elapsed=0.0)
        if not tasks:
            return results, scores, statuses

        # 等待任务完成或超
        deadline = max(2.5, float(timeout or max(self._extended_wait_seconds * 4, 2.5)))
        done, pending = wait(set(tasks.keys()), timeout=deadline)
        
        # 收集已完成任务的结果
        for future in done:
            meta = tasks[future]
            engine = meta['engine']
            elapsed = time.perf_counter() - meta['started_at']
            try:
                res, score = future.result()
                if res is not None:
                    results[engine] = res
                scores[engine] = max(0.0, min(float(score), 1.0))
                statuses[engine] = self._make_engine_status(engine, 'success', elapsed=elapsed, score=scores[engine])
            except Exception as exc:
                _logger.warning(f'{engine} supplement failed: {exc}')
                scores[engine] = 0.0
                statuses[engine] = self._make_engine_status(
                    engine,
                    'failed',
                    reason=f'扩展分析异常: {str(exc)[:80]}',
                    elapsed=elapsed,
                    score=0.0,
                )
        
        # 取消超时任务
        for future in pending:
            meta = tasks.get(future) or {}
            engine = meta.get('engine', 'unknown')
            elapsed = time.perf_counter() - meta.get('started_at', time.perf_counter())
            future.cancel()
            statuses[engine] = self._make_engine_status(
                engine,
                'timeout',
                reason=f'扩展预算 {deadline:.1f}s 内未返回',
                elapsed=elapsed,
                score=0.0,
            )
        return results, scores, statuses

    def _compute_detection(self, normalized_url, mode, enable_keyword, enable_similarity, enable_whitelist, analysis_profile='full', defer_extensions=False):
        """
        计算检测结果的核心方法
        
        参数:
            normalized_url: 标准化后的URL
            mode: 检测模
            enable_keyword: 是否启用关键词检
            enable_similarity: 是否启用相似度检
            enable_whitelist: 是否启用白名单检
            analysis_profile: 分析配置文件
            defer_extensions: 是否延迟执行扩展引擎
            
        返回:
            dict: 检测结果字
        """
        results = {}
        scores = self._blank_scores()
        engine_statuses = self._blank_engine_statuses()
        analysis_profile = self._normalize_analysis_profile(analysis_profile)
        defer_extensions = bool(defer_extensions and mode == 'auto' and analysis_profile == 'full')
        extended_enabled = (mode == 'auto' and analysis_profile == 'full' and not defer_extensions)

        tasks = {}
        requested_engines = set()

        if mode in ('auto', 'offline'):
            requested_engines.add('offline')
            started_at = time.perf_counter()
            if self.offline_ok:
                try:
                    res, score = self._run_offline(normalized_url, enable_keyword, enable_similarity, enable_whitelist)
                    if res is not None:
                        results['offline'] = res
                    scores['offline'] = max(0.0, min(float(score), 1.0))
                    self._set_engine_status(
                        engine_statuses,
                        'offline',
                        'success',
                        elapsed=time.perf_counter() - started_at,
                        score=scores['offline'],
                    )
                except Exception as exc:
                    _logger.warning(f'offline detect failed: {exc}')
                    scores['offline'] = 0.0
                    self._set_engine_status(
                        engine_statuses,
                        'offline',
                        'failed',
                        reason=f'离线检测异 {str(exc)[:80]}',
                        elapsed=time.perf_counter() - started_at,
                        score=0.0,
                    )
            else:
                self._set_engine_status(engine_statuses, 'offline', 'disabled', reason='离线引擎不可')

        quick_core_only = analysis_profile == 'quick'
        offline_signal = self._summarize_offline_signal(results.get('offline'), scores.get('offline', 0.0))
        quick_ai_review = bool(mode == 'auto' and quick_core_only and offline_signal.get('quick_ai_review'))
        ai_requested = bool(
            mode == 'ai'
            or (mode == 'auto' and ((not quick_core_only and not defer_extensions) or quick_ai_review))
        )

        if ai_requested and self.ai_enabled and self.ai_ok and self.ai_client is None:
            self._prepare_extension_engines(['ai'])

        def _queue_task(engine_name, enabled, func, *args, disabled_reason='引擎不可'):
            if not enabled:
                self._set_engine_status(engine_statuses, engine_name, 'disabled', reason=disabled_reason)
                return
            started_at = time.perf_counter()
            future = self._detect_executor.submit(func, *args)
            tasks[future] = {'engine': engine_name, 'started_at': started_at}
            self._set_engine_status(engine_statuses, engine_name, 'pending', reason='等待检测结果返', elapsed=0.0)

        if mode in ('auto', 'online'):
            requested_engines.add('online')
            _queue_task('online', self.online_ok, self._run_online, normalized_url, disabled_reason='在线引擎不可')
        if ai_requested:
            requested_engines.add('ai')
            _queue_task('ai', self.ai_ok and self.ai_enabled, self._run_ai, normalized_url, disabled_reason='AI 引擎未启')
        if extended_enabled:
            requested_engines.update({'multimodal', 'behavior', 'adaptive', 'graph'})
            _queue_task('multimodal', self.multimodal_ok and self.multimodal_enabled, self._run_multimodal, normalized_url, disabled_reason='多模态引擎不可用')
            _queue_task('behavior', self.behavior_ok and self.behavior_enabled, self._run_behavior, normalized_url, disabled_reason='行为分析引擎不可')
            _queue_task('adaptive', self.adaptive_ok and self.adaptive_enabled, self._run_adaptive, normalized_url, disabled_reason='自适应引擎不可')
            _queue_task('graph', self.graph_ok, self._run_graph, normalized_url, disabled_reason='关系图谱引擎不可')

        processed = set()

        def _collect_finished(futures):
            for future in futures:
                if future in processed:
                    continue
                processed.add(future)
                meta = tasks[future]
                engine = meta['engine']
                elapsed = time.perf_counter() - meta['started_at']
                try:
                    res, score = future.result()
                    if res is not None:
                        results[engine] = res
                    scores[engine] = max(0.0, min(float(score), 1.0))
                    state = self._derive_engine_state_from_payload(engine, res)
                    self._set_engine_status(
                        engine_statuses,
                        engine,
                        state,
                        elapsed=elapsed,
                        score=scores[engine],
                    )
                except Exception as exc:
                    _logger.warning(f'{engine} detect failed: {exc}')
                    scores[engine] = 0.0
                    self._set_engine_status(
                        engine_statuses,
                        engine,
                        'failed',
                        reason=f'检测异 {str(exc)[:80]}',
                        elapsed=elapsed,
                        score=0.0,
                    )

        if mode == 'auto':
            if defer_extensions:
                core_engines = {'offline', 'online'}
            else:
                core_engines = {'offline', 'online'}
                if ai_requested:
                    core_engines.add('ai')
        elif mode in {'offline', 'online', 'ai', 'multimodal', 'behavior', 'adaptive', 'graph'}:
            core_engines = {mode}
        else:
            core_engines = set(tasks.values())
            
        core_futures = {future for future, meta in tasks.items() if meta.get('engine') in core_engines}
        ext_futures = {future for future, meta in tasks.items() if meta.get('engine') not in core_engines}

        early_stopped = False
        if core_futures:
            # 引入早停 (Early Stopping) 机制：如offline_signal 明确命中白名单，取消其他核心任务
            if offline_signal.get('categories') and '白名' in offline_signal['categories'] and scores.get('offline', 0.0) < 0.1:
                early_stopped = True
                _logger.info(f"Early stopping triggered for {url}: hit offline whitelist.")
                for future in core_futures:
                    meta = tasks.get(future, {})
                    engine = meta.get('engine')
                    if engine != 'offline':
                        future.cancel()
                        self._set_engine_status(
                            engine_statuses,
                            engine,
                            'skipped',
                            reason='命中离线白名单，早停跳过',
                            elapsed=0.0,
                            score=0.0,
                        )
                # 仅收offline 结果
                _collect_finished([f for f in core_futures if tasks.get(f, {}).get('engine') == 'offline' and f.done()])
            else:
                done, pending = wait(core_futures, timeout=self._core_wait_seconds)
                _collect_finished(done)
                for future in pending:
                    meta = tasks.get(future) or {}
                    engine = meta.get('engine', 'unknown')
                    _logger.warning(f'{engine} detect timed out after {self._core_wait_seconds:.1f}s')
                    future.cancel()
                    self._set_engine_status(
                        engine_statuses,
                        engine,
                        'timeout',
                        reason=f'核心预算 {self._core_wait_seconds:.1f}s 内未返回',
                        elapsed=time.perf_counter() - meta.get('started_at', time.perf_counter()),
                        score=0.0,
                    )

        if ext_futures:
            if early_stopped:
                for future in ext_futures:
                    meta = tasks.get(future, {})
                    engine = meta.get('engine')
                    future.cancel()
                    self._set_engine_status(
                        engine_statuses,
                        engine,
                        'skipped',
                        reason='命中离线白名单，早停跳过',
                        elapsed=0.0,
                        score=0.0,
                    )
            else:
                done, pending = wait(ext_futures, timeout=self._extended_wait_seconds)
                _collect_finished(done)
                for future in pending:
                    meta = tasks.get(future) or {}
                    engine = meta.get('engine', 'unknown')
                    _logger.warning(f'{engine} detect skipped after {self._extended_wait_seconds:.1f}s soft budget')
                    future.cancel()
                    self._set_engine_status(
                        engine_statuses,
                        engine,
                        'timeout',
                        reason=f'扩展预算 {self._extended_wait_seconds:.1f}s 内未返回',
                        elapsed=time.perf_counter() - meta.get('started_at', time.perf_counter()),
                        score=0.0,
                    )
        pending_extensions = []
        if defer_extensions:
            for engine_name, enabled in (
                ('ai', self.ai_ok and self.ai_enabled),
                ('multimodal', self.multimodal_ok and self.multimodal_enabled),
                ('behavior', self.behavior_ok and self.behavior_enabled),
                ('adaptive', self.adaptive_ok and self.adaptive_enabled),
                ('graph', self.graph_ok),
            ):
                if enabled:
                    pending_extensions.append(engine_name)
                    self._set_engine_status(
                        engine_statuses,
                        engine_name,
                        'pending',
                        reason='等待后台扩展分析补充',
                        score=scores.get(engine_name, 0.0),
                    )
                elif engine_name not in requested_engines:
                    self._set_engine_status(engine_statuses, engine_name, 'disabled', reason='扩展引擎不可')

        return self._finalize_detection_result(
            normalized_url,
            mode,
            analysis_profile,
            results,
            scores,
            pending_extensions=pending_extensions,
            engine_statuses=engine_statuses,
            enable_keyword=enable_keyword,
            enable_similarity=enable_similarity,
            enable_whitelist=enable_whitelist,
        )

    def detect(self, url, mode=None, username=None, enable_keyword=True, enable_similarity=True, enable_whitelist=True, save_history=True, analysis_profile=None, defer_extensions=False):
        """
        执行钓鱼链接检测的主入口方法
        
        参数:
            url: 待检测的URL字符
            mode: 检测模式（可选：'auto', 'offline', 'online', 'ai'
            username: 用户名，用于记录检测历
            enable_keyword: 是否启用关键词检
            enable_similarity: 是否启用相似度检
            enable_whitelist: 是否启用白名单检
            save_history: 是否保存检测历
            analysis_profile: 分析配置文件
            defer_extensions: 是否延迟执行扩展引擎
            
        返回:
            dict: 检测结果，包含以下字段
                - url: 标准化后的URL
                - final_score: 最终风险得分（0.0-1.0
                - risk_level: 风险等级（高/正常
                - confidence: 置信
                - mode: 检测模
                - used_engines: 使用的引擎列
                - details: 各引擎详细结
                - timestamp: 检测时
                - elapsed: 检测耗时（秒
        """
        self.load_config()
        start_time = time.time()

        mode = (mode or self.mode).lower()
        analysis_profile = self._normalize_analysis_profile(analysis_profile)
        if mode == 'auto' and analysis_profile == 'full' and defer_extensions is False:
            defer_extensions = True
        normalized_url = self._normalize_url(url)
        if not normalized_url:
            raise ValueError("无效的网址输入，请输入完整 http(s) 地址或可解析域名")
        cache_key = self._cache_key(normalized_url, mode, enable_keyword, enable_similarity, enable_whitelist, analysis_profile=analysis_profile)

        # 检查缓
        cached = self._get_cached_result(cache_key)
        if cached is not None:
            cached['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            cached['elapsed'] = round(time.time() - start_time, 3)
            if save_history:
                self._save_to_db(cached, username)
            record_metric(
                'detection',
                'detect_cached',
                cached['elapsed'],
                {
                    'risk': cached.get('risk_level', '未知'),
                    'state': cached.get('status', cached.get('result_state', 'cached')),
                    'profile': cached.get('analysis_profile', analysis_profile),
                },
            )
            return cached

        # 防止并发检测同一URL
        created_future = False
        with self._inflight_lock:
            future = self._inflight.get(cache_key)
            if future is None:
                future = Future()
                self._inflight[cache_key] = future
                created_future = True

        if created_future:
            try:
                result = self._compute_detection(
                    normalized_url,
                    mode,
                    enable_keyword,
                    enable_similarity,
                    enable_whitelist,
                    analysis_profile=analysis_profile,
                    defer_extensions=defer_extensions,
                )
                result['elapsed'] = round(time.time() - start_time, 3)
                self._set_cached_result(cache_key, result)
                future.set_result(copy.deepcopy(result))
            except Exception as exc:
                future.set_exception(exc)
                raise
            finally:
                with self._inflight_lock:
                    self._inflight.pop(cache_key, None)
        else:
            result = copy.deepcopy(future.result())
            result['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            result['elapsed'] = round(time.time() - start_time, 3)

        if save_history:
            self._save_to_db(result, username)
        elapsed_value = result.get('elapsed', round(time.time() - start_time, 3))
        metric_meta = {
            'risk': result.get('risk_level', '未知'),
            'state': result.get('status', result.get('result_state', 'unknown')),
            'profile': result.get('analysis_profile', analysis_profile),
            'warning_count': len(result.get('warnings') or []),
        }
        record_metric('detection', 'detect', elapsed_value, metric_meta)
        warnings = list(result.get('warnings') or [])
        if result.get('status') == 'partial' and any(
            ('在线情报当前' in warning) or ('预算' in warning) or ('仍在后台补充' in warning)
            for warning in warnings
        ):
            record_metric('network_recovery', 'partial_first_result', elapsed_value, metric_meta)
        return result

    def detect_extensions(self, url, base_result=None, username=None, save_history=True, timeout=None):
        self.load_config()
        start_time = time.time()
        normalized_url = self._normalize_url(url)
        if not normalized_url:
            raise ValueError("无效的网址输入，请输入完整 http(s) 地址或可解析域名")
        base_result = copy.deepcopy(base_result or {})
        results = copy.deepcopy(base_result.get('details', {}))
        scores = self._blank_scores()
        engine_statuses = copy.deepcopy(base_result.get('engine_statuses') or self._blank_engine_statuses())
        for engine_name, payload in results.items():
            if engine_name in scores:
                scores[engine_name] = self._score_from_result(engine_name, payload)

        ext_results, ext_scores, ext_statuses = self._run_extension_tasks(normalized_url, timeout=timeout)
        for engine_name, payload in ext_results.items():
            results[engine_name] = payload
            scores[engine_name] = ext_scores.get(engine_name, self._score_from_result(engine_name, payload))
        for engine_name, status_payload in ext_statuses.items():
            engine_statuses[engine_name] = status_payload

        merged = self._finalize_detection_result(
            normalized_url,
            str(base_result.get('mode', self.mode) or self.mode).lower(),
            str(base_result.get('analysis_profile', self.detection_profile) or self.detection_profile).lower(),
            results,
            scores,
            pending_extensions=[],
            engine_statuses=engine_statuses,
            enable_keyword=base_result.get('enable_keyword', True),
            enable_similarity=base_result.get('enable_similarity', True),
            enable_whitelist=base_result.get('enable_whitelist', True),
        )
        merged['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        merged['elapsed'] = round(time.time() - start_time, 3)

        cache_key = self._cache_key(
            normalized_url,
            merged.get('mode', self.mode),
            merged.get('enable_keyword', True),
            merged.get('enable_similarity', True),
            merged.get('enable_whitelist', True),
            analysis_profile=merged.get('analysis_profile', self.detection_profile),
        )
        self._set_cached_result(cache_key, merged)
        if save_history:
            self._save_to_db(merged, username)
        record_metric(
            'detection',
            'detect_extensions',
            merged.get('elapsed', round(time.time() - start_time, 3)),
            {
                'risk': merged.get('risk_level', '未知'),
                'state': merged.get('status', merged.get('result_state', 'unknown')),
                'profile': merged.get('analysis_profile', self.detection_profile),
                'warning_count': len(merged.get('warnings') or []),
            },
        )
        return merged

    def detect_batch(self, urls, username=None, mode=None, enable_keyword=True, enable_similarity=True, enable_whitelist=True, max_workers=6, analysis_profile=None):
        urls = [url.strip() for url in (urls or []) if url and url.strip()]
        if not urls:
            return []

        analysis_profile = self._normalize_analysis_profile(analysis_profile)

        workers = max(1, min(int(max_workers), 12))
        results = [None] * len(urls)

        def _detect_one(index, one_url):
            return index, self.detect(
                one_url,
                mode=mode,
                username=username,
                enable_keyword=enable_keyword,
                enable_similarity=enable_similarity,
                enable_whitelist=enable_whitelist,
                save_history=False,
                analysis_profile=analysis_profile,
            )

        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {executor.submit(_detect_one, idx, one_url): idx for idx, one_url in enumerate(urls)}
            for future in as_completed(future_map):
                idx = future_map[future]
                try:
                    _, result = future.result()
                    results[idx] = result
                except Exception as exc:
                    err_url = urls[idx]
                    results[idx] = {
                        'url': err_url,
                        'final_score': 0.0,
                        'risk_level': '未知',
                        'mode': (mode or self.mode).lower(),
                        'used_engines': [],
                        'details': {'error': str(exc)},
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                        'elapsed': 0.0,
                        'screenshot': None,
                    }

        for result in results:
            if result:
                self._save_to_db(result, username)
        return results

    def detect_batch_fast(
        self,
        urls,
        username=None,
        mode=None,
        enable_keyword=True,
        enable_similarity=True,
        enable_whitelist=True,
        max_workers=6,
        analysis_profile=None,
        progress_callback=None,
        cancel_check=None,
    ):
        urls = [url.strip() for url in (urls or []) if url and url.strip()]
        if not urls:
            return []

        requested_mode = (mode or self.mode).lower()
        analysis_profile = self._normalize_analysis_profile(analysis_profile)
        workers = max(1, min(int(max_workers), 12))
        batch_fast_lane = requested_mode == 'auto' and analysis_profile == 'quick' and len(urls) >= 25
        effective_mode = 'offline' if batch_fast_lane else requested_mode

        dedup_map = OrderedDict()
        results = [None] * len(urls)
        canonical_results = {}
        for index, one_url in enumerate(urls):
            normalized = self._normalize_url(one_url)
            key = normalized or one_url.strip().lower()
            dedup_map.setdefault(key, {'url': one_url, 'indexes': []})
            dedup_map[key]['indexes'].append(index)

        previous_perf_mode = bool(self.performance_mode)
        perf_switched = False
        if not previous_perf_mode:
            try:
                self.set_performance_mode(True)
                perf_switched = True
            except Exception as exc:
                _logger.warning(f'batch performance mode switch failed: {exc}')

        total = len(urls)
        finished = 0

        def _notify(index, result):
            nonlocal finished
            finished += 1
            if callable(progress_callback):
                try:
                    progress_callback(index, result, finished, total)
                except Exception:
                    pass

        def _refresh_row(index, result):
            if callable(progress_callback):
                try:
                    progress_callback(index, result, finished, total)
                except Exception:
                    pass

        try:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                future_map = {
                    executor.submit(
                        self.detect,
                        item['url'],
                        mode=effective_mode,
                        username=username,
                        enable_keyword=enable_keyword,
                        enable_similarity=enable_similarity,
                        enable_whitelist=enable_whitelist,
                        save_history=True,
                        analysis_profile=analysis_profile,
                    ): key
                    for key, item in dedup_map.items()
                }
                for future in as_completed(future_map):
                    if callable(cancel_check) and cancel_check():
                        break
                    key = future_map[future]
                    item = dedup_map[key]
                    try:
                        base_result = copy.deepcopy(future.result())
                    except Exception as exc:
                        base_result = {
                            'url': item['url'],
                            'final_score': 0.0,
                            'risk_level': '未知',
                            'mode': effective_mode,
                            'used_engines': [],
                            'details': {'error': str(exc)},
                            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                            'elapsed': 0.0,
                            'screenshot': None,
                            'status_text': '批量检测失',
                            'warnings': [f'批量检测异常：{exc}'],
                        }
                    if batch_fast_lane:
                        warnings = list(base_result.get('warnings') or [])
                        note = '批量快速模式：为提升吞吐量，本次使用离线快速检测'
                        if note not in warnings:
                            warnings.insert(0, note)
                        base_result['warnings'] = warnings
                        base_result['requested_mode'] = requested_mode
                        base_result['batch_strategy'] = 'offline_quick'
                        base_result['status_text'] = base_result.get('status_text') or '批量快速检测已完成'
                    canonical_results[key] = copy.deepcopy(base_result)
                    for index in item['indexes']:
                        row_result = copy.deepcopy(base_result)
                        row_result['url'] = urls[index]
                        results[index] = row_result
                        _notify(index, row_result)
                if callable(cancel_check) and cancel_check():
                    for future in future_map:
                        future.cancel()

            if batch_fast_lane and not (callable(cancel_check) and cancel_check()):
                second_pass_candidates = []
                for key, item in dedup_map.items():
                    base_result = canonical_results.get(key) or {}
                    priority = self._batch_second_pass_priority(item['url'], base_result)
                    if priority <= 0:
                        continue
                    second_pass_candidates.append((priority, key, item['url']))
                second_pass_candidates.sort(key=lambda entry: (-entry[0], entry[1]))
                second_pass_limit = min(max(24, len(urls) // 10), 100)
                second_pass_candidates = second_pass_candidates[:second_pass_limit]

                if second_pass_candidates:
                    review_workers = max(1, min(4, workers, len(second_pass_candidates)))
                    with ThreadPoolExecutor(max_workers=review_workers) as review_executor:
                        review_future_map = {
                            review_executor.submit(
                                self.detect,
                                candidate_url,
                                mode='ai',
                                username=username,
                                enable_keyword=enable_keyword,
                                enable_similarity=enable_similarity,
                                enable_whitelist=enable_whitelist,
                                save_history=True,
                                analysis_profile='quick',
                                defer_extensions=True,
                            ): (key, candidate_url)
                            for _, key, candidate_url in second_pass_candidates
                        }
                        for future in as_completed(review_future_map):
                            if callable(cancel_check) and cancel_check():
                                break
                            key, candidate_url = review_future_map[future]
                            try:
                                review_result = future.result()
                            except Exception as exc:
                                _logger.warning(f'batch second-pass ai failed for {candidate_url}: {exc}')
                                continue
                            base_result = canonical_results.get(key)
                            if not base_result:
                                continue
                            merged_result = self._merge_batch_second_pass_result(base_result, review_result)
                            canonical_results[key] = merged_result
                            item = dedup_map.get(key) or {'indexes': []}
                            for index in item.get('indexes', []):
                                row_result = copy.deepcopy(merged_result)
                                row_result['url'] = urls[index]
                                results[index] = row_result
                                _refresh_row(index, row_result)
                        if callable(cancel_check) and cancel_check():
                            for future in review_future_map:
                                future.cancel()
        finally:
            if perf_switched:
                try:
                    self.set_performance_mode(previous_perf_mode)
                except Exception as exc:
                    _logger.warning(f'batch performance mode restore failed: {exc}')

        for index, result in enumerate(results):
            if result is None:
                results[index] = {
                    'url': urls[index],
                    'final_score': 0.0,
                    'risk_level': '未知',
                    'mode': effective_mode,
                    'used_engines': [],
                    'details': {'error': '批量检测被中断'},
                    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    'elapsed': 0.0,
                    'screenshot': None,
                    'status_text': '批量检测已取消',
                    'warnings': ['批量检测在完成前被取消'],
                }

        if not (callable(cancel_check) and cancel_check()):
            for result in results:
                if result:
                    self._save_to_db(result, username)
        return results

    def _score_to_risk_level(self, score):
        score = round(float(score or 0.0), 3)
        if score >= 0.72:
            return '高'
        if score >= 0.46:
            return '中'
        if score >= 0.22:
            return '低'
        return '正常'

    def _batch_second_pass_priority(self, url, base_result):
        base_score = float((base_result or {}).get('final_score', 0.0) or 0.0)
        base_risk = str((base_result or {}).get('risk_level') or '')
        normalized_risk = self._score_to_risk_level(base_score) if not base_risk else (
            '高' if '高' in base_risk else
            '中' if '中' in base_risk else
            '低' if '低' in base_risk else
            '正常' if '正常' in base_risk else
            '未知'
        )
        if normalized_risk in {'高', '中'} or base_score >= 0.46:
            return 0

        try:
            parsed = urlparse(url or '')
            host = (parsed.netloc or '').lower()
            path = (parsed.path or '').lower()
            query = (parsed.query or '').lower()
        except Exception:
            host = ''
            path = ''
            query = ''

        points = 0
        host_labels = [segment for segment in host.split('.') if segment]
        host_head = host_labels[0] if host_labels else host
        joined = f'{host}{path}?{query}'
        suspicious_tokens = (
            'login', 'signin', 'verify', 'wallet', 'account', 'card', 'bank',
            'steam', 'apple', 'saison', 'jcb', 'vpass', 'pocket',
            'discord', 'telegram', 'secure', 'auth', 'profile',
        )
        suspicious_suffixes = ('.cn', '.top', '.xyz', '.vip', '.icu', '.shop', '.site', '.info', '.cc', '.my.id')

        if len(host_labels) >= 3:
            points += 1
        if host.endswith(suspicious_suffixes):
            points += 2
        if any(token in joined for token in suspicious_tokens):
            points += 2
        if any(token in path for token in ('/w', '/g', '/jp', '/profiles', '/pixxx', '/select', '/login', '/verify', '/secure', '/auth')):
            points += 2
        if '=' in path or '=' in query:
            points += 1
        if host_head and host_head.isascii() and host_head.isalnum() and len(host_head) >= 8 and '-' not in host_head:
            alpha_chars = [char for char in host_head if char.isalpha()]
            if len(alpha_chars) >= 7 and not any(token in host_head for token in ('cloud', 'media', 'static', 'cdn', 'mail', 'live')):
                points += 2
        if base_score >= 0.22:
            points += 2
        elif normalized_risk == '低':
            points += 1
        elif base_score >= 0.12:
            points += 1

        return points if points >= 3 else 0

    def _merge_batch_second_pass_result(self, base_result, review_result):
        merged = copy.deepcopy(base_result or {})
        review = copy.deepcopy(review_result or {})
        base_score = round(float(merged.get('final_score', 0.0) or 0.0), 3)
        review_score = round(float(review.get('final_score', 0.0) or 0.0), 3)
        merged_score = max(base_score, review_score)

        merged['final_score'] = merged_score
        merged['risk_level'] = self._score_to_risk_level(merged_score)
        merged['elapsed'] = round(float(merged.get('elapsed', 0.0) or 0.0) + float(review.get('elapsed', 0.0) or 0.0), 3)
        merged['batch_strategy'] = 'offline_quick_ai_review'
        merged['requested_mode'] = merged.get('requested_mode', merged.get('mode', self.mode))
        merged['status_text'] = '两阶段批量检测已完成'

        warnings = list(merged.get('warnings') or [])
        review_note = '二阶段复核：已对可疑边缘样本补跑 AI 检测'
        if review_note not in warnings:
            warnings.append(review_note)
        if review_score > base_score and review_score >= 0.22:
            warnings.append(f'AI 复核已将该条结果上调为 {merged["risk_level"]} 风险')
        merged['warnings'] = warnings

        used_engines = list(merged.get('used_engines') or [])
        if 'ai' not in used_engines:
            used_engines.append('ai')
        merged['used_engines'] = used_engines

        details = copy.deepcopy(merged.get('details') or {})
        review_details = copy.deepcopy((review.get('details') or {}).get('ai') or (review.get('details') or {}))
        details['ai_second_pass'] = review_details
        merged['details'] = details

        engine_statuses = copy.deepcopy(merged.get('engine_statuses') or {})
        review_statuses = copy.deepcopy(review.get('engine_statuses') or {})
        if review_statuses.get('ai'):
            engine_statuses['ai'] = review_statuses['ai']
        elif 'ai' in engine_statuses:
            current_ai_status = engine_statuses.get('ai') or {}
            current_ai_status['state'] = 'success'
            current_ai_status['score'] = review_score
            current_ai_status['reason'] = '批量二阶段 AI 复核已完成'
            engine_statuses['ai'] = current_ai_status
        merged['engine_statuses'] = engine_statuses
        return merged

    def _get_db_connection(self):
        conn = getattr(self._thread_local, 'db_conn', None)
        if conn is not None:
            return conn

        conn = sqlite3.connect(DB_PATH, timeout=10)
        cursor = conn.cursor()
        cursor.execute('PRAGMA journal_mode=WAL')
        cursor.execute('PRAGMA synchronous=NORMAL')
        cursor.execute('PRAGMA busy_timeout=5000')
        self._thread_local.db_conn = conn
        return conn

    def _save_to_db(self, result, username=None):
        with self._db_lock:
            try:
                conn = self._get_db_connection()
                cursor = conn.cursor()

                details = result.get('details', {})
                offline_score = details.get('offline', {}).get('total_score', 0)
                online_score = details.get('online', {}).get('total_score', 0)
                ai_score = details.get('ai', {}).get('score', 0)

                detection_result = '钓鱼' if float(result.get('final_score', 0.0)) >= 0.35 else '正常'
                detail_json = json.dumps(details, ensure_ascii=False)

                cursor.execute(
                    '''
                    SELECT id FROM detection_history
                    WHERE url = ? AND datetime(detection_time) > datetime('now', '-5 minutes')
                    ORDER BY detection_time DESC LIMIT 1
                    ''',
                    (result['url'],),
                )
                row = cursor.fetchone()

                if row:
                    cursor.execute(
                        '''
                        UPDATE detection_history
                        SET result = ?, risk_level = ?, detection_time = CURRENT_TIMESTAMP,
                            duration = ?, offline_score = ?, online_score = ?,
                            ai_score = ?, final_score = ?, detail = ?, username = ?
                        WHERE id = ?
                        ''',
                        (
                            detection_result,
                            result['risk_level'],
                            result['elapsed'],
                            offline_score,
                            online_score,
                            ai_score,
                            result['final_score'],
                            detail_json,
                            username,
                            row[0],
                        ),
                    )
                else:
                    cursor.execute(
                        '''
                        INSERT INTO detection_history
                        (url, result, risk_level, detection_time, duration,
                         offline_score, online_score, ai_score, final_score, detail, is_favorite, username)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ''',
                        (
                            result['url'],
                            detection_result,
                            result['risk_level'],
                            result['timestamp'],
                            result['elapsed'],
                            offline_score,
                            online_score,
                            ai_score,
                            result['final_score'],
                            detail_json,
                            0,
                            username,
                        ),
                    )

                conn.commit()
                if self.adaptive_ok and self.adaptive is not None:
                    try:
                        self.adaptive.record_feedback(result['url'], result['risk_level'], source='hybrid-save')
                    except Exception as adaptive_exc:
                        _logger.warning(f'adaptive feedback failed: {adaptive_exc}')
            except Exception as exc:
                _logger.warning(f'save history failed: {exc}')

    def set_mode(self, mode):
        self.mode = str(mode or 'auto').lower()
        _logger.info(f'mode switched to {self.mode}')

    def set_detection_profile(self, profile):
        self.detection_profile = self._normalize_analysis_profile(profile)
        return self.detection_profile

    def set_performance_mode(self, enabled):
        enabled = bool(enabled)
        self.performance_mode = enabled
        if enabled:
            target_workers = self._detect_workers_perf
            self._core_wait_seconds = self._core_wait_perf
            self._extended_wait_seconds = self._extended_wait_perf
        else:
            target_workers = self._detect_workers_normal
            self._core_wait_seconds = self._core_wait_normal
            self._extended_wait_seconds = self._extended_wait_normal
        self._reset_detect_executor(target_workers)

        if self.online and hasattr(self.online, 'set_performance_mode'):
            try:
                self.online.set_performance_mode(enabled)
            except Exception as exc:
                _logger.warning(f'online performance mode switch failed: {exc}')

        return self.performance_mode

    def set_weights(self, offline=None, online=None, ai=None):
        if offline is not None:
            self.weights['offline'] = float(offline)
        if online is not None:
            self.weights['online'] = float(online)
        if ai is not None:
            self.weights['ai'] = float(ai)
        _logger.info(
            f"current weights: offline={self.weights['offline']}, "
            f"online={self.weights['online']}, ai={self.weights['ai']}"
        )


if __name__ == '__main__':
    pass
