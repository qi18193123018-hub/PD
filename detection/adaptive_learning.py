"""
自适应学习模块

本模块实现基于少样本学习和主动学习的钓鱼链接检测功能，包括
- 少样本学习：使用原型网络进行快速适应
- 主动学习：识别高不确定性样本进行人工标
- 在线学习：持续从用户反馈中学

使用HashingVectorizer将URL转换为特征向量，
通过余弦相似度与原型进行匹配
"""

import json
import os
import sqlite3
from datetime import datetime

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.metrics.pairwise import cosine_similarity

# 路径配置
BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'phishing.db')
MODEL_DIR = os.path.join(BASE_DIR, 'ai_training', 'models', 'few_shot')
os.makedirs(MODEL_DIR, exist_ok=True)


class FewShotAdaptiveSystem:
    """
    少样本自适应学习系统 - 基于原型网络的快速适应
    
    该系统实现三种学习机制：
    1. 少样本学习：使用原型网络，仅需少量样本即可适应新类
    2. 主动学习：识别高不确定性样本，请求人工标注
    3. 在线学习：持续从用户反馈中学习，更新原型
    
    使用HashingVectorizer进行特征提取，余弦相似度进行原型匹配
    """

    def __init__(self):
        """初始化少样本自适应学习系统"""
        # 字符级哈希向量化器，支持3-5gram
        self.vectorizer = HashingVectorizer(
            analyzer='char',
            ngram_range=(3, 5),
            n_features=2048,
            alternate_sign=False,
            norm='l2',
        )
        self.prototype_file = os.path.join(MODEL_DIR, 'few_shot_prototypes.npz')
        self.meta_file = os.path.join(MODEL_DIR, 'few_shot_meta.json')
        self._ensure_tables()

    def _ensure_tables(self):
        """
        确保数据库表存在
        
        创建以下表：
        - adaptive_samples: 存储标注样本
        - labeling_queue: 主动学习标注队列
        - model_versions: 模型版本记录
        """
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS adaptive_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    label TEXT NOT NULL,
                    embedding TEXT NOT NULL,
                    source TEXT DEFAULT 'history',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS labeling_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    uncertainty REAL DEFAULT 0,
                    diversity REAL DEFAULT 0,
                    status TEXT DEFAULT 'pending',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS model_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    module_name TEXT NOT NULL,
                    version_tag TEXT NOT NULL,
                    note TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()

    def analyze(self, url):
        """
        执行少样本检测的主入口方法
        
        参数:
            url: 待检测的URL
            
        返回:
            dict: 检测结果，包含以下字段
                - score: 风险得分
                - confidence: 置信
                - risk_level: 风险等级
                - few_shot: 少样本检测结
                - active_learning: 主动学习状
                - online_learning: 在线学习状
        """
        vec = self._embed(url)
        prototypes = self._load_prototypes()
        if not prototypes:
            return {
                'score': 0.18,
                'confidence': 0.26,
                'risk_level': '',
                'few_shot': {'available': False, 'reason': '支持集不足，等待更多样本'},
                'active_learning': {'queued': True, 'uncertainty': 0.74},
            }
        distances = {label: float(cosine_similarity(vec, proto)[0][0]) for label, proto in prototypes.items()}
        ordered = sorted(distances.items(), key=lambda item: item[1], reverse=True)
        best_label, best_score = ordered[0]
        margin = best_score - (ordered[1][1] if len(ordered) > 1 else 0.0)
        uncertainty = max(0.0, 1.0 - margin)
        diversity = self._estimate_diversity(vec, prototypes)
        if uncertainty > 0.45:
            self._enqueue_label(url, uncertainty, diversity)
        return {
            'score': round(self._label_to_score(best_label, best_score), 3),
            'confidence': round(max(0.2, min(best_score, 0.95)), 3),
            'risk_level': best_label,
            'few_shot': {
                'available': True,
                'prototype_similarity': {label: round(score, 3) for label, score in ordered},
                'n_way': len(prototypes),
                'k_shot': min(5, max(1, self._prototype_size_hint())),
            },
            'active_learning': {
                'queued': uncertainty > 0.45,
                'uncertainty': round(uncertainty, 3),
                'diversity': round(diversity, 3),
            },
            'online_learning': {
                'drift_alert': uncertainty > 0.62,
                'version_tag': self._current_version_tag(),
            },
        }

    def record_feedback(self, url, risk_level, source='hybrid'):
        """
        记录用户反馈
        
        参数:
            url: URL
            risk_level: 风险等级（用户标注）
            source: 反馈来源
            
        说明:
            将用户反馈存入数据库，用于后续训练
        """
        vec = self._embed(url)
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                'INSERT INTO adaptive_samples (url, label, embedding, source) VALUES (?, ?, ?, ?)',
                (url, risk_level, json.dumps(vec.toarray().tolist()), source),
            )
            conn.commit()

    def train_and_save(self, limit=400):
        """
        训练并保存原型模型
        
        参数:
            limit: 最大样本数
            
        返回:
            dict: 训练元数
            
        说明:
            从数据库加载样本，计算各类别原型
            保存到文件供后续使用
        """
        rows = []
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT label, embedding FROM adaptive_samples ORDER BY id DESC LIMIT ?', (limit,))
            rows = cursor.fetchall()
            if not rows:
                cursor.execute('SELECT url, risk_level FROM detection_history WHERE risk_level IS NOT NULL ORDER BY id DESC LIMIT ?', (min(limit, 240),))
                history_rows = cursor.fetchall()
                for hist_url, hist_label in history_rows:
                    vec = self._embed(hist_url)
                    cursor.execute(
                        'INSERT INTO adaptive_samples (url, label, embedding, source) VALUES (?, ?, ?, ?)',
                        (hist_url, hist_label, json.dumps(vec.toarray().tolist()), 'bootstrap'),
                    )
                conn.commit()
                cursor.execute('SELECT label, embedding FROM adaptive_samples ORDER BY id DESC LIMIT ?', (limit,))
                rows = cursor.fetchall()
        prototypes, loss_history = self._build_prototypes(rows, track_loss=True)
        if not prototypes:
            return None
        payload = {label: proto.flatten() for label, proto in prototypes.items()}
        np.savez(self.prototype_file, **payload)
        meta = {
            'labels': list(prototypes.keys()),
            'trained_at': datetime.now().isoformat(),
            'sample_count': len(rows),
            'file': self.prototype_file,
            'loss_history': loss_history,
        }
        with open(self.meta_file, 'w', encoding='utf-8') as handle:
            json.dump(meta, handle, ensure_ascii=False, indent=2)
        return meta

    def load_meta(self):
        """
        加载模型元数据
        
        返回:
            dict: 模型元数据，不存在返回None
        """
        if not os.path.exists(self.meta_file):
            return None
        with open(self.meta_file, 'r', encoding='utf-8') as handle:
            return json.load(handle)

    def _embed(self, url):
        """
        将URL转换为特征向量
        
        参数:
            url: URL字符
            
        返回:
            scipy.sparse.matrix: 特征向量
        """
        return self.vectorizer.transform([url])

    def _load_prototypes(self):
        """
        加载原型向量
        
        返回:
            dict: 标签到原型向量的映射
            
        说明:
            优先从文件加载，不存在则从数据库构建
        """
        if os.path.exists(self.prototype_file):
            try:
                data = np.load(self.prototype_file)
                return {label: data[label].reshape(1, -1) for label in data.files}
            except (sqlite3.Error, OSError):
                pass
        rows = []
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT label, embedding FROM adaptive_samples ORDER BY id DESC LIMIT 200')
            rows = cursor.fetchall()
        prototypes, _ = self._build_prototypes(rows, track_loss=False)
        if prototypes:
            self.train_and_save(limit=200)
        return prototypes

    def _build_prototypes(self, rows, track_loss=False):
        """
        构建原型向量
        
        参数:
            rows: 样本数据列表
            track_loss: 是否跟踪损失
            
        返回:
            tuple: (原型字典, 损失历史)
            
        说明:
            对每个类别的样本向量取平均，得到该类别的原型
        """
        grouped = {}
        for label, embedding in rows:
            arr = json.loads(embedding)
            if isinstance(arr, list) and arr and isinstance(arr[0], list):
                arr = arr[0]
            grouped.setdefault(label, []).append(arr)
        prototypes = {}
        for label, vectors in grouped.items():
            matrix = np.array(vectors, dtype=float)
            prototypes[label] = matrix.mean(axis=0).reshape(1, -1)
        loss_history = []
        if track_loss and prototypes:
            for label, vectors in grouped.items():
                matrix = np.array(vectors, dtype=float)
                proto = prototypes[label]
                sims = cosine_similarity(matrix, proto)
                loss_history.append(round(float(1.0 - sims.mean()), 4))
        return prototypes, loss_history

    def _enqueue_label(self, url, uncertainty, diversity):
        """
        将URL加入标注队列
        
        参数:
            url: URL字符
            uncertainty: 不确定性得
            diversity: 多样性得
            
        说明:
            用于主动学习，将高不确定性样本加入标注队列，
            等待人工标注
        """
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT 1 FROM labeling_queue WHERE url=? AND status=?', (url, 'pending'))
            if cursor.fetchone():
                return
            cursor.execute(
                'INSERT INTO labeling_queue (url, uncertainty, diversity, status) VALUES (?, ?, ?, ?)',
                (url, uncertainty, diversity, 'pending'),
            )
            cursor.execute(
                'INSERT INTO model_versions (module_name, version_tag, note) VALUES (?, ?, ?)',
                ('few_shot_adaptive', self._current_version_tag(), 'active-learning enqueue'),
            )
            conn.commit()

    def _estimate_diversity(self, vector, prototypes):
        sims = [float(cosine_similarity(vector, proto)[0][0]) for proto in prototypes.values()] if prototypes else [0.0]
        return max(0.0, 1.0 - max(sims))

    def _label_to_score(self, label, similarity):
        base = {'': 0.82, ': 0.55, ': 0.28, '正常': 0.1}.get(label, 0.2)
        return (base * 0.7) + (similarity * 0.3)

    def _prototype_size_hint(self):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT COUNT(*) FROM adaptive_samples')
            count = cursor.fetchone()[0]
        return count // 4

    def _current_version_tag(self):
        return datetime.now().strftime('adaptive-%Y%m%d')
