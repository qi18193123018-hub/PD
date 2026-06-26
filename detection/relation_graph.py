"""
关系图谱分析模块

本模块实现基于图神经网络的钓鱼链接检测功能，通过分析URL之间的关联关
来识别潜在的钓鱼网站

主要功能
- 构建URL关系图谱（域名、IP、品牌关联）
- 使用GNN模型进行图嵌入分
- 检测高风险邻居节点
- 计算图密度得

依赖
- networkx: 图数据结构处理（可选）
- gnn_trainer: 图神经网络训练器
"""

import json
import os
import sqlite3
import socket
from collections import defaultdict
from urllib.parse import urlparse

from gnn_trainer import LightweightGNNTrainer

# 检测networkx是否可用
try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False

# 数据库和导出目录路径
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, 'phishing.db')
EXPORT_DIR = os.path.join(BASE_DIR, 'cache', 'graph_exports')
os.makedirs(EXPORT_DIR, exist_ok=True)


class GraphRelationAnalyzer:
    """
    关系图谱分析- 基于图结构的钓鱼链接检测
    
    该分析器通过构建URL之间的关系图谱，分析以下关联维度
    1. 域名关联：相同域名的URL属于同一集群
    2. IP关联：解析到相同IP的域名可能相
    3. 品牌关联：针对同一品牌的URL可能为钓鱼网
    
    使用图神经网GNN)对图谱进行嵌入分析，计算节点密度得分
    识别高风险邻居节点
    """
    
    def __init__(self):
        """初始化关系图谱分析器"""
        self.trainer = LightweightGNNTrainer()
        self._dns_cache = {}
        self._ensure_tables()

    def _ensure_tables(self):
        """
        确保数据库表存在
        
        创建graph_snapshots表，用于存储图谱快照
        """
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS graph_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()

    def analyze(self, url):
        """
        执行关系图谱分析的主入口方法
        
        参数:
            url: 待检测的URL
            
        返回:
            dict: 检测结果，包含以下字段
                - score: 风险得分
                - confidence: 置信
                - risk_level: 风险等级
                - graph: 图谱快照数据
                
        处理流程:
            1. 加载历史检测记
            2. 构建关系图谱快照
            3. 使用GNN模型计算嵌入
            4. 计算风险得分
            5. 保存快照到数据库
        """
        rows = self._load_recent_rows(limit=220)
        snapshot = self._build_snapshot(url, rows)
        embeddings = self.trainer.encode_snapshot(snapshot)
        if embeddings:
            snapshot['node_embeddings'] = embeddings
            snapshot['gnn_density_score'] = round(self._embedding_density_score(embeddings), 3)
        context_urls = [item.get('url') for item in snapshot.get('high_risk_neighbors', []) if item.get('url')]
        external_gnn = self.trainer.score_url(url, context_urls=context_urls)
        snapshot['external_gnn'] = external_gnn
        snapshot['gnn_source'] = 'XD-ANG/Phishing_Detection_GNN'
        risk_score = self._score_snapshot(snapshot)
        self._save_snapshot(url, snapshot)
        return {
            'score': round(risk_score, 3),
            'confidence': max(0.42, min(0.90, float(external_gnn.get('confidence', 0.0)))),
            'risk_level': self._risk_from_score(risk_score),
            'graph': snapshot,
        }

    def _load_recent_rows(self, limit=220):
        """
        加载最近的检测历史记录
        
        参数:
            limit: 最大加载数
            
        返回:
            list: 历史记录列表，每项为(url, risk_level, detail)元组
        """
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT url, risk_level, detail FROM detection_history ORDER BY id DESC LIMIT ?', (limit,))
            return cursor.fetchall()

    def _build_snapshot(self, current_url, rows):
        """
        构建关系图谱快照
        
        参数:
            current_url: 当前检测的URL
            rows: 历史检测记录列
            
        返回:
            dict: 图谱快照，包含以下字段：
                - cluster_size: 集群大小
                - high_risk_neighbors: 高风险邻居列
                - nodes: 节点列表
                - edges: 边列
                - export_path: 导出文件路径
                
        说明:
            该方法构建包含URL、域名、IP、品牌等节点的图谱，
            并分析它们之间的关联关系
        """
        nodes = []
        edges = []
        current_domain = self._domain(current_url)
        current_ip = self._resolve_ip(current_domain, allow_network=True)
        brand = self._infer_brand(current_url)
        risky_neighbors = []

        if HAS_NETWORKX:
            graph = nx.Graph()
        else:
            graph = defaultdict(set)

        def add_node(node_id, node_type, value, risk=''):
            item = {'id': node_id, 'type': node_type, 'value': value, 'risk': risk}
            nodes.append(item)
            if HAS_NETWORKX:
                graph.add_node(node_id, **item)
            return item

        def add_edge(left, right, edge_type):
            if HAS_NETWORKX:
                graph.add_edge(left, right, edge_type=edge_type)
            else:
                graph[left].add(right)
                graph[right].add(left)
            edges.append({'source': left, 'target': right, 'type': edge_type})

        add_node(f'url:{current_url}', 'url', current_url, risk='')
        add_node(f'domain:{current_domain}', 'domain', current_domain, risk='')
        add_edge(f'url:{current_url}', f'domain:{current_domain}', 'belongs_to')
        if current_ip:
            add_node(f'ip:{current_ip}', 'ip', current_ip, risk='')
            add_edge(f'domain:{current_domain}', f'ip:{current_ip}', 'resolves_to')
        if brand:
            add_node(f'brand:{brand}', 'brand', brand, risk='')
            add_edge(f'url:{current_url}', f'brand:{brand}', 'targets')

        for hist_url, hist_risk, hist_detail in rows:
            hist_domain = self._domain(hist_url)
            hist_ip = self._extract_ip(hist_detail) or self._resolve_ip(hist_domain, allow_network=False)
            same_cluster = hist_domain == current_domain or (current_ip and hist_ip == current_ip) or (brand and brand == self._infer_brand(hist_url))
            if not same_cluster:
                continue
            risky_neighbors.append({'url': hist_url, 'risk_level': hist_risk, 'domain': hist_domain, 'ip': hist_ip})
            url_node = f'url:{hist_url}'
            domain_node = f'domain:{hist_domain}'
            add_node(url_node, 'url', hist_url, risk=hist_risk)
            add_node(domain_node, 'domain', hist_domain, risk=hist_risk if hist_risk in ('', 'unknown') else 'unknown')
            add_edge(url_node, domain_node, 'belongs_to')
            if hist_ip:
                ip_node = f'ip:{hist_ip}'
                add_node(ip_node, 'ip', hist_ip, risk='')
                add_edge(domain_node, ip_node, 'resolves_to')
            if brand and self._infer_brand(hist_url) == brand:
                add_edge(url_node, f'brand:{brand}', 'targets')

        dedup_nodes = {item['id']: item for item in nodes}
        final_nodes = list(dedup_nodes.values())[:140]
        cluster_size = len({item['url'] for item in risky_neighbors}) + 1
        return {
            'cluster_size': cluster_size,
            'high_risk_neighbors': [item for item in risky_neighbors if item['risk_level'] in (', ')][:16],
            'nodes': final_nodes,
            'edges': edges[:220],
            'export_path': self._export_snapshot(current_url, final_nodes, edges[:220]),
        }

    def _embedding_density_score(self, embeddings):
        """
        计算嵌入向量的密度得分
        
        参数:
            embeddings: 节点嵌入向量字典
            
        返回:
            float: 密度得分，范围[0, 1]
            
        说明:
            密度得分表示节点嵌入向量的聚集程度，
            得分越高表示节点越紧密，可能存在关联风险
        """
        import numpy as np
        rows = np.array(list(embeddings.values()), dtype=float)
        if len(rows) < 2:
            return 0.0
        center = rows.mean(axis=0)
        distances = np.linalg.norm(rows - center, axis=1)
        return float(max(0.0, 1.0 - distances.mean() / max(rows.shape[1], 1)))

    def _score_snapshot(self, snapshot):
        """
        计算图谱快照的风险得分
        
        参数:
            snapshot: 图谱快照数据
            
        返回:
            float: 风险得分，范围[0, 1]
            
        说明:
            得分计算考虑以下因素
            1. 集群大小：关联URL越多风险越高
            2. 高风险邻居数量：邻居风险等级影响得分
            3. GNN密度得分：节点聚集程
            4. 外部GNN得分：预训练模型评分
        """
        cluster_size = snapshot['cluster_size']
        high_neighbors = len(snapshot['high_risk_neighbors'])
        density_bonus = float(snapshot.get('gnn_density_score', 0.0)) * 0.18
        external_score = float(snapshot.get('external_gnn', {}).get('score', 0.0))
        if cluster_size <= 1 and high_neighbors == 0:
            standalone = density_bonus * 0.22 + external_score * 0.78
            if external_score < 0.18:
                return min(0.18, standalone)
            if external_score < 0.42:
                return min(0.36, standalone)
            return min(0.82, standalone)

        external_weight = 0.46 if high_neighbors > 0 else 0.34
        base_score = (
            (cluster_size / 10.0) * 0.18
            + (high_neighbors / 6.0) * 0.28
            + density_bonus
            + external_score * external_weight
        )
        if high_neighbors == 0 and cluster_size <= 2:
            base_score = max(base_score, min(0.52, external_score * 0.74 + density_bonus * 0.3))
        return min(1.0, base_score)

    def _save_snapshot(self, url, snapshot):
        """
        保存图谱快照到数据库
        
        参数:
            url: URL
            snapshot: 图谱快照数据
        """
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('INSERT INTO graph_snapshots (url, snapshot_json) VALUES (?, ?)', (url, json.dumps(snapshot, ensure_ascii=False)))
            conn.commit()

    def _export_snapshot(self, url, nodes, edges):
        """
        导出图谱快照到JSON文件
        
        参数:
            url: URL
            nodes: 节点列表
            edges: 边列
            
        返回:
            str: 导出文件路径
        """
        slug = str(abs(hash(url)))
        path = os.path.join(EXPORT_DIR, f'graph_{slug}.json')
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump({'nodes': nodes, 'edges': edges}, handle, ensure_ascii=False, indent=2)
        return path

    def _domain(self, url):
        """
        从URL提取域名
        
        参数:
            url: URL字符
            
        返回:
            str: 域名（小写）
        """
        return (urlparse(url).netloc or '').lower()

    def _extract_ip(self, detail):
        """
        从检测详情JSON中提取IP地址
        
        参数:
            detail: 检测详情JSON字符
            
        返回:
            str: IP地址，未找到返回None
        """
        try:
            payload = json.loads(detail or '{}')
        except (json.JSONDecodeError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None

        def _deep_get(node, path):
            current = node
            for key in path:
                if not isinstance(current, dict):
                    return None
                current = current.get(key)
            return current

        candidates = [
            _deep_get(payload, ['online', 'engines', 'ip_reputation', 'details', 'ip']),
            _deep_get(payload, ['online', 'ip']),
            _deep_get(payload, ['behavior', 'ip']),
        ]
        for candidate in candidates:
            if candidate:
                return str(candidate)
        return None

    def _resolve_ip(self, domain, allow_network=False):
        """
        解析域名对应的IP地址
        
        参数:
            domain: 域名
            allow_network: 是否允许网络请求
            
        返回:
            str: IP地址，解析失败返回None
            
        说明:
            使用DNS缓存避免重复解析
            网络请求超时设置.35秒
        """
        if not domain:
            return None
        if domain in self._dns_cache:
            return self._dns_cache[domain]
        if not allow_network:
            return None
        try:
            previous_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(0.35)
            resolved = socket.gethostbyname(domain)
            self._dns_cache[domain] = resolved
            return resolved
        except (socket.error, OSError):
            self._dns_cache[domain] = None
            return None
        finally:
            try:
                socket.setdefaulttimeout(previous_timeout)
            except (socket.error, OSError):
                pass

    def _infer_brand(self, url):
        """
        从URL推断目标品牌
        
        参数:
            url: URL字符
            
        返回:
            str: 品牌名称，未识别返回None
            
        说明:
            通过检查URL中是否包含常见品牌关键词来推断目标品牌
        """
        haystack = url.lower()
        for token in ('paypal', 'apple', 'microsoft', 'google', 'amazon', 'tmall', 'taobao', 'alipay', 'qq'):
            if token in haystack:
                return token
        return None

    def _risk_from_score(self, score):
        """
        根据得分判定风险等级
        
        参数:
            score: 风险得分
            
        返回:
            str: 风险等级（高/正常
        """
        if score >= 0.72:
            return ''
        if score >= 0.44:
            return ''
        if score >= 0.22:
            return ''
        return '正常'
