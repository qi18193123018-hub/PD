"""
图神经网络训练器模块

本模块实现轻量级图神经网GraphSAGE)用于钓鱼链接检测，
参XD-ANG/Phishing_Detection_GNN 项目

主要功能
- URL特征提取和图构建
- GraphSAGE模型训练
- 节点嵌入计算
- 风险评分预测

不依赖torch_geometric，使用纯PyTorch实现
"""

import json
import os
import sqlite3
from datetime import datetime
from urllib.parse import urlparse

import numpy as np
import torch
from scipy.spatial.distance import cdist

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, 'phishing.db')
MODEL_DIR = os.path.join(BASE_DIR, 'ai_training', 'models', 'gnn')
os.makedirs(MODEL_DIR, exist_ok=True)


class _GraphSAGELayer(torch.nn.Module):
    def __init__(self, in_dim, out_dim):
        super().__init__()
        self.self_linear = torch.nn.Linear(in_dim, out_dim)
        self.neigh_linear = torch.nn.Linear(in_dim, out_dim)

    def forward(self, x, adj):
        deg = adj.sum(dim=1, keepdim=True).clamp(min=1.0)
        neigh = torch.matmul(adj, x) / deg
        return torch.relu(self.self_linear(x) + self.neigh_linear(neigh))


class _CompatGraphSAGE(torch.nn.Module):
    def __init__(self, num_features, num_classes, hidden1=16, hidden2=32):
        super().__init__()
        self.conv1 = _GraphSAGELayer(num_features, hidden1)
        self.conv2 = _GraphSAGELayer(hidden1, hidden2)
        self.fc1 = torch.nn.Linear(hidden2, 64)
        self.fc2 = torch.nn.Linear(64, 128)
        self.fc3 = torch.nn.Linear(128, num_classes)
        self.dropout = torch.nn.Dropout(0.3)

    def forward(self, x, adj):
        x = self.conv1(x, adj)
        x = self.conv2(x, adj)
        x = torch.relu(self.fc1(x))
        x = self.dropout(x)
        x = torch.relu(self.fc2(x))
        x = self.dropout(x)
        logits = self.fc3(x)
        return logits, x


class LightweightGNNTrainer:
    """
    轻量级GNN训练- 基于XD-ANG/Phishing_Detection_GNN项目

    主要功能
    1. URL特征图构建（支持top-k/threshold邻接
    2. GraphSAGE模型训练

    不依赖torch_geometric，使用纯PyTorch实现
    """

    def __init__(self):
        self.model_path = os.path.join(MODEL_DIR, 'xd_ang_graphsage.pt')
        self.meta_path = os.path.join(MODEL_DIR, 'xd_ang_graphsage_meta.json')
        self.device = torch.device('cpu')
        self._cached_bundle = None

    def train(self, limit=240, epochs=40, hidden_dim=32, learning_rate=0.003, weight_decay=1e-4, method='topk', k=12, threshold=0.9935):
        rows = self._load_rows(limit=max(limit, 240))
        dataset = self._prepare_training_dataset(rows)
        if dataset is None:
            return None
        return self._train_from_dataset(
            dataset,
            epochs=epochs,
            hidden_dim=hidden_dim,
            learning_rate=learning_rate,
            weight_decay=weight_decay,
            method=method,
            k=k,
            threshold=threshold,
            source_repo='https://github.com/XD-ANG/Phishing_Detection_GNN',
        )

    def train_from_url_labels(
        self,
        rows,
        epochs=48,
        hidden_dim=48,
        learning_rate=0.0025,
        weight_decay=1e-4,
        method='topk',
        k=16,
        threshold=0.992,
        source_repo='github:custom-dataset',
    ):
        dataset = self._prepare_training_dataset(rows)
        if dataset is None:
            return None
        return self._train_from_dataset(
            dataset,
            epochs=epochs,
            hidden_dim=hidden_dim,
            learning_rate=learning_rate,
            weight_decay=weight_decay,
            method=method,
            k=k,
            threshold=threshold,
            source_repo=source_repo,
        )

    def _train_from_dataset(
        self,
        dataset,
        epochs=40,
        hidden_dim=32,
        learning_rate=0.003,
        weight_decay=1e-4,
        method='topk',
        k=12,
        threshold=0.9935,
        source_repo='https://github.com/XD-ANG/Phishing_Detection_GNN',
    ):
        features, labels, urls = dataset
        adj = self._build_adjacency(features, method=method, k=k, threshold=threshold)
        if adj.shape[0] < 4 or len(np.unique(labels)) < 2:
            return None

        x = torch.tensor(features, dtype=torch.float32, device=self.device)
        y = torch.tensor(labels, dtype=torch.long, device=self.device)
        adj_t = torch.tensor(adj, dtype=torch.float32, device=self.device)
        train_mask, test_mask = self._split_masks(len(labels))
        train_mask = torch.tensor(train_mask, dtype=torch.bool, device=self.device)
        test_mask = torch.tensor(test_mask, dtype=torch.bool, device=self.device)

        model = _CompatGraphSAGE(features.shape[1], int(len(np.unique(labels))), hidden1=16, hidden2=hidden_dim).to(self.device)
        optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate, weight_decay=weight_decay)
        criterion = torch.nn.CrossEntropyLoss()
        loss_history = []

        model.train()
        for _ in range(max(1, int(epochs))):
            optimizer.zero_grad()
            logits, _ = model(x, adj_t)
            loss = criterion(logits[train_mask], y[train_mask])
            loss.backward()
            optimizer.step()
            loss_history.append(round(float(loss.detach().cpu().item()), 5))

        model.eval()
        with torch.no_grad():
            logits, embeddings = model(x, adj_t)
            pred = logits.argmax(dim=1)
            if int(test_mask.sum().item()) > 0:
                test_acc = float((pred[test_mask] == y[test_mask]).float().mean().cpu().item())
            else:
                test_acc = 0.0

        bundle = {
            'state_dict': model.state_dict(),
            'input_dim': int(features.shape[1]),
            'num_classes': int(len(np.unique(labels))),
            'hidden_dim': int(hidden_dim),
            'method': str(method),
            'k': int(k),
            'threshold': float(threshold),
            'source_repo': str(source_repo),
        }
        torch.save(bundle, self.model_path)
        meta = {
            'trained_at': datetime.now().isoformat(),
            'graph_count': int(features.shape[0]),
            'epochs': int(epochs),
            'hidden_dim': int(hidden_dim),
            'model_path': self.model_path,
            'loss_history': loss_history,
            'accuracy': round(test_acc, 4),
            'method': str(method),
            'k': int(k),
            'threshold': float(threshold),
            'source_repo': str(source_repo),
            'sample_urls': urls[:12],
        }
        with open(self.meta_path, 'w', encoding='utf-8') as handle:
            json.dump(meta, handle, ensure_ascii=False, indent=2)
        self._cached_bundle = bundle
        return meta

    def load(self):
        if self._cached_bundle is not None:
            return self._cached_bundle
        if not os.path.exists(self.model_path):
            return None
        bundle = torch.load(self.model_path, map_location='cpu')
        self._cached_bundle = bundle
        return bundle

    def load_meta(self):
        if not os.path.exists(self.meta_path):
            return None
        with open(self.meta_path, 'r', encoding='utf-8') as handle:
            return json.load(handle)

    def encode_snapshot(self, snapshot):
        bundle = self.load()
        if not bundle:
            return None
        nodes = snapshot.get('nodes', [])
        if not nodes:
            return None
        features = np.array([self._node_features(node.get('value', ''), node.get('type', 'url')) for node in nodes], dtype=np.float32)
        adj = self._adjacency_from_snapshot(snapshot, len(nodes))
        x = torch.tensor(features, dtype=torch.float32, device=self.device)
        adj_t = torch.tensor(adj, dtype=torch.float32, device=self.device)
        model = self._load_model_from_bundle(bundle)
        model.eval()
        with torch.no_grad():
            _, embeddings = model(x, adj_t)
        embeddings_np = embeddings.cpu().numpy()
        return {nodes[idx]['id']: embeddings_np[idx].tolist() for idx in range(len(nodes))}

    def score_url(self, url, context_urls=None):
        bundle = self.load()
        if not bundle:
            return {'score': 0.0, 'confidence': 0.0, 'risk_level': '正常', 'method': 'unavailable'}
        urls = [str(url or '').strip()] + [str(item).strip() for item in (context_urls or []) if str(item).strip()]
        urls = [item for idx, item in enumerate(urls) if item and item not in urls[:idx]]
        if not urls:
            return {'score': 0.0, 'confidence': 0.0, 'risk_level': '正常', 'method': bundle.get('method', 'topk')}
        features = np.array([self._url_features(item) for item in urls], dtype=np.float32)
        adj = self._build_adjacency(features, method=bundle.get('method', 'topk'), k=bundle.get('k', 12), threshold=bundle.get('threshold', 0.9935))
        x = torch.tensor(features, dtype=torch.float32, device=self.device)
        adj_t = torch.tensor(adj, dtype=torch.float32, device=self.device)
        model = self._load_model_from_bundle(bundle)
        model.eval()
        with torch.no_grad():
            logits, _ = model(x, adj_t)
            probs = torch.softmax(logits[0], dim=0).cpu().numpy()
        phishing_score = float(probs[-1]) if len(probs) > 1 else float(probs[0])
        calibrated_score = self._calibrate_score(urls[0], phishing_score, max(0, len(urls) - 1))
        confidence = float(np.max(probs)) * min(1.0, 0.48 + max(0, len(urls) - 1) * 0.12)
        return {
            'score': round(calibrated_score, 4),
            'raw_score': round(phishing_score, 4),
            'confidence': round(max(0.18, min(confidence, 0.92)), 4),
            'risk_level': self._risk_from_score(calibrated_score),
            'method': bundle.get('method', 'topk'),
        }

    def _load_model_from_bundle(self, bundle):
        model = _CompatGraphSAGE(bundle['input_dim'], bundle['num_classes'], hidden1=16, hidden2=bundle['hidden_dim']).to(self.device)
        model.load_state_dict(bundle['state_dict'])
        return model

    def _load_rows(self, limit):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                'SELECT url, risk_level FROM detection_history WHERE url IS NOT NULL AND risk_level IS NOT NULL ORDER BY id DESC LIMIT ?',
                (limit,),
            )
            return cursor.fetchall()

    def _prepare_training_dataset(self, rows):
        urls = []
        labels = []
        seen = set()
        for url, risk_level in rows:
            url = str(url or '').strip()
            if not url or url in seen:
                continue
            seen.add(url)
            urls.append(url)
            level = str(risk_level or '').strip()
            labels.append(1 if level in (', ') else 0)
        if len(urls) < 8 or len(set(labels)) < 2:
            return None
        features = np.array([self._url_features(url) for url in urls], dtype=np.float32)
        return features, np.array(labels, dtype=np.int64), urls

    def _split_masks(self, size, test_ratio=0.2):
        idx = np.arange(size)
        np.random.default_rng(42).shuffle(idx)
        test_size = max(1, int(size * test_ratio))
        test_idx = idx[:test_size]
        train_idx = idx[test_size:]
        train_mask = np.zeros(size, dtype=bool)
        test_mask = np.zeros(size, dtype=bool)
        train_mask[train_idx] = True
        test_mask[test_idx] = True
        return train_mask, test_mask

    def _build_adjacency(self, features, method='topk', k=12, threshold=0.9935):
        num_nodes = int(features.shape[0])
        if num_nodes == 0:
            return np.zeros((0, 0), dtype=np.float32)
        sim = 1 - cdist(features, features, metric='cosine')
        sim = np.nan_to_num(sim, nan=0.0, posinf=0.0, neginf=0.0)
        adj = np.eye(num_nodes, dtype=np.float32)
        method = str(method or 'topk').lower()
        if method == 'threshold':
            for i in range(num_nodes):
                for j in range(i + 1, num_nodes):
                    if sim[i, j] > float(threshold):
                        adj[i, j] = 1.0
                        adj[j, i] = 1.0
        else:
            top_k = max(1, min(int(k), max(1, num_nodes - 1)))
            for i in range(num_nodes):
                sorted_neighbors = np.argsort(sim[i])[::-1]
                for neighbor in sorted_neighbors[1: top_k + 1]:
                    adj[i, neighbor] = 1.0
                    adj[neighbor, i] = 1.0
        return adj

    def _adjacency_from_snapshot(self, snapshot, node_count):
        edges = snapshot.get('edges', [])
        nodes = snapshot.get('nodes', [])
        node_index = {node['id']: idx for idx, node in enumerate(nodes)}
        adj = np.eye(node_count, dtype=np.float32)
        for edge in edges:
            left = node_index.get(edge.get('source'))
            right = node_index.get(edge.get('target'))
            if left is None or right is None:
                continue
            adj[left, right] = 1.0
            adj[right, left] = 1.0
        return adj

    def _url_features(self, url):
        parsed = urlparse(url if '://' in url else f'http://{url}')
        host = (parsed.netloc or '').lower()
        path = parsed.path or ''
        query = parsed.query or ''
        try:
            parsed_port = parsed.port
        except ValueError:
            parsed_port = None
        whole = url.lower()
        suspicious_tokens = ('login', 'verify', 'secure', 'update', 'bank', 'account', 'signin', 'confirm', 'token', 'paypal', 'alipay')
        tld = host.split('.')[-1] if '.' in host else ''
        vec = [
            min(len(whole), 240) / 240.0,
            min(len(host), 120) / 120.0,
            min(len(path), 180) / 180.0,
            min(len(query), 180) / 180.0,
            sum(ch.isdigit() for ch in whole) / max(len(whole), 1),
            sum(not ch.isalnum() for ch in whole) / max(len(whole), 1),
            host.count('.'),
            whole.count('-') / 10.0,
            whole.count('@'),
            whole.count('%') / 10.0,
            1.0 if parsed.scheme == 'https' else 0.0,
            1.0 if parsed_port not in (None, 80, 443) else 0.0,
            1.0 if query else 0.0,
            1.0 if parsed.fragment else 0.0,
            sum(token in whole for token in suspicious_tokens) / len(suspicious_tokens),
            self._entropy(host),
            self._entropy(path),
            1.0 if host.startswith('www.') else 0.0,
            1.0 if any(ch.isdigit() for ch in host) else 0.0,
            1.0 if any(part in host for part in ('xn--', 'bit.ly', 'tinyurl', 't.co')) else 0.0,
            1.0 if tld in ('ru', 'cn', 'tk', 'ml', 'ga', 'cf') else 0.0,
            1.0 if tld in ('com', 'net', 'org') else 0.0,
        ]
        return np.array(vec, dtype=np.float32)

    def _node_features(self, value, node_type):
        return self._url_features(str(value or ''))

    def _calibrate_score(self, url, score, context_count):
        parsed = urlparse(str(url or ''))
        host = (parsed.netloc or '').lower()
        whole = str(url or '').lower()
        suspicious_markers = ('login', 'signin', 'verify', 'secure', 'account', 'token=', 'redirect=', '@', '%40')

        calibrated = float(score)
        if context_count == 0:
            calibrated *= 0.58
        elif context_count == 1:
            calibrated *= 0.72
        else:
            calibrated *= min(0.96, 0.58 + context_count * 0.08)

        if parsed.scheme == 'https':
            calibrated *= 0.93
        if host.count('.') <= 2 and not any(marker in whole for marker in suspicious_markers):
            calibrated *= 0.85
        if host.startswith('www.'):
            calibrated *= 0.95
        if any(marker in whole for marker in suspicious_markers):
            calibrated = min(1.0, calibrated + 0.1)
        return max(0.0, min(calibrated, 1.0))

    def _entropy(self, text):
        text = str(text or '')
        if not text:
            return 0.0
        probs = []
        for ch in set(text):
            p = text.count(ch) / len(text)
            probs.append(p)
        return float(-sum(p * np.log2(p) for p in probs) / max(np.log2(len(set(text)) or 1), 1.0))

    def _risk_from_score(self, score):
        if score >= 0.86:
            return ''
        if score >= 0.64:
            return ''
        if score >= 0.38:
            return ''
        return '正常'
