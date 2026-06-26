import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime

from training_sample_importer import ensure_training_sample_schema, training_sample_summary

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'phishing.db')
ACTIVE_MODEL_PATH = os.path.join(BASE_DIR, 'ai_training', 'models', 'active_models.json')
FEW_SHOT_MODEL_DIR = os.path.join(BASE_DIR, 'ai_training', 'models', 'few_shot')
GNN_MODEL_DIR = os.path.join(BASE_DIR, 'ai_training', 'models', 'gnn')
AI_TRAINING_DIR = os.path.join(BASE_DIR, 'ai_training')
AI_MODEL_PATH = os.path.join(AI_TRAINING_DIR, 'models', 'phishing_detector_ml_fused.pkl')
AI_SCALER_PATH = os.path.join(AI_TRAINING_DIR, 'models', 'scaler_fused.pkl')
DISTILBERT_MODEL_DIR = os.path.join(AI_TRAINING_DIR, 'models', 'distilbert_phishing')
RISK_LEVELS = ('', ', ')


class _UnavailableAdaptiveSystem:
    def __init__(self, reason):
        self.reason = str(reason or 'runtime unavailable')
        self.prototype_file = os.path.join(FEW_SHOT_MODEL_DIR, 'few_shot_prototypes.npz')
        self.meta_file = os.path.join(FEW_SHOT_MODEL_DIR, 'few_shot_meta.json')

    def analyze(self, url):
        return {
            'score': 0.0,
            'confidence': 0.0,
            'risk_level': '未知',
            'few_shot': {'available': False, 'reason': self.reason},
            'active_learning': {'queued': False, 'uncertainty': 0.0, 'diversity': 0.0},
            'online_learning': {'drift_alert': False, 'version_tag': 'unavailable'},
        }

    def record_feedback(self, url, risk_level, source='hybrid'):
        return False

    def train_and_save(self, limit=400):
        raise RuntimeError(self.reason)

    def load_meta(self):
        return {'available': False, 'reason': self.reason, 'loss_history': []}


class _UnavailableGNNTrainer:
    def __init__(self, reason):
        self.reason = str(reason or 'runtime unavailable')
        self.model_path = os.path.join(GNN_MODEL_DIR, 'xd_ang_graphsage.pt')
        self.meta_path = os.path.join(GNN_MODEL_DIR, 'xd_ang_graphsage_meta.json')

    def train(self, *args, **kwargs):
        raise RuntimeError(self.reason)

    def load_meta(self):
        return {'available': False, 'reason': self.reason, 'loss_history': []}

    def encode_snapshot(self, snapshot):
        return {}

    def score_url(self, url, context_urls=None):
        return {
            'score': 0.0,
            'confidence': 0.0,
            'risk_level': '未知',
            'method': 'unavailable',
            'reason': self.reason,
        }


class _UnavailableGraphAnalyzer:
    def __init__(self, reason):
        self.reason = str(reason or 'runtime unavailable')
        self.trainer = _UnavailableGNNTrainer(self.reason)

    def analyze(self, url):
        return {
            'score': 0.0,
            'confidence': 0.0,
            'risk_level': '未知',
            'graph': {
                'cluster_size': 0,
                'high_risk_neighbors': [],
                'nodes': [],
                'edges': [],
                'export_path': '-',
                'node_embeddings': {},
                'gnn_density_score': 0.0,
                'gnn_source': 'unavailable',
                'external_gnn': {'method': 'unavailable', 'reason': self.reason},
                'unavailable_reason': self.reason,
            },
        }


class ModelTrainingManager:
    def __init__(self):
        ensure_training_sample_schema()
        self._availability = {'adaptive': True, 'graph': True, 'gnn': True}
        self._reasons = {}
        self.adaptive = self._load_adaptive_system()
        self.gnn_trainer = self._load_gnn_trainer()
        self.graph = self._load_graph_analyzer()
        os.makedirs(os.path.dirname(ACTIVE_MODEL_PATH), exist_ok=True)
        os.makedirs(FEW_SHOT_MODEL_DIR, exist_ok=True)
        os.makedirs(GNN_MODEL_DIR, exist_ok=True)
        os.makedirs(os.path.dirname(AI_MODEL_PATH), exist_ok=True)

    def _load_adaptive_system(self):
        try:
            from adaptive_learning import FewShotAdaptiveSystem
            return FewShotAdaptiveSystem()
        except Exception as exc:
            self._availability['adaptive'] = False
            self._reasons['adaptive'] = str(exc)
            return _UnavailableAdaptiveSystem(exc)

    def _load_gnn_trainer(self):
        try:
            from gnn_trainer import LightweightGNNTrainer
            return LightweightGNNTrainer()
        except Exception as exc:
            self._availability['gnn'] = False
            self._reasons['gnn'] = str(exc)
            return _UnavailableGNNTrainer(exc)

    def _load_graph_analyzer(self):
        try:
            from relation_graph import GraphRelationAnalyzer
            return GraphRelationAnalyzer()
        except Exception as exc:
            self._availability['graph'] = False
            self._reasons['graph'] = str(exc)
            return _UnavailableGraphAnalyzer(exc)

    def availability_report(self):
        return {
            'available': all(self._availability.values()),
            'adaptive': bool(self._availability.get('adaptive')),
            'graph': bool(self._availability.get('graph')),
            'gnn': bool(self._availability.get('gnn')),
            'reasons': dict(self._reasons),
        }

    def component_available(self, component):
        return bool(self._availability.get(component, False))

    def component_reason(self, component):
        return str(self._reasons.get(component, '') or '')

    def _require_components(self, *components):
        missing = [name for name in components if not self.component_available(name)]
        if not missing:
            return
        details = []
        for name in missing:
            reason = self.component_reason(name) or 'runtime unavailable'
            details.append(f'{name}: {reason}')
        raise RuntimeError('; '.join(details))

    def bootstrap_few_shot(self, limit=180, imported_rows=None, scope_label=''):
        self._require_components('adaptive')
        inserted = 0
        imported_rows_data = []
        history_rows = []
        if imported_rows is not None:
            for item in imported_rows:
                url_text = str((item or {}).get('url') or '').strip()
                risk_text = str((item or {}).get('risk_level') or '').strip()
                if url_text and risk_text:
                    imported_rows_data.append((url_text, risk_text))
        else:
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    'SELECT url, risk_level FROM training_samples WHERE risk_level IS NOT NULL ORDER BY id DESC LIMIT ?',
                    (limit,),
                )
                imported_rows_data = cursor.fetchall()
                remaining = max(0, int(limit) - len(imported_rows_data))
                if remaining > 0:
                    cursor.execute(
                        'SELECT url, risk_level FROM detection_history WHERE risk_level IS NOT NULL ORDER BY id DESC LIMIT ?',
                        (remaining,),
                    )
                    history_rows = cursor.fetchall()
        seen = set()
        if imported_rows is not None and not imported_rows_data:
            raise ValueError('No usable Few-shot samples in the current filtered result.')
        for source_name, rows in (('training-import', imported_rows_data), ('bootstrap-trainer', history_rows)):
            for url, risk_level in rows:
                url_text = str(url or '').strip()
                risk_text = str(risk_level or '').strip()
                if not url_text or not risk_text:
                    continue
                dedupe_key = (url_text, risk_text)
                if dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                self.adaptive.record_feedback(url_text, risk_text, source=source_name)
                inserted += 1
        meta = self.adaptive.train_and_save(limit=max(200, limit))
        imported_count = training_sample_summary().get('total_rows', 0)
        scope_suffix = f' | scope={scope_label}' if scope_label else ''
        self._record_version(
            'few_shot_adaptive',
            f'bootstrap-{datetime.now().strftime("%Y%m%d-%H%M%S")}',
            f'bootstrap {inserted} samples (imported={imported_count}) -> {meta.get("file") if meta else "no-model"}{scope_suffix}',
        )
        return {'inserted': inserted, 'meta': meta}

    def bootstrap_graph_model(self, limit=120, method='topk', imported_urls=None, scope_label=''):
        self._require_components('graph', 'gnn')
        imported_url_rows = []
        history_urls = []
        if imported_urls is not None:
            imported_url_rows = list(imported_urls or [])
        else:
            with sqlite3.connect(DB_PATH) as conn:
                cursor = conn.cursor()
                cursor.execute(
                    'SELECT url FROM training_samples WHERE risk_level IN (?, ?, ?) OR result=? ORDER BY id DESC LIMIT ?',
                    (*RISK_LEVELS, '钓鱼', limit),
                )
                imported_url_rows = [row[0] for row in cursor.fetchall()]
                remaining = max(0, int(limit) - len(imported_url_rows))
                cursor.execute(
                    'SELECT url FROM detection_history WHERE risk_level IN (?, ?, ?) ORDER BY id DESC LIMIT ?',
                    (*RISK_LEVELS, remaining),
                )
                history_urls = [row[0] for row in cursor.fetchall()]
        if imported_urls is not None and not imported_url_rows:
            raise ValueError('当前筛选结果里没有可用于 GNN 的风险样本')
        urls = []
        seen_urls = set()
        for url in imported_url_rows + history_urls:
            url_text = str(url or '').strip()
            if not url_text or url_text in seen_urls:
                continue
            seen_urls.add(url_text)
            urls.append(url_text)
        created = 0
        for url in urls[:20]:
            self.graph.analyze(url)
            created += 1
        meta = self.gnn_trainer.train(limit=min(limit, 80), method=method)
        self._record_version(
            'graph_relation',
            f'graph-{datetime.now().strftime("%Y%m%d-%H%M%S")}',
            (
                f'generated {created} graph snapshots -> {meta.get("model_path") if meta else "no-model"} '
                f'| source={meta.get("source_repo", "-") if meta else "-"} '
                f'| method={meta.get("method", "-") if meta else "-"}'
                f'{f" | scope={scope_label}" if scope_label else ""}'
            ),
        )
        return {'created': created, 'meta': meta}

    def bootstrap_ai_model(self, trainer='merged', imported_dataset_path=None, scope_label=''):
        scripts = {
            'merged': 'train_merged.py',
            'ml': 'train_ml.py',
            'github': 'train_github_merged.py',
            'github_large': 'train_github_large_scale.py',
        }
        script_name = scripts.get(trainer, scripts['merged'])
        script_path = os.path.join(AI_TRAINING_DIR, script_name)
        if not os.path.exists(script_path):
            raise RuntimeError(f'AI 训练脚本不存在：{script_path}')
        env = dict(os.environ)
        if imported_dataset_path:
            env['TRAINING_IMPORTED_DATASET'] = str(imported_dataset_path)
        process = subprocess.run(
            [sys.executable, script_path],
            cwd=AI_TRAINING_DIR,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
            check=False,
            env=env,
        )
        stdout = (process.stdout or '').strip()
        stderr = (process.stderr or '').strip()
        if process.returncode != 0:
            tail = '\n'.join((stderr or stdout).splitlines()[-10:]).strip()
            raise RuntimeError(tail or 'AI 检测模型训练失')
        summary = self.ai_training_summary()
        self._record_version(
            'ai_detector',
            f'ai-{datetime.now().strftime("%Y%m%d-%H%M%S")}',
            (
                f'AI 模型训练完成 | script={script_name} | '
                f'model={summary.get("model_path") or "-"} | scaler={summary.get("scaler_path") or "-"}'
                f'{f" | scope={scope_label}" if scope_label else ""}'
            ),
        )
        return {
            'script': script_name,
            'model_path': summary.get('model_path'),
            'scaler_path': summary.get('scaler_path'),
            'distilbert_path': summary.get('distilbert_path'),
            'output_tail': '\n'.join(stdout.splitlines()[-12:]),
        }

    def model_artifacts(self):
        return [
            {'kind': 'ai_model', 'path': AI_MODEL_PATH, 'exists': os.path.exists(AI_MODEL_PATH)},
            {'kind': 'ai_scaler', 'path': AI_SCALER_PATH, 'exists': os.path.exists(AI_SCALER_PATH)},
            {'kind': 'distilbert_model', 'path': DISTILBERT_MODEL_DIR, 'exists': os.path.exists(DISTILBERT_MODEL_DIR)},
            {'kind': 'few_shot_model', 'path': self.adaptive.prototype_file, 'exists': os.path.exists(self.adaptive.prototype_file)},
            {'kind': 'few_shot_meta', 'path': self.adaptive.meta_file, 'exists': os.path.exists(self.adaptive.meta_file)},
            {'kind': 'gnn_model', 'path': self.gnn_trainer.model_path, 'exists': os.path.exists(self.gnn_trainer.model_path)},
            {'kind': 'gnn_meta', 'path': self.gnn_trainer.meta_path, 'exists': os.path.exists(self.gnn_trainer.meta_path)},
        ]

    def training_summaries(self):
        return {
            'ai': self.ai_training_summary(),
            'few_shot': self.adaptive.load_meta(),
            'gnn': self.gnn_trainer.load_meta(),
        }

    def active_models(self):
        payload = {'ai': AI_MODEL_PATH if os.path.exists(AI_MODEL_PATH) else None, 'few_shot': None, 'gnn': None}
        if not os.path.exists(ACTIVE_MODEL_PATH):
            return payload
        try:
            with open(ACTIVE_MODEL_PATH, 'r', encoding='utf-8') as handle:
                stored = json.load(handle)
            payload.update(stored)
        except (json.JSONDecodeError, ValueError):
            pass
        return payload

    def ai_training_summary(self):
        def _mtime(path):
            if not path or not os.path.exists(path):
                return ''
            return datetime.fromtimestamp(os.path.getmtime(path)).strftime('%Y-%m-%d %H:%M:%S')

        return {
            'model_path': AI_MODEL_PATH if os.path.exists(AI_MODEL_PATH) else '',
            'scaler_path': AI_SCALER_PATH if os.path.exists(AI_SCALER_PATH) else '',
            'distilbert_path': DISTILBERT_MODEL_DIR if os.path.exists(DISTILBERT_MODEL_DIR) else '',
            'updated_at': _mtime(AI_MODEL_PATH) or _mtime(AI_SCALER_PATH) or _mtime(DISTILBERT_MODEL_DIR),
            'available': os.path.exists(AI_MODEL_PATH) and os.path.exists(AI_SCALER_PATH),
        }

    def activate_model(self, model_type, artifact_path):
        if model_type not in ('few_shot', 'gnn'):
            raise ValueError('不支持的模型类型')
        if model_type == 'few_shot':
            self._require_components('adaptive')
        else:
            self._require_components('graph', 'gnn')
        if not artifact_path or not os.path.exists(artifact_path):
            raise ValueError('模型文件不存在，无法激')
        payload = self.active_models()
        payload[model_type] = artifact_path
        with open(ACTIVE_MODEL_PATH, 'w', encoding='utf-8') as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
        self._record_version(
            f'{model_type}_runtime',
            f'activate-{datetime.now().strftime("%Y%m%d-%H%M%S")}',
            f'active model -> {artifact_path}',
        )
        return payload

    def list_versions(self, limit=100):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                'SELECT module_name, version_tag, note, created_at FROM model_versions ORDER BY id DESC LIMIT ?',
                (limit,),
            )
            return cursor.fetchall()

    def list_queue(self, status='pending', limit=200):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                'SELECT id, url, uncertainty, diversity, status, created_at FROM labeling_queue WHERE status=? ORDER BY uncertainty DESC, id DESC LIMIT ?',
                (status, limit),
            )
            return cursor.fetchall()

    def mark_queue_done(self, queue_id):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('UPDATE labeling_queue SET status=? WHERE id=?', ('done', queue_id))
            conn.commit()

    def _record_version(self, module_name, version_tag, note):
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute(
                'INSERT INTO model_versions (module_name, version_tag, note) VALUES (?, ?, ?)',
                (module_name, version_tag, note),
            )
            conn.commit()
