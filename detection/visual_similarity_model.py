"""
品牌页面视觉相似度检测模型 - 基于轻量孪生网络(Siamese Network)。

架构设计：
- Backbone: MobileNetV3-Small (ImageNet预训练，仅2.5M参数)
- 输入: 224x224 RGB截图
- 输出: 128维嵌入向量 + 余弦相似度
- 损失: Contrastive Loss + Triplet Loss 混合
- 推理: ONNX Runtime 加速（~5ms/张 CPU）

训练数据：
- 正样本对: 同一品牌截图 + 数据增强变体
- 负样本对: 不同品牌截图
- 困难负样本: 视觉相似但不同品牌的截图
"""

import os
import sys
import json
import time
import logging

import numpy as np

logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_DIR = os.path.join(BASE_DIR, 'ai_training', 'models', 'visual')
os.makedirs(MODEL_DIR, exist_ok=True)

EMBEDDING_DIM = 128
IMG_SIZE = 224


class BrandVisualModel:
    """
    品牌页面视觉相似度模型。
    
    支持3种推理模式：
    1. PyTorch原生模式 (精度最高)
    2. ONNX模式 (速度快，推荐生产使用)
    3. 缓存模式 (最快，预计算所有品牌嵌入)
    """

    def __init__(self, device='cpu', mode='auto'):
        self.device = device
        self.model = None
        self.ort_session = None
        self.brand_embeddings = {}
        self.brand_names = []
        self._mode = mode
        self._embedding_cache = {}
        self._transform = None

    @property
    def mode(self):
        return self._mode

    def load(self, model_path=None):
        """加载模型（自动选择最佳可用格式：ONNX > PyTorch > Cache-only）"""
        if model_path is None:
            onnx_path = os.path.join(MODEL_DIR, 'brand_visual_sim.onnx')
            pth_path = os.path.join(MODEL_DIR, 'brand_visual_sim.pth')
            cache_path = os.path.join(MODEL_DIR, 'embeddings_cache.npz')

            if os.path.exists(cache_path):
                self._load_cache(cache_path)
                logger.info(f'Visual model: loaded {len(self.brand_names)} brand embeddings from cache')

            if os.path.exists(onnx_path):
                if self._load_onnx(onnx_path):
                    return True
            elif os.path.exists(pth_path):
                if self._load_pytorch(pth_path):
                    return True
            
            if self.brand_embeddings:
                self._mode = 'cache'
                logger.warning('Visual model: using cache-only mode (no ONNX/PyTorch model for real-time inference)')
                return True
            else:
                logger.warning('No trained visual model found, using SSIM fallback')
                return False

    def _load_pytorch(self, path):
        import torch
        from torchvision import transforms

        try:
            from ai_training.model_arch import SiameseMobileNetV3
            state = torch.load(path, map_location=self.device, weights_only=True)
            self.model = SiameseMobileNetV3(embedding_dim=EMBEDDING_DIM)
            self.model.load_state_dict(state['model_state_dict'])
            self.model.to(self.device)
            self.model.eval()
            self.brand_names = state.get('brand_names', [])
            self._setup_transform()
            self._mode = 'pytorch'
            logger.info(f'Visual model: loaded PyTorch model from {path}')
            return True
        except Exception as e:
            logger.error(f'Failed to load PyTorch model: {e}')
            return False

    def _load_onnx(self, path):
        try:
            import onnxruntime as ort
            sess_options = ort.SessionOptions()
            sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            sess_options.intra_op_num_threads = 2
            self.ort_session = ort.InferenceSession(path, sess_options, providers=['CPUExecutionProvider'])

            meta = self.ort_session.get_modelmeta().custom_metadata_map or {}
            brands_json = meta.get('brand_names', '[]')
            self.brand_names = json.loads(brands_json)
            self._setup_transform()
            self._mode = 'onnx'
            logger.info(f'Visual model: loaded ONNX model from {path}, {len(self.brand_names)} brands')
            return True
        except Exception as e:
            logger.error(f'Failed to load ONNX model: {e}')
            return False

    def _load_cache(self, path):
        data = np.load(path, allow_pickle=True)
        self.brand_embeddings = dict(data['embeddings'].item()) if 'embeddings' in data else {}
        self.brand_names = list(data['names']) if 'names' in data else list(self.brand_embeddings.keys())

    def _setup_transform(self):
        from torchvision import transforms
        self._transform = transforms.Compose([
            transforms.Resize((IMG_SIZE, IMG_SIZE)),
            transforms.ToTensor(),
            transforms.Normalize(mean=[0.485, 0.456, 0.406], std=[0.229, 0.224, 0.225]),
        ])

    def _preprocess_image(self, image_or_path):
        """预处理输入图像为张量"""
        from PIL import Image
        if isinstance(image_or_path, str):
            img = Image.open(image_or_path).convert('RGB')
        elif hasattr(image_or_path, 'convert'):
            img = image_or_path.convert('RGB')
        else:
            raise ValueError(f'Unsupported input type: {type(image_or_path)}')
        if self._transform:
            return self._transform(img).unsqueeze(0)
        import torch
        from torchvision import transforms
        t = transforms.Compose([
            transforms.Resize((IMG_SIZE, IMG_SIZE)),
            transforms.ToTensor(),
            transforms.Normalize([0.485, 0.456, 0.406], [0.229, 0.224, 0.225]),
        ])
        return t(img).unsqueeze(0)

    def extract_embedding(self, image_or_path):
        """提取单张图像的128维嵌入向量"""
        import numpy as np
        tensor = self._preprocess_image(image_or_path)

        if self._mode == 'cache':
            return None

        if self._mode == 'onnx':
            inp = {'input': tensor.numpy().astype(np.float32)}
            out = self.ort_session.run(None, inp)[0]
            embedding = out[0].astype(np.float32)
            norm = np.linalg.norm(embedding)
            if norm > 0:
                embedding = embedding / norm
            return embedding

        if self._mode == 'pytorch':
            import torch
            with torch.no_grad():
                tensor = tensor.to(self.device)
                emb = self.model(tensor)
                if isinstance(emb, tuple):
                    emb = emb[0]
                emb = emb.cpu().numpy()[0]
            norm = np.linalg.norm(emb)
            if norm > 0:
                emb = emb / norm
            return emb

        return None

    def compare(self, target_image_or_path, top_k=5, threshold=0.35):
        """
        将目标图像与所有品牌模板比较，返回最相似的top_k个结果。
        
        返回:
            list of dict: [{'brand': str, 'name': str, 'score': float, 'is_phishing': bool}, ...]
        """
        target_emb = self.extract_embedding(target_image_or_path)
        if target_emb is None and self._mode != 'cache':
            return []

        results = []
        for brand, ref_emb in self.brand_embeddings.items():
            score = float(np.dot(target_emb, ref_emb))
            if score >= threshold:
                results.append({
                    'brand': brand,
                    'score': round(score, 4),
                    'is_phishing': score < 0.75,
                })

        results.sort(key=lambda x: x['score'], reverse=True)
        return results[:top_k]

    def compute_similarity(self, img_a, img_b):
        """计算两张图片的相似度分数(0~1)"""
        emb_a = self.extract_embedding(img_a)
        emb_b = self.extract_embedding(img_b)
        if emb_a is None or emb_b is None:
            return 0.0
        return max(0.0, min(1.0, float(np.dot(emb_a, emb_b))))

    def precompute_brand_embeddings(self, brand_library):
        """预计算所有品牌截图的嵌入向量并缓存"""
        import json
        manifest_path = os.path.join(BASE_DIR, 'brand_templates.json')
        with open(manifest_path, 'r', encoding='utf-8-sig') as f:
            brands = json.load(f)

        screenshot_dir = os.path.join(BASE_DIR, 'cache', 'brand_templates')
        count = 0
        for item in brands:
            brand = item['brand']
            shot_path = os.path.join(screenshot_dir, f'{brand}.png')
            if not os.path.exists(shot_path):
                continue
            try:
                emb = self.extract_embedding(shot_path)
                if emb is not None:
                    self.brand_embeddings[brand] = emb
                    self.brand_names.append(brand)
                    count += 1
            except Exception as e:
                logger.debug(f'Failed to embed {brand}: {e}')

        cache_path = os.path.join(MODEL_DIR, 'embeddings_cache.npz')
        np.savez(cache_path,
                 embeddings=np.array({k: v for k, v in self.brand_embeddings.items()}),
                 names=np.array(self.brand_names))
        logger.info(f'Precomputed {count} brand embeddings -> {cache_path}')

    def is_available(self):
        return self._mode in ('pytorch', 'onnx', 'cache')


def get_visual_model():
    """获取全局单例视觉模型实例"""
    global _visual_model_instance
    if '_visual_model_instance' not in globals():
        _visual_model_instance = BrandVisualModel()
        _visual_model_instance.load()
    return _visual_model_instance
