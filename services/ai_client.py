# ai_client.py - 增强版（附带关键特征）

"""
AI检测客户端模块。

本模块实现基于机器学习的钓鱼链接检测功能，包括：
- URL特征提取（22个特征维度）
- ML模型加载和预测
- 降级规则处理

使用XGBoost融合模型进行检测。
"""

import joblib
import logging
import numpy as np
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AI_TRAINING_DIR = os.path.join(BASE_DIR, 'ai_training')
if AI_TRAINING_DIR not in sys.path:
    sys.path.insert(0, AI_TRAINING_DIR)
from feature_extractor import extract_url_features

logger = logging.getLogger(__name__)

# 特征中文名称映射（22个特征）
FEATURE_NAMES = [
    "URL长度", "域名长度", "是否为IP", "TLD长度", "子域名数量",
    "字母数量", "数字数量", "特殊字符数量", "等号数量", "问号数量",
    "&符号数量", "点号数量", "短横线数量", "下划线数量", "字母比例",
    "数字比例", "特殊字符比例", "是否HTTPS", "斜杠数量", "熵值",
    "路径长度", "查询字符串长度"
]


class AIClient:
    def __init__(self):
        self.ml_model = None
        self.scaler = None
        self._load_ml_model()

    def _load_ml_model(self):
        # 指向新训练的融合模型
        model_path = os.path.join(AI_TRAINING_DIR, 'models', 'phishing_detector_ml_fused.pkl')
        scaler_path = os.path.join(AI_TRAINING_DIR, 'models', 'scaler_fused.pkl')

        if os.path.exists(model_path) and os.path.exists(scaler_path):
            try:
                self.ml_model = joblib.load(model_path)
                self.scaler = joblib.load(scaler_path)
                logger.info("Loaded fused ML model")
            except Exception as e:
                logger.warning("Failed to load ML model: %s", e)
        else:
            logger.warning("Fused ML model files are missing; falling back to rule mode")

    def analyze(self, url):
        if self.ml_model and self.scaler:
            try:
                features = extract_url_features(url)
                if len(features) != 22:
                    logger.warning("Invalid feature count: %s, expected 22", len(features))
                    return self._fallback(url)

                features_scaled = self.scaler.transform([features])
                prob = self.ml_model.predict_proba(features_scaled)[0]
                prob_phishing = prob[1]

                if prob_phishing > 0.7:
                    risk = "高"
                elif prob_phishing > 0.4:
                    risk = "中"
                elif prob_phishing > 0.1:
                    risk = "低"
                else:
                    risk = "正常"

                # 提取几个关键特征的值，用于增强理由
                key_indices = [0, 1, 6, 8, 9, 18, 19]  # URL长度, 域名长度, 数字数量, 等号数量, 问号数量, 斜杠数量, 熵值
                key_info = []
                for idx in key_indices:
                    name = FEATURE_NAMES[idx]
                    value = features[idx]
                    if idx == 6:  # 数字数量
                        key_info.append(f"{name}: {int(value)}")
                    elif idx == 19:  # 熵值
                        key_info.append(f"{name}: {value:.2f}")
                    else:
                        key_info.append(f"{name}: {int(value)}")

                reasons = [
                    f"融合ML模型预测，钓鱼概率 {prob_phishing:.2%}",
                    f"关键特征：{'；'.join(key_info)}"
                ]

                return {
                    'risk': risk,
                    'confidence': prob_phishing,
                    'reasons': reasons,
                    'suggestion': "请结合其他检测结果综合判断"
                }
            except Exception as e:
                logger.warning("ML prediction failed: %s", e)

        return self._fallback(url)

    def _fallback(self, url):
        """降级规则"""
        url_lower = url.lower()
        risk = "正常"
        confidence = 0.3
        reasons = []

        if any(kw in url_lower for kw in ['login', 'signin', 'verify', 'secure', 'account']):
            risk = "中"
            confidence = 0.5
            reasons.append("包含敏感词")
        if any(kw in url_lower for kw in ['bank', 'paypal', 'apple']):
            risk = "高"
            confidence = 0.7
            reasons.append("涉及金融品牌")
        if not reasons:
            reasons = ["降级模式：无显著规则匹配"]

        return {
            'risk': risk,
            'confidence': confidence,
            'reasons': reasons,
            'suggestion': "降级模式，规则匹配"
        }
