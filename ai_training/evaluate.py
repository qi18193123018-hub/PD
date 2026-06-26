# evaluate.py
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, roc_auc_score, roc_curve
import matplotlib.pyplot as plt
from load_data import load_url_phish_data
from feature_extractor import extract_url_features


def evaluate_models():
    """评估所有训练好的模型"""

    # 加载测试数据
    (_, _), (_, _), (X_test, y_test), scaler = load_url_phish_data()

    # 加载模型
    models = {}
    try:
        models['ml'] = joblib.load('models/phishing_detector_ml.pkl')
        print("✅ 加载传统ML模型成功")
    except (FileNotFoundError, OSError, ImportError):
        print("⚠️ 未找到传统ML模型")

    try:
        from transformers import pipeline
        models['slm'] = pipeline(
            "text-classification",
            model='models/slm_phishing_detector',
            device=-1
        )
        print("✅ 加载SLM模型成功")
    except (ImportError, OSError, RuntimeError):
        print("⚠️ 未找到SLM模型")

    # 评估传统ML模型
    if 'ml' in models:
        y_pred = models['ml'].predict(X_test)
        y_prob = models['ml'].predict_proba(X_test)[:, 1]

        print("\n📊 传统ML模型评估结果:")
        print(classification_report(y_test, y_pred, target_names=['良性', '钓鱼']))

        # ROC曲线
        fpr, tpr, _ = roc_curve(y_test, y_prob)
        auc = roc_auc_score(y_test, y_prob)

        plt.figure()
        plt.plot(fpr, tpr, label=f'ML Model (AUC = {auc:.3f})')
        plt.plot([0, 1], [0, 1], 'k--')
        plt.xlabel('假阳性率')
        plt.ylabel('真阳性率')
        plt.title('ROC曲线')
        plt.legend()
        plt.savefig('models/roc_curve.png')


def predict_single_url(url, model_type='ml'):
    """对单个URL进行预测"""

    if model_type == 'ml':
        # 传统ML模型
        model = joblib.load('models/phishing_detector_ml.pkl')
        scaler = joblib.load('models/scaler.pkl')

        # 提取特征
        features = extract_url_features(url)
        features_scaled = scaler.transform([features])

        # 预测
        prob = model.predict_proba(features_scaled)[0]
        pred = model.predict(features_scaled)[0]

        risk = "高" if prob[1] > 0.7 else "中" if prob[1] > 0.4 else "低" if prob[1] > 0.1 else "正常"

        return {
            'is_phishing': bool(pred),
            'probability': float(prob[1]),
            'risk_level': risk,
            'details': f"ML模型预测，钓鱼概率 {prob[1]:.2%}"
        }

    elif model_type == 'slm':
        # SLM模型
        from transformers import pipeline
        classifier = pipeline(
            "text-classification",
            model='models/slm_phishing_detector',
            device=-1
        )
        result = classifier(url, truncation=True, max_length=256)[0]

        prob = result['score'] if result['label'] == 'LABEL_1' else 1 - result['score']
        risk = "高" if prob > 0.7 else "中" if prob > 0.4 else "低" if prob > 0.1 else "正常"

        return {
            'is_phishing': result['label'] == 'LABEL_1',
            'probability': prob,
            'risk_level': risk,
            'details': f"SLM语义分析，置信度 {prob:.2%}"
        }


if __name__ == "__main__":
    # 测试单个URL
    test_urls = [
        "https://google.com",
        "https://secure-login.bank-verify.com/login.php"
    ]

    for url in test_urls:
        print(f"\n🔍 检测: {url}")
        result = predict_single_url(url, 'ml')
        print(f"风险等级: {result['risk_level']}")
        print(f"钓鱼概率: {result['probability']:.2%}")
        print(f"详情: {result['details']}")