# train_ml.py
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from load_data import load_url_phish_data


def train_and_evaluate():
    # 加载数据
    (X_train, y_train), (X_val, y_val), (X_test, y_test), scaler = load_url_phish_data()

    # 定义要尝试的模型
    models = {
        'RandomForest': RandomForestClassifier(
            n_estimators=100,
            max_depth=20,
            min_samples_split=5,
            random_state=42,
            n_jobs=-1
        ),
        'GradientBoosting': GradientBoostingClassifier(
            n_estimators=100,
            max_depth=10,
            learning_rate=0.1,
            random_state=42
        ),
        'LogisticRegression': LogisticRegression(
            max_iter=1000,
            random_state=42
        ),
        'SVM': SVC(
            kernel='rbf',
            probability=True,
            random_state=42
        )
    }

    results = {}
    best_model = None
    best_score = 0

    for name, model in models.items():
        print(f"\n🚀 训练模型: {name}")

        # 训练
        model.fit(X_train, y_train)

        # 验证集评估
        y_val_pred = model.predict(X_val)
        val_acc = accuracy_score(y_val, y_val_pred)

        print(f"验证集准确率: {val_acc:.4f}")

        # 保存最佳模型
        if val_acc > best_score:
            best_score = val_acc
            best_model = model
            best_name = name

        # 测试集评估
        y_test_pred = model.predict(X_test)
        results[name] = {
            'accuracy': accuracy_score(y_test, y_test_pred),
            'precision': precision_score(y_test, y_test_pred),
            'recall': recall_score(y_test, y_test_pred),
            'f1': f1_score(y_test, y_test_pred)
        }

        # 打印结果
        print(f"测试集 - 准确率: {results[name]['accuracy']:.4f}, "
              f"精确率: {results[name]['precision']:.4f}, "
              f"召回率: {results[name]['recall']:.4f}, "
              f"F1: {results[name]['f1']:.4f}")

    # 保存最佳模型
    print(f"\n✅ 最佳模型: {best_name}，验证集准确率: {best_score:.4f}")
    joblib.dump(best_model, 'models/phishing_detector_ml.pkl')

    # 绘制混淆矩阵
    y_test_pred_best = best_model.predict(X_test)
    cm = confusion_matrix(y_test, y_test_pred_best)
    plt.figure(figsize=(8, 6))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
    plt.title(f'混淆矩阵 - {best_name}')
    plt.xlabel('预测')
    plt.ylabel('真实')
    plt.savefig('models/confusion_matrix.png')

    # 特征重要性分析（针对树模型）
    if hasattr(best_model, 'feature_importances_'):
        importances = best_model.feature_importances_
        indices = np.argsort(importances)[::-1][:10]

        plt.figure(figsize=(10, 6))
        plt.title('特征重要性 Top 10')
        plt.bar(range(10), importances[indices])
        plt.xticks(range(10), [f'特征 {i}' for i in indices])
        plt.savefig('models/feature_importance.png')

    return best_model, results


def predict_with_ml(url_features):
    """使用训练好的模型进行预测"""
    model = joblib.load('models/phishing_detector_ml.pkl')
    scaler = joblib.load('models/scaler.pkl')

    # 假设url_features是已经提取好的特征向量
    features_scaled = scaler.transform([url_features])
    prob = model.predict_proba(features_scaled)[0]

    # 返回风险等级和置信度
    risk = "高" if prob[1] > 0.7 else "中" if prob[1] > 0.4 else "低" if prob[1] > 0.1 else "正常"
    return {
        'risk': risk,
        'confidence': prob[1],
        'probability': prob[1]
    }


if __name__ == "__main__":
    best_model, results = train_and_evaluate()

    # 汇总结果
    results_df = pd.DataFrame(results).T
    print("\n📊 模型对比结果:")
    print(results_df)
    results_df.to_csv('models/model_comparison.csv')