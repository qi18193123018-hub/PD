# train_merged.py
# 融合 URL-Phish 和 LegitPhish 数据集的 ML 训练脚本（修复 NaN 问题）

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib
import os
import sys

sys.path.append(os.path.dirname(__file__))  # 确保能导入 feature_extractor
from feature_extractor import extract_url_features  # 您已有的特征提取器

IMPORTED_DATASET = os.environ.get('TRAINING_IMPORTED_DATASET') or 'data/imported_training_samples.csv'


def load_and_extract(filepath, url_col='url', label_col='label'):
    """
    加载 CSV 文件，提取 URL 特征，返回特征矩阵和标签
    自动清理标签中的 NaN 值
    """
    print(f"加载文件: {filepath}")
    df = pd.read_csv(filepath)

    # 检查标签列是否存在 NaN
    nan_count = df[label_col].isna().sum()
    if nan_count > 0:
        print(f"  标签列 '{label_col}' 中存在 {nan_count} 个 NaN，已自动删除")
        df = df.dropna(subset=[label_col])

    urls = df[url_col].tolist()
    labels = df[label_col].tolist()

    print(f"  有效样本数: {len(urls)}")
    print(f"  正在提取特征...")
    features = []
    for i, url in enumerate(urls):
        if i % 10000 == 0 and i > 0:
            print(f"    已处理 {i} 条")
        features.append(extract_url_features(url))
    X = np.array(features)
    y = np.array(labels).astype(int)  # 确保标签为整数
    print(f"  特征矩阵形状: {X.shape}")
    return X, y


def load_optional_imported():
    if not os.path.exists(IMPORTED_DATASET):
        return None, None, 0
    X_imp, y_imp = load_and_extract(IMPORTED_DATASET, url_col='url', label_col='label')
    if len(y_imp) == 0:
        return None, None, 0
    return X_imp, y_imp, len(y_imp)


def main():
    print("=" * 60)
    print("ML 模型融合训练 (URL-Phish + LegitPhish)")
    print("=" * 60)

    # 1. 加载 URL-Phish 数据集
    urlphish_path = 'data/URL_Phish_dataset.csv'
    if not os.path.exists(urlphish_path):
        print(f"错误: 找不到 {urlphish_path}")
        return
    X1, y1 = load_and_extract(urlphish_path, url_col='url', label_col='label')

    # 2. 加载 LegitPhish 数据集
    legit_path = 'data/LegitPhish.csv'
    if not os.path.exists(legit_path):
        print(f"错误: 找不到 {legit_path}")
        return
    X2, y2 = load_and_extract(legit_path, url_col='URL', label_col='ClassLabel')

    # 3. 合并数据
    parts_x = [X1, X2]
    parts_y = [y1, y2]
    imported_count = 0
    X_imported, y_imported, imported_count = load_optional_imported()
    if imported_count:
        print(f"加载导入样本: {IMPORTED_DATASET}")
        print(f"  导入样本数: {imported_count}")
        parts_x.append(X_imported)
        parts_y.append(y_imported)
    X_combined = np.vstack(parts_x)
    y_combined = np.concatenate(parts_y)
    print(f"合并后总样本数: {len(y_combined)}")
    print(f"合并后特征维度: {X_combined.shape[1]}")

    # 4. 划分数据集 (训练:验证:测试 = 64%:16%:20%)
    X_train, X_test, y_train, y_test = train_test_split(
        X_combined, y_combined, test_size=0.2, random_state=42, stratify=y_combined
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train, y_train, test_size=0.2, random_state=42, stratify=y_train
    )
    print(f"训练集: {X_train.shape[0]} 样本")
    print(f"验证集: {X_val.shape[0]} 样本")
    print(f"测试集: {X_test.shape[0]} 样本")

    # 5. 标准化
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)

    # 6. 定义模型
    models = {
        'RandomForest': RandomForestClassifier(
            n_estimators=100, max_depth=20, random_state=42, n_jobs=-1
        ),
        'GradientBoosting': GradientBoostingClassifier(
            n_estimators=100, max_depth=10, random_state=42
        ),
        'LogisticRegression': LogisticRegression(max_iter=1000, random_state=42)
    }

    best_model = None
    best_score = 0
    best_name = ""

    # 7. 训练与评估
    for name, model in models.items():
        print(f"\n🔍 训练模型: {name}")
        model.fit(X_train_scaled, y_train)

        # 验证集
        val_pred = model.predict(X_val_scaled)
        val_acc = accuracy_score(y_val, val_pred)
        print(f"验证集准确率: {val_acc:.4f}")

        if val_acc > best_score:
            best_score = val_acc
            best_model = model
            best_name = name

        # 测试集
        test_pred = model.predict(X_test_scaled)
        test_acc = accuracy_score(y_test, test_pred)
        print(f"测试集准确率: {test_acc:.4f}")
        print(classification_report(y_test, test_pred, target_names=['良性', '钓鱼']))

    print(f"\n✅ 最佳模型: {best_name}，验证集准确率: {best_score:.4f}")

    # 8. 保存模型和标准化器
    os.makedirs('models', exist_ok=True)
    joblib.dump(best_model, 'models/phishing_detector_ml_fused.pkl')
    joblib.dump(scaler, 'models/scaler_fused.pkl')
    print("模型已保存到 models/phishing_detector_ml_fused.pkl")
    print("标准化器已保存到 models/scaler_fused.pkl")

    # 9. 可选：特征重要性
    if hasattr(best_model, 'feature_importances_'):
        import matplotlib.pyplot as plt
        importances = best_model.feature_importances_
        indices = np.argsort(importances)[::-1][:10]
        plt.figure(figsize=(10, 6))
        plt.title('Top 10 Feature Importances (Fused Model)')
        plt.bar(range(10), importances[indices])
        plt.xticks(range(10), [f'F{i}' for i in indices])
        plt.savefig('models/feature_importance_fused.png')
        print("特征重要性图已保存至 models/feature_importance_fused.png")

    print("\n训练完成！")


if __name__ == "__main__":
    main()
