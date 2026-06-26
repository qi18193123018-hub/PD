# load_data.py
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
import joblib
import os


def load_url_phish_data(filepath='data/URL_Phish_dataset.csv'):
    """
    加载URL-Phish数据集
    包含22个特征 + 标签（0=良性，1=钓鱼）
    """
    # 检查文件是否存在
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"数据集文件未找到: {os.path.abspath(filepath)}")

    df = pd.read_csv(filepath, encoding='utf-8')
    print(f"数据集形状: {df.shape}")
    print(f"列名: {df.columns.tolist()}")

    # 检查是否有缺失值
    if df.isnull().sum().sum() > 0:
        print("发现缺失值，进行填充...")
        df = df.fillna(0)

    # 假设最后一列是标签，前面列是特征
    # 根据数据集描述，可能有列名为 'label'，否则按索引
    if 'label' in df.columns:
        X = df.drop(['label'], axis=1)
        y = df['label']
    else:
        # 假设最后一列是标签
        X = df.iloc[:, :-1]
        y = df.iloc[:, -1]

    # 确保所有特征都是数值型
    X = X.select_dtypes(include=[np.number])
    print(f"特征数量: {X.shape[1]}")

    # 划分数据集
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.3, random_state=42, stratify=y
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
    )

    # 标准化特征
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_val_scaled = scaler.transform(X_val)
    X_test_scaled = scaler.transform(X_test)

    # 保存标准化器
    os.makedirs('models', exist_ok=True)
    joblib.dump(scaler, 'models/scaler.pkl')

    print(f"训练集: {X_train.shape[0]} 样本")
    print(f"验证集: {X_val.shape[0]} 样本")
    print(f"测试集: {X_test.shape[0]} 样本")

    return (X_train_scaled, y_train), (X_val_scaled, y_val), (X_test_scaled, y_test), scaler