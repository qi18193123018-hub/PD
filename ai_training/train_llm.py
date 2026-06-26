# train_llm.py
import torch
from transformers import (
    AutoTokenizer, AutoModelForSequenceClassification,
    Trainer, TrainingArguments,
    DataCollatorWithPadding
)
from datasets import Dataset
import pandas as pd
import numpy as np
from sklearn.metrics import accuracy_score, precision_recall_fscore_support


def prepare_dataset_for_llm(csv_path='URL_Phish_dataset.csv'):
    """准备数据集用于LLM微调"""
    df = pd.read_csv(csv_path)

    # 使用URL字符串作为输入
    texts = df['url'].values
    labels = df['label'].values

    # 划分数据集
    from sklearn.model_selection import train_test_split
    train_texts, val_texts, train_labels, val_labels = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    return train_texts, val_texts, train_labels, val_labels


def compute_metrics(eval_pred):
    """计算评估指标"""
    predictions, labels = eval_pred
    predictions = np.argmax(predictions, axis=1)
    precision, recall, f1, _ = precision_recall_fscore_support(labels, predictions, average='binary')
    acc = accuracy_score(labels, predictions)
    return {
        'accuracy': acc,
        'f1': f1,
        'precision': precision,
        'recall': recall
    }


def train_small_lm():
    """
    微调小型语言模型（推荐：microsoft/phi-2, google/gemma-2b, Qwen/Qwen-1.8B）
    参考SLM研究成果[citation:8]
    """
    # 模型选择 - 使用轻量级模型
    model_name = "microsoft/phi-2"  # 2.7B参数，可在16GB内存运行

    # 加载tokenizer
    tokenizer = AutoTokenizer.from_pretrained(
        model_name,
        trust_remote_code=True,
        padding_side='right'
    )
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    # 加载模型
    model = AutoModelForSequenceClassification.from_pretrained(
        model_name,
        num_labels=2,
        trust_remote_code=True,
        torch_dtype=torch.float16 if torch.cuda.is_available() else torch.float32
    )

    # 准备数据
    train_texts, val_texts, train_labels, val_labels = prepare_dataset_for_llm()

    # 创建HuggingFace数据集
    train_dataset = Dataset.from_dict({
        'text': train_texts,
        'label': train_labels
    })
    val_dataset = Dataset.from_dict({
        'text': val_texts,
        'label': val_labels
    })

    # 分词函数
    def tokenize_function(examples):
        return tokenizer(
            examples['text'],
            truncation=True,
            padding='max_length',
            max_length=256
        )

    # 应用分词
    train_dataset = train_dataset.map(tokenize_function, batched=True)
    val_dataset = val_dataset.map(tokenize_function, batched=True)

    # 训练参数设置
    training_args = TrainingArguments(
        output_dir='./results',
        num_train_epochs=3,
        per_device_train_batch_size=8,
        per_device_eval_batch_size=8,
        warmup_steps=500,
        weight_decay=0.01,
        logging_dir='./logs',
        logging_steps=100,
        evaluation_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="accuracy",
        fp16=torch.cuda.is_available(),
        gradient_accumulation_steps=4,  # 减少显存占用
    )

    # 创建Trainer
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_dataset,
        eval_dataset=val_dataset,
        compute_metrics=compute_metrics,
        tokenizer=tokenizer,
        data_collator=DataCollatorWithPadding(tokenizer)
    )

    # 开始训练
    print("🚀 开始训练小型语言模型...")
    trainer.train()

    # 保存模型
    model.save_pretrained('models/slm_phishing_detector')
    tokenizer.save_pretrained('models/slm_phishing_detector')

    # 评估
    eval_results = trainer.evaluate()
    print(f"\n✅ 评估结果: {eval_results}")

    # 导出为GGUF格式（可选，用于替换原有GGUF模型）
    # 注：导出GGUF需要使用llama.cpp的转换工具
    print("如需导出GGUF格式，请使用llama.cpp的convert.py脚本")


def predict_with_slm(url):
    """使用微调的SLM进行预测"""
    from transformers import pipeline

    model_path = 'models/slm_phishing_detector'
    classifier = pipeline(
        "text-classification",
        model=model_path,
        tokenizer=model_path,
        device=0 if torch.cuda.is_available() else -1
    )

    result = classifier(url, truncation=True, max_length=256)[0]

    # 映射到风险等级
    prob = result['score'] if result['label'] == 'LABEL_1' else 1 - result['score']
    risk = "高" if prob > 0.7 else "中" if prob > 0.4 else "低" if prob > 0.1 else "正常"

    return {
        'risk': risk,
        'confidence': prob,
        'reasons': ['基于SLM的语义分析']
    }


if __name__ == "__main__":
    train_small_lm()