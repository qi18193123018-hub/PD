# train_distilbert.py
import pandas as pd
import numpy as np
import os
os.environ['HF_ENDPOINT'] = 'https://hf-mirror.com'  # 使用镜像
from sklearn.model_selection import train_test_split
from transformers import DistilBertTokenizer, DistilBertForSequenceClassification, Trainer, TrainingArguments
from transformers import EarlyStoppingCallback
import torch
from torch.utils.data import Dataset

class URLDataset(Dataset):
    def __init__(self, urls, labels, tokenizer, max_len=128):
        self.urls = urls
        self.labels = labels
        self.tokenizer = tokenizer
        self.max_len = max_len

    def __len__(self):
        return len(self.urls)

    def __getitem__(self, idx):
        url = str(self.urls[idx])
        label = self.labels[idx]
        encoding = self.tokenizer(url, truncation=True, padding='max_length', max_length=self.max_len,
                                  return_tensors='pt')
        return {
            'input_ids': encoding['input_ids'].flatten(),
            'attention_mask': encoding['attention_mask'].flatten(),
            'labels': torch.tensor(label, dtype=torch.long)
        }


def load_and_combine_data():
    # 加载 URL-Phish
    df1 = pd.read_csv('data/URL_Phish_dataset.csv')
    # 加载 LegitPhish
    df2 = pd.read_csv('data/LegitPhish.csv')

    # 统一列名
    df1 = df1[['url', 'label']]
    df2 = df2[['URL', 'ClassLabel']]
    df2.columns = ['url', 'label']

    df = pd.concat([df1, df2], ignore_index=True)
    df = df.dropna(subset=['url', 'label'])
    print(f"总样本数: {len(df)}")

    # 转换为 Python 列表，确保类型正确
    urls = df['url'].tolist()
    labels = df['label'].astype(int).tolist()
    return urls, labels


def main():
    urls, labels = load_and_combine_data()

    # 划分训练/验证集
    train_urls, val_urls, train_labels, val_labels = train_test_split(
        urls, labels, test_size=0.2, random_state=42, stratify=labels
    )
    print(f"训练集: {len(train_urls)} 条, 验证集: {len(val_urls)} 条")

    tokenizer = DistilBertTokenizer.from_pretrained('distilbert-base-uncased')

    train_dataset = URLDataset(train_urls, train_labels, tokenizer)
    val_dataset = URLDataset(val_urls, val_labels, tokenizer)

    model = DistilBertForSequenceClassification.from_pretrained('distilbert-base-uncased', num_labels=2)

    training_args = TrainingArguments(
        output_dir='./results_distilbert',
        num_train_epochs=3,
        per_device_train_batch_size=16,  # 根据显存调整
        per_device_eval_batch_size=16,
        warmup_steps=500,
        weight_decay=0.01,
        logging_dir='./logs',
        logging_steps=100,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="accuracy",
        fp16=True,  # 如果 GPU 支持
        dataloader_num_workers=4,  # 并行加载数据
    )

    from sklearn.metrics import accuracy_score, precision_recall_fscore_support
    def compute_metrics(eval_pred):
        logits, labels = eval_pred
        predictions = np.argmax(logits, axis=-1)
        precision, recall, f1, _ = precision_recall_fscore_support(labels, predictions, average='binary')
        acc = accuracy_score(labels, predictions)
        return {'accuracy': acc, 'f1': f1, 'precision': precision, 'recall': recall}

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_dataset,
        eval_dataset=val_dataset,
        compute_metrics=compute_metrics,
        callbacks=[EarlyStoppingCallback(early_stopping_patience=2)]
    )

    trainer.train()

    # 保存模型
    model.save_pretrained('models/distilbert_phishing')
    tokenizer.save_pretrained('models/distilbert_phishing')
    print("✅ DistilBERT模型训练完成，已保存至 models/distilbert_phishing")


if __name__ == "__main__":
    main()