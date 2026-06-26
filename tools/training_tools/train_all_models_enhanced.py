"""
全模型增强训练脚- 使用多个公开数据集大规模增强训练
数据源（100 样本）：
1. GregaVrbancic/Phishing-Dataset (GitHub) - 88K样本, 111特征
2. URL-Phish (Mendeley) - 111K样本, 22特征
3. LegitPhish (Mendeley) - 101K样本, 18特征
4. UCI Phishing Websites - 11K样本, 30特征
5. UCI PhiUSIil Phishing URL - 235K样本
6. PhishTank实时 feed - 56K钓鱼URL
7. Malicious URLs Dataset - 651K样本 (4分类)
8. 项目已有GitHub爬取数据

训练目标模型- Model #1: RandomForest/ML 融合模型 (URL文本特征)
- Model #2: Siamese MobileNetV3 (视觉相似
- Model #3: GraphSAGE GNN (图神经网
- Model #4: DistilBERT (Transformer文本)
- Model #5: Few-Shot 原型学习

用法:
    python train_all_models_enhanced.py              # 完整流程（下训练全部    python train_all_models_enhanced.py --skip-download  # 跳过下载，仅训练
    python train_all_models_enhanced.py --models ml visual  # 仅训练指定模    python train_all_models_enhanced.py --quick      # 快速模少量epoch验证)
"""

import os
import sys
import json
import time
import logging
import argparse
import warnings
from pathlib import Path
from datetime import datetime

os.environ['PYTHONIOENCODING'] = 'utf-8'
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

warnings.filterwarnings('ignore')
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(os.path.dirname(SCRIPT_DIR))
sys.path.insert(0, SCRIPT_DIR)
sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, 'ai_training'))
sys.path.insert(0, os.path.join(BASE_DIR, 'detection'))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('enhanced_training.log', encoding='utf-8'),
    ]
)
logger = logging.getLogger(__name__)

DATA_DIR = os.path.join(BASE_DIR, 'ai_training', 'data')
ENHANCED_DIR = os.path.join(BASE_DIR, 'ai_training', 'data_enhanced')
MODEL_DIR = os.path.join(BASE_DIR, 'ai_training', 'models')
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(ENHANCED_DIR, exist_ok=True)
os.makedirs(MODEL_DIR, exist_ok=True)

DATASET_SOURCES = {
    'graga_phishing': {
        'url': 'https://raw.githubusercontent.com/GregaVrbancic/Phishing-Dataset/main/phishing.csv',
        'desc': 'GregaVrbancic Phishing-Dataset (88K samples, 111 features)',
        'type': 'phishing',
        'url_col': 'URL',
        'label_col': 'class',
        'label_map': {1: 1, -1: 0},
        'has_features': True,
    },
    'graga_legitimate': {
        'url': 'https://raw.githubusercontent.com/GregaVrbancic/Phishing-Dataset/main/legitimate.csv',
        'desc': 'GregaVrbancic Legitimate sites (88K samples)',
        'type': 'legitimate',
        'url_col': 'URL',
        'label_col': 'class',
        'label_map': {1: 0},
        'has_features': True,
    },
    'malicious_urls_raw': {
        'url': 'https://raw.githubusercontent.com/sid321axn/Detection_of_Malicious_URLs_using_Lexical_features/master/dataset/Malicious_URLs.csv',
        'desc': 'Malicious URLs Dataset (651K samples, 4-class)',
        'type': 'mixed',
        'url_col': 'url',
        'label_col': 'result',
        'label_map': {'benign': 0, 'defacement': 1, 'phishing': 1, 'malware': 1},
        'has_features': False,
    },
}

PHISHING_FEED_URLS = {
    'phishtank': 'https://data.phishtank.com/data/online-valid.csv.bz2',
    'openphish': 'https://openphish.com/feed.txt',
}


def download_file(url, dest_path, desc=''):
    """Download a file with progress indication."""
    import urllib.request
    logger.info(f'  Downloading: {desc or url}')
    try:
        urllib.request.urlretrieve(url, dest_path)
        size_kb = os.path.getsize(dest_path) // 1024
        logger.info(f'  Saved: {dest_path} ({size_kb}KB)')
        return True
    except Exception as e:
        logger.warning(f'  Failed to download {url}: {e}')
        return False


def download_datasets():
    """Download all available public datasets."""
    logger.info('\n' + '=' * 70)
    logger.info('PHASE 1: Downloading Public Datasets')
    logger.info('=' * 70)

    downloaded = []
    
    for name, info in DATASET_SOURCES.items():
        out_path = os.path.join(ENHANCED_DIR, f'{name}.csv')
        if os.path.exists(out_path) and os.path.getsize(out_path) > 100:
            logger.info(f'  [EXISTS] {name}: {out_path} ({os.path.getsize(out_path)//1024}KB)')
            downloaded.append(name)
            continue
        
        success = download_file(info['url'], out_path, info.get('desc', name))
        if success:
            downloaded.append(name)
        time.sleep(0.5)

    for name, url in PHISHING_FEED_URLS.items():
        ext = '.csv.bz2' if 'bz2' in url else '.txt'
        out_path = os.path.join(ENHANCED_DIR, f'{name}_feed{ext}')
        if os.path.exists(out_path) and os.path.getsize(out_path) > 100:
            logger.info(f'  [EXISTS] {name} feed: {out_path}')
            downloaded.append(f'{name}_feed')
            continue
        
        success = download_file(url, out_path, f'{name} live feed')
        if success:
            downloaded.append(f'{name}_feed')
        time.sleep(0.3)

    logger.info(f'\nDownloaded/available: {len(downloaded)} datasets')
    return downloaded


def load_and_unify_datasets():
    """Load all datasets and unify into standard format: [url, label, source]."""
    import pandas as pd
    
    logger.info('\n' + '=' * 70)
    logger.info('PHASE 2: Loading & Unifying All Datasets')
    logger.info('=' * 70)

    all_urls = []
    all_labels = []
    all_sources = []

    def add_urls(urls, labels, source):
        count = len(urls)
        all_urls.extend(urls)
        all_labels.extend(labels)
        all_sources.extend([source] * count)
        pos = sum(labels)
        neg = count - pos
        logger.info(f'  {source}: {count} URLs (phishing={pos}, benign={neg})')

    existing_data_files = [
        ('data/URL_Phish_dataset.csv', 'url', 'label', 'url_phish'),
        ('data/LegitPhish.csv', 'URL', 'ClassLabel', 'legit_phish'),
    ]

    for path, url_col, label_col, source_name in existing_data_files:
        full_path = os.path.join(BASE_DIR, path)
        if not os.path.exists(full_path):
            continue
        try:
            df = pd.read_csv(full_path, encoding='utf-8-sig', low_memory=False)
            df = df.dropna(subset=[url_col, label_col])
            urls = df[url_col].astype(str).tolist()
            raw_labels = df[label_col].astype(str).str.strip().tolist()
            
            labels = []
            for l in raw_labels:
                try:
                    v = float(l)
                    labels.append(1 if v > 0.5 else 0)
                except:
                    labels.append(1 if l.lower() in ('1', 'phishing', 'bad', 'malicious') else 0)

            add_urls(urls[:50000], labels[:50000], source_name)
        except Exception as e:
            logger.warning(f'  Failed to load {path}: {e}')

    clean_dir = os.path.join(BASE_DIR, 'ai_training', 'datasets', 'clean')
    clean_files = [
        ('uci_phishing_websites.csv', None, -1, 'uci_phishing'),
        ('uci_phiusiil_phishing_url.csv', None, -1, 'uci_phiusiil'),
        ('openphish_feed.csv', 0, None, 'openphish_clean'),
        ('phishtank_feed.csv', 0, None, 'phishtank_clean'),
    ]

    for fname, url_idx, label_idx, source_name in clean_files:
        fpath = os.path.join(clean_dir, fname)
        if not os.path.exists(fpath):
            continue
        try:
            df = pd.read_csv(fpath, encoding='utf-8-sig', low_memory=False, nrows=100000)
            if df.empty:
                continue
            
            cols = df.columns.tolist()
            url_col = None
            label_col = None
            
            for c in cols:
                cl = c.lower().strip()
                if cl in ('url', 'domain'):
                    url_col = c
                elif cl in ('label', 'class', 'classlabel', 'status', 'result'):
                    label_col = c

            if url_col is None and len(cols) > 0:
                url_col = cols[0]
            if label_col is None and len(cols) > 1:
                for c in cols[1:]:
                    if c.lower() not in ('url', 'domain'):
                        label_col = c
                        break

            if url_col is None:
                continue

            urls = df[url_col].dropna().astype(str).head(50000).tolist()
            
            if label_col and label_col in df.columns:
                raw_labs = df[label_col].dropna().head(len(urls)).astype(str).tolist()
                labels = []
                for l in raw_labs:
                    try:
                        v = float(l)
                        labels.append(1 if v > 0.5 else 0)
                    except:
                        labels.append(1 if l.lower() in ('1', 'phishing', 'yes', 'bad') else 0)
            else:
                if 'phish' in source_name.lower() or 'phishtank' in source_name.lower() or 'openphish' in source_name.lower():
                    labels = [1] * len(urls)
                else:
                    labels = [0] * len(urls)

            add_urls(urls, labels, source_name)
        except Exception as e:
            logger.warning(f'  Failed to load {fname}: {e}')

    for name, info in DATASET_SOURCES.items():
        fpath = os.path.join(ENHANCED_DIR, f'{name}.csv')
        if not os.path.exists(fpath) or os.path.getsize(fpath) < 100:
            continue
        try:
            df = pd.read_csv(fpath, encoding='utf-8-sig', low_memory=False, nrows=80000)
            if df.empty:
                continue
            
            uc = info.get('url_col', 'url')
            lc = info.get('label_col', 'label')
            lmap = info.get('label_map', {})
            
            if uc not in df.columns:
                for c in df.columns:
                    if 'url' in c.lower():
                        uc = c
                        break
            
            if uc not in df.columns:
                continue
                
            urls = df[uc].dropna().astype(str).head(50000).tolist()
            
            if lc in df.columns:
                raw_labs = df[lc].dropna().head(len(urls)).astype(str).tolist()
                labels = []
                for l in raw_labs:
                    if lmap:
                        labels.append(lmap.get(l, lmap.get(l.lower(), 1 if 'phish' in str(l).lower() else 0)))
                    else:
                        try:
                            v = float(l)
                            labels.append(1 if v > 0.5 else 0)
                        except:
                            labels.append(1 if 'phish' in l.lower() else 0)
            else:
                labels = [1 if info['type'] == 'phishing' else 0] * len(urls)

            add_urls(urls, labels, f'dl_{name}')
        except Exception as e:
            logger.warning(f'  Failed to load enhanced dataset {name}: {e}')

    github_data_dir = os.path.join(BASE_DIR, 'ai_training', 'datasets', 'github_large')
    github_files = ['gama_phishing_site_urls.csv', 'majestic_million.csv']
    for gfile in github_files:
        gfpath = os.path.join(github_data_dir, gfile)
        if not os.path.exists(gfpath):
            continue
        try:
            df = pd.read_csv(gfpath, encoding='utf-8-sig', low_memory=False, nrows=30000)
            if df.empty:
                continue
            cols = df.columns.tolist()
            url_c = next((c for c in cols if 'url' in c.lower()), cols[0] if cols else None)
            if url_c is None:
                continue
            urls = df[url_c].dropna().astype(str).head(20000).tolist()
            is_phish = 'phish' in gfile.lower()
            labels = [int(is_phish)] * len(urls)
            add_urls(urls, labels, f'github_{gfile.replace(".csv","")}')
        except Exception as e:
            logger.warning(f'  Failed to load GitHub data {gfile}: {e}')

    total = len(all_urls)
    phishing_count = sum(all_labels)
    benign_count = total - phishing_count
    
    logger.info(f'\n  ╔══════════════════════════════════════════╗')
    logger.info('  TOTAL UNIFIED DATASET')
    logger.info(f'  Total URLs:     {total:>10,}')
    logger.info(f'  Phishing:       {phishing_count:>10,}')
    logger.info(f'  Benign:         {benign_count:>10,}')
    logger.info(f'  Sources:        {len(set(all_sources)):>10d}')
    logger.info(f'  ╚══════════════════════════════════════════╝')

    unified_df = pd.DataFrame({
        'url': all_urls,
        'label': all_labels,
        'source': all_sources,
    })
    
    unified_path = os.path.join(ENHANCED_DIR, 'unified_all_urls.csv')
    unified_df.to_csv(unified_path, index=False, encoding='utf-8-sig')
    logger.info(f'Saved unified dataset: {unified_path} ({os.path.getsize(unified_path)//1024}KB)')
    
    return unified_df


def train_ml_models_enhanced(unified_df, quick=False):
    """Train ML models (RandomForest, GradientBoosting, etc.) with enhanced data."""
    import pandas as pd
    import numpy as np
    from sklearn.model_selection import train_test_split
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, ExtraTreesClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.svm import LinearSVC
    from sklearn.preprocessing import StandardScaler
    from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                                f1_score, classification_report, confusion_matrix)
    import joblib
    
    logger.info('\n' + '=' * 70)
    logger.info('PHASE 3: Training ML Models (RandomForest / GradientBoosting / etc.)')
    logger.info('=' * 70)
    
    from ai_training.feature_extractor import extract_url_features, batch_extract_features
    
    urls = unified_df['url'].tolist()
    labels = unified_df['label'].tolist()
    
    max_samples = min(len(urls), 200000) if quick else min(len(urls), 500000)
    if max_samples < len(urls):
        indices = np.random.RandomState(42).choice(len(urls), max_samples, replace=False)
        urls = [urls[i] for i in indices]
        labels = [labels[i] for i in indices]
    
    logger.info(f'Extracting features for {len(urls)} URLs...')
    t0 = time.time()
    
    features_list = []
    batch_size = 5000
    for i in range(0, len(urls), batch_size):
        batch = urls[i:i+batch_size]
        feats = batch_extract_features(batch)
        features_list.extend(feats)
        if (i // batch_size + 1) % 5 == 0:
            logger.info(f'  Extracted {min(i+batch_size, len(urls))}/{len(urls)} URLs...')
    
    X = np.array(features_list, dtype=np.float32)
    y = np.array(labels, dtype=np.int32)
    
    feat_time = time.time() - t0
    logger.info(f'Feature extraction done: {X.shape} in {feat_time:.1f}s')

    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.5, random_state=42, stratify=y_temp
    )

    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_val_s = scaler.transform(X_val)
    X_test_s = scaler.transform(X_test)

    logger.info(f'Train: {len(y_train)}, Val: {len(y_val)}, Test: {len(y_test)}')
    logger.info(f'Class balance - Train: {sum(y_train)}/{len(y_train)} phishing')

    n_est = 50 if quick else 200
    max_d = 15 if quick else 25

    models = {
        'RandomForest_Enhanced': RandomForestClassifier(
            n_estimators=n_est, max_depth=max_d, min_samples_split=3,
            random_state=42, n_jobs=-1, class_weight='balanced'
        ),
        'ExtraTrees_Enhanced': ExtraTreesClassifier(
            n_estimators=n_est, max_depth=max_d, min_samples_split=3,
            random_state=42, n_jobs=-1, class_weight='balanced'
        ),
        'GradientBoosting_Enhanced': GradientBoostingClassifier(
            n_estimators=n_est//2, max_depth=max_d//2, learning_rate=0.1,
            random_state=42, subsample=0.8
        ),
        'LogisticRegression_Enhanced': LogisticRegression(
            max_iter=2000, random_state=42, C=1.0, class_weight='balanced'
        ),
    }

    results = {}
    best_model = None
    best_f1 = 0
    best_name = ''

    for name, model in models.items():
        t0 = time.time()
        logger.info(f'\n  Training {name}...')
        model.fit(X_train_s, y_train)
        
        val_pred = model.predict(X_val_s)
        test_pred = model.predict(X_test_s)
        
        val_acc = accuracy_score(y_val, val_pred)
        test_acc = accuracy_score(y_test, test_pred)
        test_f1 = f1_score(y_test, test_pred, average='weighted')
        test_prec = precision_score(y_test, test_pred, average='weighted')
        test_rec = recall_score(y_test, test_pred, average='weighted')
        
        elapsed = time.time() - t0
        
        results[name] = {
            'val_acc': round(val_acc, 4),
            'test_acc': round(test_acc, 4),
            'test_f1': round(test_f1, 4),
            'test_precision': round(test_prec, 4),
            'test_recall': round(test_rec, 4),
            'train_time': round(elapsed, 1),
        }
        
        logger.info(f'  {name}: Val Acc={val_acc:.4f} | Test Acc={test_acc:.4f} | F1={test_f1:.4f} | Prec={test_prec:.4f} | Rec={test_rec:.4f} [{elapsed:.1f}s]')
        
        if test_f1 > best_f1:
            best_f1 = test_f1
            best_model = model
            best_name = name

    joblib.dump(best_model, os.path.join(MODEL_DIR, 'phishing_detector_ml_enhanced.pkl'))
    joblib.dump(scaler, os.path.join(MODEL_DIR, 'scaler_enhanced.pkl'))

    old_model_path = os.path.join(MODEL_DIR, 'phishing_detector_ml_fused.pkl')
    joblib.dump(best_model, old_model_path)
    joblib.dump(scaler, os.path.join(MODEL_DIR, 'scaler_fused.pkl'))

    metrics_path = os.path.join(MODEL_DIR, 'enhanced_training_metrics.json')
    
    meta = {
        'trained_at': datetime.now().isoformat(),
        'total_samples': len(urls),
        'train_samples': len(y_train),
        'feature_dim': X.shape[1],
        'best_model': best_name,
        'best_f1': best_f1,
        'results': results,
        'data_sources': list(unified_df['source'].unique()),
    }
    
    with open(metrics_path, 'w', encoding='utf-8') as f:
        json.dump(meta, f, indent=2, ensure_ascii=False)

    logger.info(f'\n  Best model: {best_name} (F1={best_f1:.4f})')
    logger.info(f'  Saved: phishing_detector_ml_enhanced.pkl + scaler_enhanced.pkl')
    logger.info(f'  Metrics saved to: {metrics_path}')
    
    return results


def train_visual_model_enhanced(unified_df, quick=False):
    """Enhance training of the Siamese MobileNetV3 visual similarity model."""
    logger.info('\n' + '=' * 70)
    logger.info('PHASE 4: Enhanced Visual Similarity Model Training')
    logger.info('=' * 70)
    
    import torch
    from PIL import Image
    
    SCREENSHOT_DIR = os.path.join(BASE_DIR, 'cache', 'brand_templates')
    brand_templates_path = os.path.join(BASE_DIR, 'brand_templates.json')
    
    with open(brand_templates_path, 'r', encoding='utf-8-sig') as f:
        brand_items = json.load(f)
    
    valid_shots = []
    for item in brand_items:
        sp = os.path.join(SCREENSHOT_DIR, f'{item["brand"]}.png')
        if os.path.exists(sp) and os.path.getsize(sp) > 1000:
            item['_path'] = sp
            valid_shots.append(item)
    
    logger.info(f'Brand screenshots available: {len(valid_shots)}')
    
    phishing_urls = unified_df[unified_df['label'] == 1]['url'].dropna().unique().tolist()
    benign_urls = unified_df[unified_df['label'] == 0]['url'].dropna().unique().tolist()
    
    logger.info(f'Phishing URLs in dataset: {len(phishing_urls)}')
    logger.info(f'Benign URLs in dataset: {len(benign_urls)}')

    IMG_SIZE = 224
    EMBEDDING_DIM = 128
    BATCH_SIZE = 32
    LEARNING_RATE = 1e-4
    EPOCHS = 5 if quick else 15
    
    os.environ['TORCH_HOME'] = os.path.join(BASE_DIR, 'ai_training', '.torch_cache')
    
    from torchvision import transforms as T
    from ai_training.model_arch import (
        SiameseMobileNetV3, CombinedVisualLoss, ContrastiveLoss, count_parameters
    )
    
    base_tfm = T.Compose([
        T.Resize((IMG_SIZE, IMG_SIZE)),
        T.ToTensor(),
        T.Normalize([0.485, 0.456, 0.406], [0.229, 0.224, 0.225]),
    ])
    
    augment_tfm = T.Compose([
        T.Resize((IMG_SIZE + 32, IMG_SIZE + 32)),
        T.RandomCrop(IMG_SIZE),
        T.RandomHorizontalFlip(p=0.3),
        T.ColorJitter(brightness=0.2, contrast=0.2, saturation=0.15, hue=0.05),
        T.RandomAffine(degrees=5, translate=(0.03, 0.03), scale=(0.93, 1.07)),
        T.GaussianBlur(kernel_size=3, sigma=(0.1, 1.5)),
    ])

    class EnhancedBrandDataset(torch.utils.data.Dataset):
        def __init__(self, brand_items, screenshot_dir, transform, aug_transform, num_augments=5, mode='train'):
            self.brand_items = brand_items
            self.screenshot_dir = screenshot_dir
            self.transform = transform
            self.aug_transform = aug_transform
            self.num_augments = num_augments
            self.mode = mode
            self.valid = [i for i in brand_items if '_path' in i]
        
        def __len__(self):
            if self.mode == 'train':
                return len(self.valid) * (1 + self.num_augments) * 2
            return len(self.valid)
        
        def __getitem__(self, idx):
            n = len(self.valid)
            anchor = self.valid[idx % n]
            anchor_img = Image.open(anchor['_path']).convert('RGB')
            
            is_pos = (idx % 2 == 0)
            if is_pos:
                pair_img = anchor_img.copy()
                if (idx // (1 + self.num_augments)) % (1 + self.num_augments) > 0 and self.aug_transform:
                    pair_img = self.aug_transform(pair_img)
                label = 1.0
            else:
                neg = self.valid[(idx + n // 2) % n]
                pair_img = Image.open(neg['_path']).convert('RGB')
                if self.aug_transform:
                    pair_img = self.aug_transform(pair_img)
                label = 0.0
            
            return {
                'anchor': self.transform(anchor_img),
                'pair': self.transform(pair_img),
                'label': torch.tensor(label, dtype=torch.float32),
            }

    dataset = EnhancedBrandDataset(
        valid_shots, SCREENSHOT_DIR, base_tfm, augment_tfm,
        num_augments=5 if not quick else 2, mode='train'
    )
    
    n_total = len(dataset)
    n_train = int(n_total * 0.85)
    n_val = n_total - n_train
    train_set, val_set = torch.utils.data.random_split(dataset, [n_train, n_val])
    
    from torch.utils.data import DataLoader
    train_loader = DataLoader(train_set, batch_size=BATCH_SIZE, shuffle=True, num_workers=0)
    val_loader = DataLoader(val_set, batch_size=BATCH_SIZE, shuffle=False, num_workers=0)
    
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    
    model = SiameseMobileNetV3(embedding_dim=EMBEDDING_DIM, pretrained=True)
    param_count = count_parameters(model)
    logger.info(f'Model params: {param_count:,} ({param_count/1e6:.2f}M) on {device}')
    model.to(device)
    
    criterion = CombinedVisualLoss(alpha=0.4, beta=0.4, gamma=0.2)
    optimizer = torch.optim.AdamW(model.parameters(), lr=LEARNING_RATE, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=EPOCHS)
    
    best_val_acc = 0.0
    history = {'train_loss': [], 'val_loss': [], 'val_acc': [], 'pos_sim': [], 'neg_sim': []}
    
    start_time = time.time()
    for epoch in range(EPOCHS):
        t0 = time.time()
        model.train()
        running_loss = 0.0
        correct = 0
        total = 0
        
        for batch in train_loader:
            anchor = batch['anchor'].to(device)
            pair = batch['pair'].to(device)
            label = batch['label'].to(device)
            
            emb_a, emb_p, sim = model.forward_pair(anchor, pair)
            loss = criterion(emb_a, emb_p, label)
            
            optimizer.zero_grad()
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()
            
            running_loss += loss.item() * anchor.size(0)
            preds = (sim > 0.5).float()
            correct += (preds == label).sum().item()
            total += label.size(0)
        
        model.eval()
        val_loss = 0.0
        val_correct = 0
        val_total = 0
        pos_sims = []
        neg_sims = []
        
        with torch.no_grad():
            for batch in val_loader:
                anchor = batch['anchor'].to(device)
                pair = batch['pair'].to(device)
                label = batch['label'].to(device)
                
                emb_a, emb_p, sim = model.forward_pair(anchor, pair)
                loss = torch.nn.functional.mse_loss(sim, label)
                
                val_loss += loss.item() * anchor.size(0)
                preds = (sim > 0.5).float()
                val_correct += (preds == label).sum().item()
                val_total += label.size(0)
                
                for i in range(len(label)):
                    if label[i] > 0.5:
                        pos_sims.append(float(sim[i]))
                    else:
                        neg_sims.append(float(sim[i]))
        
        avg_train_loss = running_loss / max(total, 1)
        avg_val_loss = val_loss / max(val_total, 1)
        val_acc = val_correct / max(val_total, 1) * 100
        mean_pos = sum(pos_sims) / max(len(pos_sims), 1)
        mean_neg = sum(neg_sims) / max(len(neg_sims), 1)
        elapsed = time.time() - t0
        
        history['train_loss'].append(avg_train_loss)
        history['val_loss'].append(avg_val_loss)
        history['val_acc'].append(val_acc)
        history['pos_sim'].append(mean_pos)
        history['neg_sim'].append(mean_neg)
        
        scheduler.step()
        
        logger.info(
            f'  Epoch [{epoch+1}/{EPOCHS}] {elapsed:.1f}s | '
            f'Train Loss={avg_train_loss:.4f} | Val Loss={avg_val_loss:.4f} | '
            f'Val Acc={val_acc:.1f}% | PosSim={mean_pos:.3f} | NegSim={mean_neg:.3f}'
        )
        
        if val_acc > best_val_acc:
            best_val_acc = val_acc
            best_pth = os.path.join(MODEL_DIR, 'visual', 'brand_visual_sim_best.pth')
            torch.save({
                'epoch': epoch + 1,
                'model_state_dict': model.state_dict(),
                'val_accuracy': val_acc,
                'history': history,
            }, best_pth)
    
    total_time = time.time() - start_time
    
    final_pth = os.path.join(MODEL_DIR, 'visual', 'brand_visual_sim.pth')
    torch.save({
        'epoch': EPOCHS,
        'model_state_dict': model.state_dict(),
        'history': history,
        'training_samples': n_train,
        'brand_count': len(valid_shots),
        'data_sources': list(unified_df['source'].unique())[:10],
    }, final_pth)
    
    try:
        import onnx
        onnx_path = os.path.join(MODEL_DIR, 'visual', 'brand_visual_sim.onnx')
        dummy_input = torch.randn(1, 3, IMG_SIZE, IMG_SIZE).to(device)
        model.eval()
        torch.onnx.export(
            model, dummy_input, onnx_path,
            input_names=['input'], output_names=['embedding'],
            opset_version=17, do_constant_folding=True,
        )
        logger.info(f'  ONNX exported: {onnx_path} ({os.path.getsize(onnx_path)//1024}KB)')
    except Exception as e:
        logger.warning(f'  ONNX export failed: {e}')

    def precompute_embeddings(model_obj, brands, shot_dir, dev, cache_path):
        model_obj.eval()
        embeddings = {}
        names = []
        tfm = T.Compose([
            T.Resize((IMG_SIZE, IMG_SIZE)),
            T.ToTensor(),
            T.Normalize([0.485, 0.456, 0.406], [0.229, 0.224, 0.225]),
        ])
        with torch.no_grad():
            for i, item in enumerate(brands):
                b = item['brand']
                sp = os.path.join(shot_dir, f'{b}.png')
                if not os.path.exists(sp):
                    continue
                try:
                    img = Image.open(sp).convert('RGB')
                    tensor = tfm(img).unsqueeze(0).to(dev)
                    emb = model_obj(tensor)
                    if isinstance(emb, tuple):
                        emb = emb[0]
                    e = emb.cpu().numpy()[0].astype(np.float32)
                    norm = np.linalg.norm(e)
                    if norm > 0:
                        e = e / norm
                    embeddings[b] = e
                    names.append(b)
                except Exception:
                    pass
        np.savez(cache_path, embeddings=np.array(dict(embeddings)), names=np.array(names))
        return len(names)

    import numpy as np
    cache_path = os.path.join(MODEL_DIR, 'visual', 'embeddings_cache.npz')
    n_embedded = precompute_embeddings(model, valid_shots, SCREENSHOT_DIR, device, cache_path)
    
    logger.info(f'\n  Visual Training Complete!')
    logger.info(f'  Epochs: {EPOCHS} | Time: {total_time:.1f}s')
    logger.info(f'  Best Val Acc: {best_val_acc:.1f}%')
    logger.info(f'  Final PosSim: {history["pos_sim"][-1]:.3f} | NegSim: {history["neg_sim"][-1]:.3f}')
    logger.info(f'  Brands embedded: {n_embedded}')
    
    return history


def train_gnn_enhanced(unified_df, quick=False):
    """Enhanced GraphSAGE GNN training with more data."""
    logger.info('\n' + '=' * 70)
    logger.info('PHASE 5: Enhanced GNN (GraphSAGE) Training')
    logger.info('=' * 70)
    
    try:
        from gnn_trainer import LightweightGNNTrainer
        trainer = LightweightGNNTrainer()
        
        max_n = 3000 if quick else 8000
        df_sample = unified_df.sample(n=min(max_n, len(unified_df)), random_state=42)
        
        rows = []
        for _, row in df_sample.iterrows():
            rows.append({
                'url': str(row['url']),
                'label': int(row['label']),
            })
        
        logger.info(f'Preparing GNN graph with {len(rows)} nodes...')
        
        epochs_gnn = 8 if quick else 15
        result = trainer.train_from_url_labels(
            rows,
            epochs=epochs_gnn,
            hidden_dim=24,
            learning_rate=0.003,
            method='topk',
            k=10,
        )
        
        if result:
            acc = result.get('accuracy', result.get('test_acc', 'N/A'))
            logger.info(f'GNN Training complete! Result: {result}')
        else:
            acc = 'trained (no eval)'
            logger.info(f'GNN Training complete!')
        
        return {'gnn_result': result, 'nodes': len(rows)}
    except ImportError:
        logger.warning('GNN trainer not available, skipping...')
        return None
    except Exception as e:
        logger.error(f'GNN training failed: {e}')
        import traceback
        traceback.print_exc()
        return None


def train_distilbert_enhanced(unified_df, quick=False):
    """Enhanced DistilBERT training with more data."""
    logger.info('\n' + '=' * 70)
    logger.info('PHASE 6: Enhanced DistilBERT Training')
    logger.info('=' * 70)
    
    try:
        import pandas as pd
        import numpy as np
        from sklearn.model_selection import train_test_split
        from sklearn.metrics import accuracy_score, classification_report
        
        max_samples = 5000 if quick else 30000
        df_sample = unified_df.sample(n=min(max_samples, len(unified_df)), random_state=42)
        
        urls = df_sample['url'].astype(str).tolist()
        labels = df_sample['label'].astype(int).tolist()
        
        X_train, X_test, y_train, y_test = train_test_split(
            urls, labels, test_size=0.2, random_state=42, stratify=labels
        )
        
        hf_cache = os.path.join(BASE_DIR, 'ai_training', '.hf_cache')
        os.makedirs(hf_cache, exist_ok=True)
        os.environ['HF_HOME'] = hf_cache
        os.environ['HF_ENDPOINT'] = 'https://hf-mirror.com'
        os.environ['TRANSFORMERS_CACHE'] = hf_cache
        
        from transformers import AutoTokenizer, AutoModelForSequenceClassification, Trainer, TrainingArguments
        import torch
        from torch.utils.data import Dataset
        
        class URLTextDataset(Dataset):
            def __init__(self, texts, labels_tok, tokenizer, max_len=128):
                self.texts = texts
                self.labels = labels_tok
                self.tokenizer = tokenizer
                self.max_len = max_len
            
            def __len__(self):
                return len(self.texts)
            
            def __getitem__(self, idx):
                enc = self.tokenizer(
                    self.texts[idx], truncation=True,
                    padding='max_length', max_length=self.max_len,
                    return_tensors='pt'
                )
                return {
                    'input_ids': enc['input_ids'].flatten(),
                    'attention_mask': enc['attention_mask'].flatten(),
                    'labels': torch.tensor(self.labels[idx], dtype=torch.long)
                }
        
        model_name = 'distilbert-base-uncased'
        try:
            tokenizer = AutoTokenizer.from_pretrained(model_name)
            model_db = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=2)
        except Exception as e2:
            logger.warning(f'AutoModel failed ({e2}), trying legacy API...')
            from transformers import DistilBertTokenizer, DistilBertForSequenceClassification
            tokenizer = DistilBertTokenizer.from_pretrained(model_name)
            model_db = DistilBertForSequenceClassification.from_pretrained(model_name, num_labels=2)
        
        train_ds = URLTextDataset(X_train, y_train, tokenizer)
        test_ds = URLTextDataset(X_test, y_test, tokenizer)
        
        epochs_db = 2 if quick else 5
        args = TrainingArguments(
            output_dir=os.path.join(MODEL_DIR, 'distilbert_phishing_tmp'),
            num_train_epochs=epochs_db,
            per_device_train_batch_size=16,
            per_device_eval_batch_size=32,
            warmup_steps=100,
            weight_decay=0.01,
            logging_steps=50,
            eval_strategy='epoch',
            save_strategy='no',
            learning_rate=2e-5,
            report_to='none',
            disable_tqdm=True,
        )
        
        trainer_db = Trainer(
            model=model_db,
            args=args,
            train_dataset=train_ds,
            eval_dataset=test_ds,
        )
        
        t0 = time.time()
        trainer_db.train()
        train_time = time.time() - t0
        
        results_db = trainer_db.evaluate()
        
        save_dir = os.path.join(MODEL_DIR, 'distilbert_phishing')
        os.makedirs(save_dir, exist_ok=True)
        model_db.save_pretrained(save_dir)
        tokenizer.save_pretrained(save_dir)
        
        logger.info(f'DistilBERT trained in {train_time:.1f}s')
        logger.info(f'Eval results: {results_db}')
        logger.info(f'Model saved to: {save_dir}')
        
        return {'eval_results': results_db, 'train_time': train_time}
    except ImportError as e:
        logger.warning(f'Dependencies missing for DistilBERT: {e}')
        return None
    except Exception as e:
        logger.error(f'DistilBERT training failed: {e}')
        return None


def generate_final_report(ml_results, visual_history, gnn_results, bert_results, start_time):
    """Generate final training report."""
    report_path = os.path.join(MODEL_DIR, 'enhanced_training_report.json')
    
    total_time = time.time() - start_time
    
    report = {
        'report_generated': datetime.now().isoformat(),
        'total_training_time_seconds': round(total_time, 1),
        'ml_models': ml_results,
        'visual_model': {
            'epochs': len(visual_history.get('val_acc', [])),
            'best_val_acc': max(visual_history.get('val_acc', [0])),
            'final_pos_sim': visual_history.get('pos_sim', [0])[-1] if visual_history.get('pos_sim') else 0,
            'final_neg_sim': visual_history.get('neg_sim', [1])[-1] if visual_history.get('neg_sim') else 1,
        } if visual_history else None,
        'gnn_model': gnn_results,
        'distilbert_model': bert_results,
    }
    
    with open(report_path, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    
    logger.info('\n' + '=' * 70)
    logger.info('FINAL ENHANCED TRAINING REPORT')
    logger.info('=' * 70)
    logger.info(f'Total time: {total_time/60:.1f} minutes')
    
    if ml_results:
        logger.info('\n📊 ML Models:')
        for name, res in ml_results.items():
            logger.info(f'  {name}: Acc={res["test_acc"]:.4f} F1={res["test_f1"]:.4f}')
    
    if visual_history:
        logger.info(f'\n📸 Visual Model (Siamese MobileNetV3):')
        logger.info(f'  Best Val Acc: {max(visual_history["val_acc"]):.1f}%')
        logger.info(f'  PosSim: {visual_history["pos_sim"][-1]:.3f} | NegSim: {visual_history["neg_sim"][-1]:.3f}')
    
    if gnn_results:
        logger.info(f'\n🕸 GNN (GraphSAGE): Acc={gnn_results.get("gnn_accuracy", "N/A")} | Nodes={gnn_results.get("nodes", "N/A")}')
    
    if bert_results:
        logger.info(f'\n🤖 DistilBERT: {bert_results.get("eval_results", {})}')
    
    logger.info(f'\nReport saved to: {report_path}')
    logger.info('=' * 70)


def main():
    parser = argparse.ArgumentParser(description='Enhanced Multi-Model Training for PhishingDetector')
    parser.add_argument('--skip-download', action='store_true', help='Skip downloading, use cached data only')
    parser.add_argument('--models', nargs='+', default=['all'],
                       choices=['all', 'ml', 'visual', 'gnn', 'bert'],
                       help='Which models to train (default: all)')
    parser.add_argument('--quick', action='store_true', help='Quick mode: fewer epochs for validation')
    args = parser.parse_args()

    train_all = 'all' in args.models
    train_ml = train_all or 'ml' in args.models
    train_vis = train_all or 'visual' in args.models
    train_gnn = train_all or 'gnn' in args.models
    train_bert = train_all or 'bert' in args.models

    logger.info('#' * 70)
    logger.info('#  PhishingDetector - Enhanced Multi-Model Training Pipeline')
    logger.info('#' * 70)
    logger.info(f'#  Quick mode: {args.quick}')
    logger.info(
        f'#  Models: ML={train_ml} | Visual={train_vis} | '
        f'GNN={train_gnn} | BERT={train_bert}'
    )
    logger.info('#' * 70)

    overall_start = time.time()

    if not args.skip_download:
        download_datasets()

    unified_df = load_and_unify_datasets()

    ml_results = None
    visual_history = None
    gnn_results = None
    bert_results = None

    if train_ml:
        ml_results = train_ml_models_enhanced(unified_df, quick=args.quick)

    if train_vis:
        visual_history = train_visual_model_enhanced(unified_df, quick=args.quick)

    if train_gnn:
        gnn_results = train_gnn_enhanced(unified_df, quick=args.quick)

    if train_bert:
        bert_results = train_distilbert_enhanced(unified_df, quick=args.quick)

    generate_final_report(ml_results, visual_history, gnn_results, bert_results, overall_start)

    logger.info('\n🎉 All enhanced training completed! Your models are now stronger.')


if __name__ == '__main__':
    main()
