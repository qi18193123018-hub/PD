"""
品牌视觉相似度模型训练脚本。

使用655个品牌真实截图 + 数据增强生成训练对，
训练Siamese MobileNetV3孪生网络，导出ONNX并预计算品牌嵌入。

用法：
    python train_visual_model.py              # 完整训练流程
    python train_visual_model.py --quick      # 快速训练(5 epochs, 验证用)
    python train_visual_model.py --epochs 30  # 自定义epoch数

输出：
    ai_training/models/visual/brand_visual_sim.pth   (PyTorch权重)
    ai_training/models/visual/brand_visual_sim.onnx  (ONNX模型)
    ai_training/models/visual/embeddings_cache.npz  (品牌嵌入缓存)
"""

import os
import sys
import json
import time
import random
import logging
import argparse
from pathlib import Path

os.environ['PYTHONIOENCODING'] = 'utf-8'
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

import numpy as np
import torch
import torchvision.transforms as T
from PIL import Image
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ['TORCH_HOME'] = os.path.join(PROJECT_ROOT, 'ai_training', '.torch_cache')
os.makedirs(os.environ['TORCH_HOME'], exist_ok=True)

sys.path.insert(0, PROJECT_ROOT)

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
logger = logging.getLogger(__name__)

MANIFEST_PATH = os.path.join(PROJECT_ROOT, 'brand_templates.json')
SCREENSHOT_DIR = os.path.join(PROJECT_ROOT, 'cache', 'brand_templates')
MODEL_DIR = os.path.join(PROJECT_ROOT, 'ai_training', 'models', 'visual')
os.makedirs(MODEL_DIR, exist_ok=True)

IMG_SIZE = 224
EMBEDDING_DIM = 128
BATCH_SIZE = 32
NUM_WORKERS = 0
LEARNING_RATE = 1e-4
WEIGHT_DECAY = 1e-4
MARGIN_CONTRASTIVE = 1.0
MARGIN_TRIPLET = 0.5


def setup_seed(seed=42):
    random.seed(seed)
    np.random.seed(seed)
    try:
        import torch
        torch.manual_seed(seed)
        torch.backends.cudnn.deterministic = True
        torch.backends.cudnn.benchmark = False
    except Exception:
        pass


class BrandScreenshotDataset(torch.utils.data.Dataset):
    """品牌截图数据集：生成正/负/困难负样本对。"""

    def __init__(self, brand_items, screenshot_dir, transform=None, augment_transform=None,
                 num_augments=3, mode='train'):
        self.brand_items = brand_items
        self.screenshot_dir = screenshot_dir
        self.transform = transform
        self.augment_transform = augment_transform
        self.num_augments = num_augments
        self.mode = mode

        self.valid_shots = []
        for item in brand_items:
            path = os.path.join(screenshot_dir, f'{item["brand"]}.png')
            if os.path.exists(path) and os.path.getsize(path) > 1000:
                item['_path'] = path
                self.valid_shots.append(item)

        logger.info(f'Dataset: {len(self.valid_shots)} valid screenshots out of {len(brand_items)} total')
        self._build_category_map()

    def _build_category_map(self):
        self.categories = {}
        for item in self.valid_shots:
            cat = item.get('seed_source', 'builtin')
            if cat not in self.categories:
                self.categories[cat] = []
            self.categories[cat].append(item)

    def __len__(self):
        if self.mode == 'train':
            return len(self.valid_shots) * (1 + self.num_augments) * 2
        return len(self.valid_shots)

    def _load_image(self, path):
        img = Image.open(path).convert('RGB')
        return img

    def __getitem__(self, idx):
        n = len(self.valid_shots)
        if self.mode == 'train':
            pair_idx = idx // (1 + self.num_augments) * 2
            aug_idx = idx % (1 + self.num_augments)
        else:
            pair_idx = idx
            aug_idx = 0

        anchor_item = self.valid_shots[pair_idx % n]
        anchor_img = self._load_image(anchor_item['_path'])

        is_positive = (pair_idx % 2 == 0)

        if is_positive:
            positive_img = anchor_img.copy()
            if aug_idx > 0 and self.augment_transform:
                positive_img = self.augment_transform(positive_img)
            label = 1
        else:
            neg_candidates = [i for i in self.valid_shots if i['brand'] != anchor_item['brand']]
            if random.random() < 0.3 and len(self.categories) > 1:
                same_cat = self.categories.get(anchor_item.get('seed_source', ''), [])
                hard_negs = [i for i in same_cat if i['brand'] != anchor_item['brand']]
                if hard_negs:
                    neg_candidates = hard_negs
            neg_item = random.choice(neg_candidates)
            positive_img = self._load_image(neg_item['_path'])
            label = 0

        if self.transform:
            anchor_img = self.transform(anchor_img)
            positive_img = self.transform(positive_img)

        return {
            'anchor': anchor_img,
            'pair': positive_img,
            'label': np.float32(label),
            'anchor_brand': anchor_item['brand'],
        }


class TripletDataset(torch.utils.data.Dataset):
    """Triplet Loss 训练数据集。"""

    def __init__(self, brand_items, screenshot_dir, transform=None, augment_transform=None):
        self.brand_items = brand_items
        self.screenshot_dir = screenshot_dir
        self.transform = transform
        self.augment_transform = augment_transform

        self.valid_shots = []
        for item in brand_items:
            path = os.path.join(screenshot_dir, f'{item["brand"]}.png')
            if os.path.exists(path) and os.path.getsize(path) > 1000:
                item['_path'] = path
                self.valid_shots.append(item)

        self.brands = list(set(i['brand'] for i in self.valid_shots))
        self.brand_to_items = {}
        for i in self.valid_shots:
            b = i['brand']
            if b not in self.brand_to_items:
                self.brand_to_items[b] = []
            self.brand_to_items[b].append(i)
        logger.info(f'TripletDataset: {len(self.valid_shots)} shots, {len(self.brands)} brands')

    def __len__(self):
        return len(self.valid_shots) * 3

    def __getitem__(self, idx):
        anchor_item = self.valid_shots[idx % len(self.valid_shots)]
        anchor_brand = anchor_item['brand']

        pos_candidates = self.brand_to_items.get(anchor_brand, [])
        pos_item = random.choice(pos_candidates) if pos_candidates else anchor_item
        neg_brands = [b for b in self.brands if b != anchor_brand]
        neg_brand = random.choice(neg_brands)
        neg_candidates = self.brand_to_items.get(neg_brand, self.valid_shots[:10])
        neg_item = random.choice(neg_candidates)

        anchor = Image.open(anchor_item['_path']).convert('RGB')
        positive = Image.open(pos_item['_path']).convert('RGB')
        negative = Image.open(neg_item['_path']).convert('RGB')

        if self.augment_transform:
            positive = self.augment_transform(positive)
            negative = self.augment_transform(negative)

        if self.transform:
            anchor = self.transform(anchor)
            positive = self.transform(positive)
            negative = self.transform(negative)

        return anchor, positive, negative


def get_transforms():
    base = T.Compose([
        T.Resize((IMG_SIZE, IMG_SIZE)),
        T.ToTensor(),
        T.Normalize(mean=[0.485, 0.456, 0.406], std=[0.229, 0.224, 0.225]),
    ])
    augment = T.Compose([
        T.Resize((IMG_SIZE + 32, IMG_SIZE + 32)),
        T.RandomCrop(IMG_SIZE),
        T.RandomHorizontalFlip(p=0.3),
        T.ColorJitter(brightness=0.15, contrast=0.15, saturation=0.1, hue=0.03),
        T.RandomAffine(degrees=3, translate=(0.02, 0.02), scale=(0.95, 1.05)),
        T.GaussianBlur(kernel_size=3, sigma=(0.1, 1.0)),
    ])
    return base, augment


def train_epoch(model, loader, optimizer, criterion, device, epoch):
    model.train()
    running_loss = 0.0
    correct = 0
    total = 0

    for batch_idx, batch in enumerate(loader):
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

        if (batch_idx + 1) % 50 == 0:
            acc = correct / max(total, 1) * 100
            logger.info(f'  [{epoch+1}] Batch {batch_idx+1}/{len(loader)} Loss={loss.item():.4f} Acc={acc:.1f}%')

    avg_loss = running_loss / max(total, 1)
    accuracy = correct / max(total, 1) * 100
    return avg_loss, accuracy


def validate(model, loader, device):
    model.eval()
    running_loss = 0.0
    correct = 0
    total = 0
    all_sims_pos = []
    all_sims_neg = []

    with torch.no_grad():
        for batch in loader:
            anchor = batch['anchor'].to(device)
            pair = batch['pair'].to(device)
            label = batch['label'].to(device)

            emb_a, emb_p, sim = model.forward_pair(anchor, pair)
            loss = torch.nn.functional.mse_loss(sim, label)

            running_loss += loss.item() * anchor.size(0)
            preds = (sim > 0.5).float()
            correct += (preds == label).sum().item()
            total += label.size(0)

            for i in range(len(label)):
                if label[i] > 0.5:
                    all_sims_pos.append(float(sim[i]))
                else:
                    all_sims_neg.append(float(sim[i]))

    avg_loss = running_loss / max(total, 1)
    accuracy = correct / max(total, 1) * 100
    mean_pos = np.mean(all_sims_pos) if all_sims_pos else 0
    mean_neg = np.mean(all_sims_neg) if all_sims_neg else 0
    return avg_loss, accuracy, mean_pos, mean_neg


def export_onnx(model, brand_names, output_path, device):
    """Export PyTorch model to ONNX format."""
    logger.info(f'Exporting ONNX model to {output_path}...')
    dummy_input = torch.randn(1, 3, IMG_SIZE, IMG_SIZE).to(device)
    model.eval()

    torch.onnx.export(
        model,
        dummy_input,
        output_path,
        input_names=['input'],
        output_names=['embedding'],
        dynamic_axes={'input': {0: 'batch'}, 'embedding': {0: 'batch'}},
        opset_version=14,
        do_constant_folding=True,
    )

    import onnx
    onnx_model = onnx.load(output_path)
    meta = onnx_model.metadata_props or []
    onnx_model.metadata_props.extend([
        onnx.StringStringEntryProto(key='model', value='BrandVisualSim-SiameseMobileNetV3'),
        onnx.StringStringEntryProto(key='version', value='1.0'),
        onnx.StringStringEntryProto(key='author', value='PhishingDetector'),
        onnx.StringStringEntryProto(key='embedding_dim', value=str(EMBEDDING_DIM)),
        onnx.StringStringEntryProto(key='brand_names', value=json.dumps(brand_names)),
        onnx.StringStringEntryProto(key='img_size', value=str(IMG_SIZE)),
    ])
    onnx.save(onnx_model, output_path)

    size_kb = os.path.getsize(output_path) // 1024
    logger.info(f'ONNX exported: {output_path} ({size_kb}KB)')


def precompute_embeddings(model, brand_items, screenshot_dir, device, cache_path):
    """Precompute and cache all brand embeddings."""
    logger.info(f'Precomputing embeddings for {len(brand_items)} brands...')
    model.eval()
    embeddings = {}
    names = []

    transform = T.Compose([
        T.Resize((IMG_SIZE, IMG_SIZE)),
        T.ToTensor(),
        T.Normalize([0.485, 0.456, 0.406], [0.229, 0.224, 0.225]),
    ])

    with torch.no_grad():
        for i, item in enumerate(brand_items):
            brand = item['brand']
            shot_path = os.path.join(screenshot_dir, f'{brand}.png')
            if not os.path.exists(shot_path):
                continue
            try:
                img = Image.open(shot_path).convert('RGB')
                tensor = transform(img).unsqueeze(0).to(device)
                emb = model(tensor)
                if isinstance(emb, tuple):
                    emb = emb[0]
                emb_np = emb.cpu().numpy()[0].astype(np.float32)
                norm = np.linalg.norm(emb_np)
                if norm > 0:
                    emb_np = emb_np / norm
                embeddings[brand] = emb_np
                names.append(brand)
                if (i + 1) % 50 == 0:
                    logger.info(f'  Embedded {i+1}/{len(brand_items)} brands')
            except Exception as e:
                logger.debug(f'Failed to embed {brand}: {e}')

    np.savez(cache_path, embeddings=np.array(dict(embeddings)), names=np.array(names))
    size_kb = os.path.getsize(cache_path) // 1024
    logger.info(f'Saved {len(names)} embeddings to {cache_path} ({size_kb}KB)')
    return embeddings, names


def main():
    parser = argparse.ArgumentParser(description='Train Brand Visual Similarity Model')
    parser.add_argument('--epochs', type=int, default=20, help='Training epochs')
    parser.add_argument('--batch-size', type=int, default=BATCH_SIZE, help='Batch size')
    parser.add_argument('--lr', type=float, default=LEARNING_RATE, help='Learning rate')
    parser.add_argument('--quick', action='store_true', help='Quick mode: 3 epochs for testing')
    parser.add_argument('--seed', type=int, default=42, help='Random seed')
    args = parser.parse_args()

    if args.quick:
        args.epochs = 3
        logger.info('QUICK MODE: 3 epochs only')

    setup_seed(args.seed)
    from torch.utils.data import DataLoader
    from ai_training.model_arch import SiameseMobileNetV3, CombinedVisualLoss, count_parameters

    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    logger.info(f'Device: {device}')

    with open(MANIFEST_PATH, 'r', encoding='utf-8-sig') as f:
        brand_items = json.load(f)

    logger.info(f'Total brands in manifest: {len(brand_items)}')

    base_tfm, augment_tfm = get_transforms()

    full_dataset = BrandScreenshotDataset(
        brand_items, SCREENSHOT_DIR, transform=base_tfm,
        augment_transform=augment_tfm, num_augments=3, mode='train',
    )
    val_dataset = BrandScreenshotDataset(
        brand_items, SCREENSHOT_DIR, transform=base_tfm, mode='val',
    )

    n_train = int(len(full_dataset) * 0.9)
    n_val = len(full_dataset) - n_train
    if n_val < 20:
        n_val = min(50, len(full_dataset) // 4)
        n_train = len(full_dataset) - n_val
    train_set, val_set = torch.utils.data.random_split(full_dataset, [n_train, n_val])

    train_loader = DataLoader(train_set, batch_size=args.batch_size, shuffle=True, num_workers=NUM_WORKERS)
    val_loader = DataLoader(val_set, batch_size=args.batch_size, shuffle=False, num_workers=NUM_WORKERS)

    logger.info(f'Train samples: {n_train}, Val samples: {n_val}')
    logger.info(f'Train batches: {len(train_loader)}, Val batches: {len(val_loader)}')

    model = SiameseMobileNetV3(embedding_dim=EMBEDDING_DIM, pretrained=True)
    param_count = count_parameters(model)
    logger.info(f'Model parameters: {param_count:,} ({param_count/1e6:.2f}M)')
    model.to(device)

    criterion = CombinedVisualLoss(alpha=0.4, beta=0.4, gamma=0.2)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=WEIGHT_DECAY)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=args.epochs)

    best_val_acc = 0.0
    history = {'train_loss': [], 'val_loss': [], 'val_acc': [], 'pos_sim': [], 'neg_sim': []}

    start_time = time.time()
    for epoch in range(args.epochs):
        t0 = time.time()
        train_loss, train_acc = train_epoch(model, train_loader, optimizer, criterion, device, epoch)
        val_loss, val_acc, mean_pos, mean_neg = validate(model, val_loader, device)
        scheduler.step()

        elapsed = time.time() - t0
        history['train_loss'].append(train_loss)
        history['val_loss'].append(val_loss)
        history['val_acc'].append(val_acc)
        history['pos_sim'].append(mean_pos)
        history['neg_sim'].append(mean_neg)

        logger.info(
            f'Epoch [{epoch+1}/{args.epochs}] {elapsed:.1f}s | '
            f'Train Loss={train_loss:.4f} Acc={train_acc:.1f}% | '
            f'Val Loss={val_loss:.4f} Acc={val_acc:.1f}% | '
            f'PosSim={mean_pos:.3f} NegSim={mean_neg:.3f}'
        )

        if val_acc > best_val_acc:
            best_val_acc = val_acc
            pth_path = os.path.join(MODEL_DIR, 'brand_visual_sim_best.pth')
            torch.save({
                'epoch': epoch + 1,
                'model_state_dict': model.state_dict(),
                'optimizer_state_dict': optimizer.state_dict(),
                'val_accuracy': val_acc,
                'history': history,
                'brand_names': [b['brand'] for b in brand_items],
            }, pth_path)
            logger.info(f'  -> Saved best model (acc={val_acc:.1f}%) to {pth_path}')

    total_time = time.time() - start_time
    logger.info(f'\nTraining complete! Total: {total_time:.1f}s | Best Val Acc: {best_val_acc:.1f}%')

    final_pth = os.path.join(MODEL_DIR, 'brand_visual_sim.pth')
    torch.save({
        'epoch': args.epochs,
        'model_state_dict': model.state_dict(),
        'history': history,
        'brand_names': [b['brand'] for b in brand_items],
    }, final_pth)
    logger.info(f'Final model saved: {final_pth}')

    onnx_path = os.path.join(MODEL_DIR, 'brand_visual_sim.onnx')
    export_onnx(model, [b['brand'] for b in brand_items], onnx_path, device)

    cache_path = os.path.join(MODEL_DIR, 'embeddings_cache.npz')
    precompute_embeddings(model, brand_items, SCREENSHOT_DIR, device, cache_path)

    logger.info('\n=== Training Summary ===')
    logger.info(f'  Epochs: {args.epochs}')
    logger.info(f'  Best validation accuracy: {best_val_acc:.1f}%')
    logger.info(f'  Final positive similarity: {history["pos_sim"][-1]:.3f}')
    logger.info(f'  Final negative similarity: {history["neg_sim"][-1]:.3f}')
    logger.info(f'  Model size: {os.path.getsize(final_pth)//1024}KB (PyTorch), {os.path.getsize(onnx_path)//1024}KB (ONNX)')
    logger.info(f'  Embeddings cache: {cache_path}')
    logger.info('\nDone! The visual similarity model is ready for integration.')


if __name__ == '__main__':
    main()
