import argparse
import bz2
import csv
import json
import os
from pathlib import Path

import requests

try:
    import pandas as pd
except ImportError:
    pd = None

try:
    from ucimlrepo import fetch_ucirepo
    HAS_UCI = True
except ImportError:
    HAS_UCI = False

BASE_DIR = Path(__file__).resolve().parents[2]
DATASET_DIR = BASE_DIR / 'ai_training' / 'datasets'
RAW_DIR = DATASET_DIR / 'raw'
CLEAN_DIR = DATASET_DIR / 'clean'
RAW_DIR.mkdir(parents=True, exist_ok=True)
CLEAN_DIR.mkdir(parents=True, exist_ok=True)

OPENPHISH_URL = 'https://openphish.com/feed.txt'
PHISHTANK_URL = 'https://data.phishtank.com/data/online-valid.json.bz2'


def download_file(url: str, target: Path):
    response = requests.get(url, timeout=60, headers={'User-Agent': 'Mozilla/5.0 PhishingDetector DatasetPrep/1.0'})
    response.raise_for_status()
    target.write_bytes(response.content)
    return target


def prepare_openphish():
    raw_path = RAW_DIR / 'openphish_feed.txt'
    download_file(OPENPHISH_URL, raw_path)
    urls = []
    for line in raw_path.read_text(encoding='utf-8', errors='ignore').splitlines():
        line = line.strip()
        if line:
            urls.append({'url': line, 'label': 'phishing', 'source': 'openphish'})
    clean_path = CLEAN_DIR / 'openphish_feed.csv'
    with clean_path.open('w', encoding='utf-8', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=['url', 'label', 'source'])
        writer.writeheader()
        writer.writerows(urls)
    return clean_path, len(urls)


def prepare_phishtank():
    raw_path = RAW_DIR / 'phishtank_online_valid.json.bz2'
    download_file(PHISHTANK_URL, raw_path)
    data = json.loads(bz2.decompress(raw_path.read_bytes()).decode('utf-8', errors='ignore'))
    rows = []
    for item in data:
        rows.append({
            'url': item.get('url', ''),
            'phish_id': item.get('phish_id', ''),
            'verified': item.get('verified', ''),
            'online': item.get('online', ''),
            'target': item.get('target', ''),
            'source': 'phishtank',
            'label': 'phishing',
        })
    clean_path = CLEAN_DIR / 'phishtank_feed.csv'
    with clean_path.open('w', encoding='utf-8', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=['url', 'phish_id', 'verified', 'online', 'target', 'source', 'label'])
        writer.writeheader()
        writer.writerows(rows)
    return clean_path, len(rows)


def prepare_uci_dataset(dataset_id: int, stem: str):
    if not HAS_UCI:
        return None, 0, 'ucimlrepo not installed'
    dataset = fetch_ucirepo(id=dataset_id)
    if pd is None:
        return None, 0, 'pandas not installed'
    features = dataset.data.features.copy()
    targets = dataset.data.targets.copy()
    frame = pd.concat([features, targets], axis=1)
    output = CLEAN_DIR / f'{stem}.csv'
    frame.to_csv(output, index=False, encoding='utf-8-sig')
    return output, len(frame), None


def write_manifest(results):
    manifest_path = DATASET_DIR / 'dataset_manifest.json'
    manifest_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')
    return manifest_path


def main():
    parser = argparse.ArgumentParser(description='下载并整理训练数据集')
    parser.add_argument('--full', action='store_true', help='同时拉取 UCI 数据集并做完整清')
    args = parser.parse_args()
    results = []
    for name, func in [('openphish_feed', prepare_openphish), ('phishtank_feed', prepare_phishtank)]:
        try:
            path, count = func()
            results.append({'name': name, 'path': str(path), 'count': count, 'status': 'ok'})
        except Exception as exc:
            results.append({'name': name, 'status': 'failed', 'error': str(exc)})

    if args.full:
        for dataset_id, stem in [(327, 'uci_phishing_websites'), (967, 'uci_phiusiil_phishing_url')]:
            try:
                path, count, warning = prepare_uci_dataset(dataset_id, stem)
                entry = {'name': stem, 'dataset_id': dataset_id, 'status': 'ok' if path else 'skipped', 'path': str(path) if path else None, 'count': count}
                if warning:
                    entry['warning'] = warning
                results.append(entry)
            except Exception as exc:
                results.append({'name': stem, 'dataset_id': dataset_id, 'status': 'failed', 'error': str(exc)})
    else:
        results.append({
            'name': 'uci_bundle',
            'status': 'skipped',
            'warning': '默认快速模式只下载威胁情报源；如需完整 UCI 数据集，请追--full',
        })

    manifest = write_manifest(results)
    print(json.dumps({'manifest': str(manifest), 'results': results}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
