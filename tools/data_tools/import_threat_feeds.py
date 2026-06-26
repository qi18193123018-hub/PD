# import_threat_feeds.py
import sqlite3
import requests
import csv
import argparse
from urllib.parse import urlparse
from io import StringIO

DB_PATH = 'phishing.db'

# URLhaus 配置（需有效密钥）
URLHAUS_URL = 'https://urlhaus-api.abuse.ch/files/exports/recent.csv?auth-key={}'
URLHAUS_AUTH_KEY = '1aaf151e29d32e0aa73da5022cfeda2aa67753594205a70d'  # 您的密钥

# PhishTank 配置（公开）
PHISHTANK_URL = 'http://data.phishtank.com/data/online-valid.csv'

def extract_keywords_from_url(url):
    """
    从 URL 中提取可能的关键词（域名和路径部分）
    始终返回一个集合（即使出错也返回空集合）
    """
    keywords = set()
    try:
        parsed = urlparse(url)
        domain = parsed.netloc
        path = parsed.path
        if domain:
            parts = domain.split('.')
            for p in parts:
                if p and len(p) > 3 and p.lower() not in ['www', 'com', 'org', 'net', 'cn', 'tk', 'ml', 'ga']:
                    keywords.add(p.lower())
        if path:
            path_parts = path.split('/')
            for p in path_parts:
                if p and len(p) > 3 and not p.isdigit():
                    keywords.add(p.lower())
    except requests.RequestException:
        # 忽略任何解析错误
        pass
    return keywords

def download_and_import(source):
    """
    从指定源下载数据并导入关键词
    source: 'phishtank' 或 'urlhaus'
    """
    if source == 'urlhaus':
        url = URLHAUS_URL.format(URLHAUS_AUTH_KEY)
        print(f"正在从 URLhaus 下载数据...")
    elif source == 'phishtank':
        url = PHISHTANK_URL
        print(f"正在从 PhishTank 下载数据...")
    else:
        print(f"未知数据源: {source}")
        return

    try:
        resp = requests.get(url, timeout=30)
        if resp.status_code != 200:
            print(f"下载失败，HTTP 状态码: {resp.status_code}")
            if resp.status_code == 401 and source == 'urlhaus':
                print("可能是 Auth-Key 无效，请检查密钥。")
            return
        print(f"下载成功，正在解析...")
        f = StringIO(resp.text)
        reader = csv.reader(f)
        headers = next(reader)
        # 查找 URL 列
        url_col = None
        for i, h in enumerate(headers):
            if 'url' in h.lower():
                url_col = i
                break
        if url_col is None:
            print("未找到 URL 列，请检查 CSV 格式。")
            return

        keywords = set()
        row_count = 0
        for row in reader:
            if len(row) > url_col:
                url = row[url_col].strip()
                if url:
                    keywords.update(extract_keywords_from_url(url))
            row_count += 1
            if row_count % 1000 == 0:
                print(f"已处理 {row_count} 行...")

        print(f"共提取 {len(keywords)} 个关键词")

        # 存入数据库
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        inserted = 0
        for kw in keywords:
            if len(kw) < 4:
                continue
            try:
                cursor.execute("""
                    INSERT OR IGNORE INTO feature_library 
                    (feature_type, feature_value, risk_weight, source)
                    VALUES (?, ?, ?, ?)
                """, ('keyword', kw, 0.7, f'{source}导入'))
                inserted += 1
            except Exception as e:
                print(f"插入关键词 {kw} 失败: {e}")
        conn.commit()
        conn.close()
        print(f"成功插入 {inserted} 个关键词")
    except Exception as e:
        print(f"导入过程中发生错误: {e}")

def main():
    parser = argparse.ArgumentParser(description='从威胁情报源导入关键词')
    parser.add_argument('--source', choices=['phishtank', 'urlhaus', 'all'], default='all',
                        help='选择数据源 (默认: all)')
    args = parser.parse_args()

    if args.source in ['phishtank', 'all']:
        download_and_import('phishtank')
    if args.source in ['urlhaus', 'all']:
        download_and_import('urlhaus')

if __name__ == "__main__":
    main()