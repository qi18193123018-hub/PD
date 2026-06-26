# feature_extractor.py
import re
import math
from urllib.parse import urlparse


def extract_url_features(url):
    """
    从URL提取22个特征，与URL-Phish数据集一致[citation:4]
    返回特征向量，用于模型预测
    """
    features = {}

    # 解析URL
    parsed = urlparse(url)
    domain = parsed.netloc
    path = parsed.path
    query = parsed.query

    # 1. URL长度
    features['url_len'] = len(url)

    # 2. 域名长度
    features['dom_len'] = len(domain)

    # 3. 是否为IP地址
    features['is_ip'] = 1 if re.match(r'^\d+\.\d+\.\d+\.\d+$', domain) else 0

    # 4. TLD长度
    tld = domain.split('.')[-1] if '.' in domain else ''
    features['tld_len'] = len(tld)

    # 5. 子域名数量
    features['subdom_cnt'] = len(domain.split('.')) - 2 if len(domain.split('.')) > 2 else 0

    # 6. 字母数量
    features['letter_cnt'] = sum(c.isalpha() for c in url)

    # 7. 数字数量
    features['digit_cnt'] = sum(c.isdigit() for c in url)

    # 8. 特殊字符数量
    features['special_cnt'] = sum(not c.isalnum() for c in url)

    # 9. 等号数量
    features['eq_cnt'] = url.count('=')

    # 10. 问号数量
    features['qm_cnt'] = url.count('?')

    # 11. &符号数量
    features['amp_cnt'] = url.count('&')

    # 12. 点号数量
    features['dot_cnt'] = url.count('.')

    # 13. 短横线数量
    features['dash_cnt'] = url.count('-')

    # 14. 下划线数量
    features['under_cnt'] = url.count('_')

    # 15. 字母比例
    features['letter_ratio'] = features['letter_cnt'] / features['url_len'] if features['url_len'] > 0 else 0

    # 16. 数字比例
    features['digit_ratio'] = features['digit_cnt'] / features['url_len'] if features['url_len'] > 0 else 0

    # 17. 特殊字符比例
    features['spec_ratio'] = features['special_cnt'] / features['url_len'] if features['url_len'] > 0 else 0

    # 18. 是否使用HTTPS
    features['is_https'] = 1 if parsed.scheme == 'https' else 0

    # 19. 斜杠数量
    features['slash_cnt'] = url.count('/')

    # 20. 熵值
    features['entropy'] = calculate_entropy(url)

    # 21. 路径长度
    features['path_len'] = len(path)

    # 22. 查询字符串长度
    features['query_len'] = len(query)

    return list(features.values())


def calculate_entropy(string):
    """计算字符串的香农熵"""
    if not string:
        return 0
    entropy = 0
    for i in range(256):
        char = chr(i)
        freq = string.count(char)
        if freq > 0:
            freq = float(freq) / len(string)
            entropy -= freq * math.log(freq, 2)
    return entropy


def batch_extract_features(urls):
    """批量提取特征"""
    import numpy as np
    features = []
    for url in urls:
        features.append(extract_url_features(url))
    return np.array(features)