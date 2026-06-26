#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数据库初始化脚本
功能：自动创建phishing.db及三张核心表，插入初始特征库数据
执行方法：右键 -> Run 'init_database'
"""

import sqlite3
import os
from datetime import datetime

from auth_utils import ensure_auth_schema

# ====================== 数据库路径（位于项目根目录） ======================
DB_PATH = os.path.join(os.path.dirname(__file__), 'phishing.db')


def create_tables(conn):
    """创建三张核心数据表（若不存在）"""
    cursor = conn.cursor()

    # ---------- 1. 检测历史表（detection_history）----------
    cursor.execute('''
                   CREATE TABLE IF NOT EXISTS detection_history
                   (
                       id
                       INTEGER
                       PRIMARY
                       KEY
                       AUTOINCREMENT,
                       url
                       TEXT
                       NOT
                       NULL,              -- 检测URL
                       result
                       TEXT
                       NOT
                       NULL,              -- 检测结果（正常/钓鱼）
                       risk_level
                       TEXT
                       NOT
                       NULL,              -- 风险等级（高/中/低/正常）
                       detection_time
                       TIMESTAMP
                       DEFAULT
                       CURRENT_TIMESTAMP, -- 检测时间
                       duration
                       REAL,              -- 检测耗时（秒）
                       offline_score
                       REAL,              -- 离线检测得分
                       online_score
                       REAL,              -- 在线检测得分
                       ai_score
                       REAL,              -- AI检测得分
                       final_score
                       REAL,              -- 最终加权得分
                       detail
                       TEXT,              -- JSON格式的详细检测数据
                       is_favorite
                       INTEGER
                       DEFAULT
                       0                  -- 收藏标记 0/1
                   )
                   ''')

    # ---------- 2. 特征库表（feature_library）----------
    cursor.execute('''
                   CREATE TABLE IF NOT EXISTS feature_library
                   (
                       id
                       INTEGER
                       PRIMARY
                       KEY
                       AUTOINCREMENT,
                       feature_type
                       TEXT
                       NOT
                       NULL, -- 类型：keyword/domain/regex
                       feature_value
                       TEXT
                       NOT
                       NULL, -- 特征值（关键词/域名/正则）
                       description
                       TEXT, -- 描述信息
                       risk_weight
                       REAL
                       DEFAULT
                       1.0,  -- 风险权重
                       added_time
                       TIMESTAMP
                       DEFAULT
                       CURRENT_TIMESTAMP,
                       source
                       TEXT, -- 来源（系统预设/用户添加）
                       UNIQUE
                   (
                       feature_type,
                       feature_value
                   )
                       )
                   ''')

    # ---------- 3. API密钥表（api_keys）----------
    cursor.execute('''
                   CREATE TABLE IF NOT EXISTS api_keys
                   (
                       id
                       INTEGER
                       PRIMARY
                       KEY
                       AUTOINCREMENT,
                       platform
                       TEXT
                       NOT
                       NULL
                       UNIQUE, -- VirusTotal / Sucuri
                       api_key
                       TEXT
                       NOT
                       NULL,   -- 加密后存储
                       is_encrypted
                       INTEGER
                       DEFAULT
                       0,      -- 是否加密 0/1
                       usage_count
                       INTEGER
                       DEFAULT
                       0,      -- 使用次数
                       last_used
                       TIMESTAMP,
                       added_time
                       TIMESTAMP
                       DEFAULT
                       CURRENT_TIMESTAMP
                   )
                   ''')
    # 用户表
    cursor.execute('''
                   CREATE TABLE IF NOT EXISTS users
                   (
                       id
                       INTEGER
                       PRIMARY
                       KEY
                       AUTOINCREMENT,
                       username
                       TEXT
                       UNIQUE
                       NOT
                       NULL,
                       password
                       TEXT
                       NOT
                       NULL,
                       role
                       TEXT
                       NOT
                       NULL,
                       created_time
                       TIMESTAMP
                       DEFAULT
                       CURRENT_TIMESTAMP,
                       last_login
                       TIMESTAMP,
                       register_key
                       TEXT,
                       failed_attempts
                       INTEGER
                       DEFAULT
                       0,
                       locked_until
                       TIMESTAMP,
                       last_failed_login
                       TIMESTAMP,
                       is_active
                       INTEGER
                       DEFAULT
                       1
                   )
                   ''')
    cursor.execute('''
                   CREATE TABLE IF NOT EXISTS audit_logs
                   (
                       id
                       INTEGER
                       PRIMARY
                       KEY
                       AUTOINCREMENT,
                       username
                       TEXT,
                       action
                       TEXT
                       NOT
                       NULL,
                       detail
                       TEXT,
                       success
                       INTEGER
                       DEFAULT
                       1,
                       created_at
                       TIMESTAMP
                       DEFAULT
                       CURRENT_TIMESTAMP
                   )
                   ''')
    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS training_samples
        (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            label INTEGER NOT NULL,
            result TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            source TEXT DEFAULT 'imported_file',
            imported_by TEXT,
            origin_file TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        '''
    )
    ensure_auth_schema(conn)
    conn.commit()
    print("✅ 数据表创建/检查完成")


def create_indexes(conn):
    """为常用查询字段创建索引，提升查询性能"""
    cursor = conn.cursor()
    
    indexes = [
        ('idx_detection_history_url', 'detection_history(url)'),
        ('idx_detection_history_result', 'detection_history(result)'),
        ('idx_detection_history_risk_level', 'detection_history(risk_level)'),
        ('idx_detection_history_detection_time', 'detection_history(detection_time)'),
        ('idx_detection_history_user_time', 'detection_history(username, detection_time DESC)'),
        ('idx_detection_history_result_time', 'detection_history(result, detection_time DESC)'),
        ('idx_detection_history_risk_time', 'detection_history(risk_level, detection_time DESC)'),
        ('idx_detection_history_is_favorite', 'detection_history(is_favorite)'),
        ('idx_feature_library_type', 'feature_library(feature_type)'),
        ('idx_feature_library_value', 'feature_library(feature_value)'),
        ('idx_feature_library_type_weight', 'feature_library(feature_type, risk_weight DESC)'),
        ('idx_feature_library_type_risk', 'feature_library(feature_type, risk_weight)'),
        ('idx_users_username', 'users(username)'),
        ('idx_users_is_active', 'users(is_active)'),
        ('idx_audit_logs_username', 'audit_logs(username)'),
        ('idx_audit_logs_created_at', 'audit_logs(created_at)'),
        ('idx_training_samples_url', 'training_samples(url)'),
        ('idx_training_samples_label', 'training_samples(label)'),
        ('idx_training_samples_created_at', 'training_samples(created_at)'),
    ]
    
    for index_name, index_def in indexes:
        try:
            cursor.execute(f'CREATE INDEX IF NOT EXISTS {index_name} ON {index_def}')
        except sqlite3.Error:
            pass
    
    conn.commit()
    print("✅ 数据库索引创建/检查完成")


def cleanup_old_data(conn, days_to_keep=90, keep_favorites=True):
    """
    清理过期的历史数据，防止数据库无限增长。
    
    参数:
        conn: 数据库连接
        days_to_keep: 保留最近多少天的数据（默认90天）
        keep_favorites: 是否保留收藏的记录（默认True）
        
    返回:
        int: 删除的记录数
    """
    cursor = conn.cursor()
    
    cutoff_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    cutoff_date = f"datetime('now', '-{days_to_keep} days')"
    
    if keep_favorites:
        cursor.execute(f'''
            DELETE FROM detection_history 
            WHERE detection_time < {cutoff_date}
            AND is_favorite = 0
        ''')
    else:
        cursor.execute(f'''
            DELETE FROM detection_history 
            WHERE detection_time < {cutoff_date}
        ''')
    
    deleted_count = cursor.rowcount
    conn.commit()
    
    if deleted_count > 0:
        print(f"✅ 已清理 {deleted_count} 条过期检测记录（保留{days_to_keep}天内数据）")
    
    cursor.execute('VACUUM')
    
    return deleted_count


def get_database_stats(conn):
    """
    获取数据库统计信息。
    
    参数:
        conn: 数据库连接
        
    返回:
        dict: 包含各表记录数和数据库大小
    """
    cursor = conn.cursor()
    stats = {}
    
    tables = ['detection_history', 'feature_library', 'api_keys', 'users', 'training_samples']
    for table in tables:
        cursor.execute(f'SELECT COUNT(*) FROM {table}')
        stats[table] = cursor.fetchone()[0]
    
    db_size = os.path.getsize(DB_PATH)
    stats['db_size_mb'] = round(db_size / (1024 * 1024), 2)
    
    cursor.execute('SELECT COUNT(*) FROM detection_history WHERE is_favorite = 1')
    stats['favorites'] = cursor.fetchone()[0]
    
    cursor.execute(f'''
        SELECT COUNT(*) FROM detection_history 
        WHERE detection_time > datetime('now', '-7 days')
    ''')
    stats['recent_7days'] = cursor.fetchone()[0]
    
    return stats


def insert_initial_features(conn):
    """插入毕业设计PPT要求的初始特征库数据"""
    cursor = conn.cursor()

    # ---------- 钓鱼关键词库（keyword）----------
    phishing_keywords = [
        ('keyword', 'secure-login', '伪造安全登录页面', 0.9, '系统预设'),
        ('keyword', 'account-verify', '账户验证欺诈', 0.8, '系统预设'),
        ('keyword', 'payment-update', '支付信息更新', 0.85, '系统预设'),
        ('keyword', 'banking-alert', '银行警报', 0.9, '系统预设'),
        ('keyword', 'confirm-identity', '身份确认', 0.75, '系统预设'),
        ('keyword', 'gift-card', '礼品卡诈骗', 0.7, '系统预设'),
        ('keyword', 'password-reset', '密码重置钓鱼', 0.8, '系统预设'),
        ('keyword', 'invoice-overdue', '逾期发票', 0.85, '系统预设'),
        ('keyword', 'shipment-tracking', '虚假物流', 0.7, '系统预设'),
        ('keyword', 'tax-refund', '退税欺诈', 0.9, '系统预设'),
    ]

    # ---------- 官方域名白名单（domain，正常域名，权重为负表示降风险）----------
    whitelist_domains = [
        ('domain', 'google.com', '官方搜索引擎', -0.5, '系统预设'),
        ('domain', 'microsoft.com', '微软官方', -0.5, '系统预设'),
        ('domain', 'apple.com', '苹果官方', -0.5, '系统预设'),
        ('domain', 'amazon.com', '亚马逊官方', -0.4, '系统预设'),
        ('domain', 'baidu.com', '百度官方', -0.3, '系统预设'),
        ('domain', 'taobao.com', '淘宝官方', -0.4, '系统预设'),
        ('domain', 'github.com', '代码托管', -0.2, '系统预设'),
    ]

    # ---------- 恶意模式正则库（regex）----------
    malicious_regex = [
        ('regex', r'https?://[a-z0-9-]+\.(tk|ml|ga|cf|gq)/', '免费顶级域名钓鱼', 0.8, '系统预设'),
        ('regex', r'https?://.*(login|signin|auth).*\.(xyz|top|club)/', '仿冒登录页', 0.9, '系统预设'),
        ('regex', r'https?://[^/]*paypal[^/]*\.(xyz|top|work|date)/', '仿冒PayPal', 1.0, '系统预设'),
        ('regex', r'https?://[^/]*bank[^/]*\.(com?\.)?[a-z]{2,}/.*verify', '银行钓鱼', 0.95, '系统预设'),
        ('regex', r'https?://[^/]*apple[^/]*\.(com?\.)?(id|icloud)/', '仿冒Apple ID', 0.9, '系统预设'),
    ]

    # 合并插入，使用 INSERT OR IGNORE 避免重复
    all_features = phishing_keywords + whitelist_domains + malicious_regex

    for feat in all_features:
        try:
            cursor.execute('''
                           INSERT
                           OR IGNORE INTO feature_library 
                (feature_type, feature_value, description, risk_weight, source)
                VALUES (?, ?, ?, ?, ?)
                           ''', feat)
        except Exception as e:
            print(f"⚠️ 插入失败 [{feat[1]}]: {e}")

    conn.commit()
    print(f"✅ 初始特征库插入完成，共 {len(all_features)} 条")


def insert_demo_history(conn):
    """插入几条演示检测记录，供态势图/图表展示数据"""
    cursor = conn.cursor()

    # 清空现有演示数据（保留表结构）
    cursor.execute("DELETE FROM detection_history")

    demo_records = [
        ('https://google.com', '正常', '低', 0.2, 0.1, 0.15, 0.15, '正常访问', 0),
        ('https://secure-login.tk/verify', '钓鱼', '高', 0.9, 0.85, 0.88, 0.88, '匹配钓鱼关键词+恶意域名', 1),
        ('https://apple.xyz/signin', '钓鱼', '高', 0.85, 0.8, 0.9, 0.86, '仿冒Apple登录页', 0),
        ('https://amazon.com/update', '正常', '低', 0.3, 0.2, 0.25, 0.25, '官方域名', 0),
        ('https://bank-alert.ga/verify', '钓鱼', '高', 0.92, 0.88, 0.95, 0.93, '银行钓鱼', 1),
        ('https://microsoft.com/security', '正常', '低', 0.1, 0.1, 0.1, 0.1, '微软官方', 0),
        ('https://paypal.club/login', '钓鱼', '高', 0.95, 0.9, 0.92, 0.93, '仿冒PayPal', 0),
        ('https://github.com/phishing-test', '可疑', '中', 0.6, 0.5, 0.55, 0.55, '用户生成内容', 0),
        ('https://taobao.com/campaign', '正常', '低', 0.2, 0.2, 0.2, 0.2, '淘宝活动页', 0),
        ('https://invoice-overdue.tk/pay', '钓鱼', '高', 0.88, 0.82, 0.9, 0.87, '逾期发票诈骗', 1),
    ]

    from datetime import datetime, timedelta
    import random

    base_time = datetime.now()
    for i, record in enumerate(demo_records):
        url, result, risk, off, on, ai, final, detail, fav = record
        # 随机时间偏移，使趋势图有变化
        time_offset = timedelta(days=random.randint(0, 6), hours=random.randint(0, 23))
        det_time = (base_time - time_offset).strftime('%Y-%m-%d %H:%M:%S')

        cursor.execute('''
                       INSERT INTO detection_history
                       (url, result, risk_level, detection_time, duration,
                        offline_score, online_score, ai_score, final_score, detail, is_favorite)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ''', (url, result, risk, det_time, round(random.uniform(0.5, 1.8), 2),
                             off, on, ai, final, detail, fav))

    conn.commit()
    print("✅ 演示检测记录插入完成（共10条）")


def main(force=False):
    """主函数：初始化数据库，force=True 时强制覆盖"""
    print("=" * 50)
    print("🛡️ 毕业设计 · 数据库自动初始化工具")
    print("=" * 50)

    # 检查是否已存在数据库文件
    if os.path.exists(DB_PATH):
        if force:
            os.remove(DB_PATH)
            print("🗑️ 强制覆盖，已删除旧数据库。")
        else:
            choice = input("是否覆盖重建？(y/n，默认n): ").strip().lower()
            if choice != 'y':
                print("⏭️ 跳过初始化，使用现有数据库。")
                return
            else:
                os.remove(DB_PATH)
                print("🗑️ 已删除旧数据库，将创建新文件。")

    # 连接数据库（自动创建文件）
    conn = sqlite3.connect(DB_PATH)
    print(f"💾 数据库连接成功: {DB_PATH}")

    # 创建表
    create_tables(conn)
    
    # 创建索引
    create_indexes(conn)

    # 插入初始特征库
    insert_initial_features(conn)

    # 插入演示检测记录（为态势图提供数据）
    insert_demo_history(conn)

    create_default_users(conn)

    # 关闭连接
    conn.close()
    print("\n✨ 数据库初始化完成！")
    print("📍 位置:", os.path.abspath(DB_PATH))


def init_db():
    """
    初始化数据库的快捷函数（供 main.py 调用）。
    
    如果数据库不存在，创建新的数据库。
    如果数据库已存在，确保索引存在。
    """
    if not os.path.exists(DB_PATH):
        main(force=False)
    else:
        conn = sqlite3.connect(DB_PATH)
        ensure_auth_schema(conn)
        create_indexes(conn)
        conn.close()


def create_default_users(conn):
    """创建默认用户，使用bcrypt安全哈希密码"""
    from security_utils import hash_password
    
    cursor = conn.cursor()
    # 检查是否已存在用户
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        # 插入超级管理员 (admin/admin123)
        admin_hash = hash_password("admin123")
        cursor.execute('''
                       INSERT INTO users (username, password, role)
                       VALUES (?, ?, ?)
                       ''', ('admin', admin_hash, 'super_admin'))
        print("✅ 超级管理员已创建 (admin/admin123)")

        # 插入一个普通用户 (user/123456)
        user_hash = hash_password("123456")
        cursor.execute('''
                       INSERT INTO users (username, password, role)
                       VALUES (?, ?, ?)
                       ''', ('user', user_hash, 'user'))
        print("✅ 普通用户已创建 (user/123456)")
        
        print("ℹ️ 密码使用bcrypt安全哈希存储")
    conn.commit()

if __name__ == "__main__":
    main(force=False)  # 直接运行时仍可交互
